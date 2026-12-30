"""One reader per source. Each returns (records, total): the usable records and how many the source holds in all.

A record is a plain dict: product, title, date (YYYY-MM-DD or "" when the source gives none), sev, score, fixed, link,
ids (identifiers), cves (CVEs the source assigns to it), and flags. Records with a CVE are returned too, so a listed
flaw that receives its number is noticed. All text is kept as text; the page never treats it as HTML.
"""
import datetime as dt
import html
import json
import re
import tomllib
import xml.etree.ElementTree as ET
from pathlib import Path

import yaml

from .net import FeedError, NotFound, clone, fetch, fetch_json

ROOT = Path(__file__).resolve().parent.parent
CVE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)
GHSA = re.compile(r"GHSA(?:-[23456789cfghjmpqrvwx]{4}){3}", re.I)
NO_LOGIN = re.compile(r"\b(?:un|non-?)authenticated\b|\bpre-?auth(?:entication|enticated)?\b", re.I)
NOT = re.compile(r"\b(?:not|no|never|cannot|can't|without|only authenticated)\b|n't\b", re.I)
MAIN_DAYS = 90
MSF_DAYS = 548


def clean(s, limit=240):
    s = re.sub(r"\s+", " ", re.sub(r"[\x00-\x1f\x7f\u200b-\u200f\u202a-\u202e\u2066-\u2069]", " ", str(s or ""))).strip()
    return s if len(s) <= limit else s[:limit - 1].rsplit(" ", 1)[0] + "…"


def untag(s):
    """Plain text of an HTML fragment, for sources that are web pages."""
    return html.unescape(re.sub(r"<[^>]*>", " ", s))


def https(url):
    url = str(url or "").strip()
    return url if re.fullmatch(r"https://[A-Za-z0-9.-]+(?::\d+)?(?:[/?#][^\s<>\"'\\]*)?", url) else ""


def ghsas(text):
    return list(dict.fromkeys("GHSA" + g[4:].lower() for g in GHSA.findall(text)))


def cves(text):
    return sorted({c.upper() for c in CVE.findall(text)})


def no_login(*texts):
    """True only when the source itself says unauthenticated or pre-authentication, and not in a negative sentence."""
    return any(NO_LOGIN.search(s) and not NOT.search(s) for t in texts for s in re.split(r"(?<=[.!?])\s+|\n\s*\n", str(t or "")))


def band(score):
    """The standard CVSS words for a score the source gives."""
    s = float(score)
    return "critical" if s >= 9 else "high" if s >= 7 else "medium" if s >= 4 else "low" if s > 0 else ""


def cvss3(vector):
    """Base score of a CVSS 3.x vector (FIRST's published formula). None for anything else."""
    if not str(vector).startswith("CVSS:3"):
        return None
    try:
        m = dict(p.split(":") for p in vector.split("/")[1:])
        changed = m["S"] == "C"
        imp, w = 1, {"H": .56, "L": .22, "N": 0}
        for k in "CIA":
            imp *= 1 - w[m[k]]
        iss = 1 - imp
        impact = 7.52 * (iss - .029) - 3.25 * (iss - .02) ** 15 if changed else 6.42 * iss
        pr = {"N": .85, "L": .68 if changed else .62, "H": .5 if changed else .27}[m["PR"]]
        ease = 8.22 * {"N": .85, "A": .62, "L": .55, "P": .2}[m["AV"]] * {"L": .77, "H": .44}[m["AC"]] * pr * {"N": .85, "R": .62}[m["UI"]]
        if impact <= 0:
            return 0.0
        n = round(min((impact + ease) * (1.08 if changed else 1), 10) * 100000)
        return n / 100000 if n % 10000 == 0 else (n // 10000 + 1) / 10
    except (KeyError, ValueError):
        return None


def rec(product, title, date, link, **kw):
    r = {"product": clean(product, 90), "title": clean(title), "date": date, "link": https(link), "sev": "", "score": "",
         "fixed": "", "ids": [], "cves": []}
    r.update(kw)
    r["fixed"] = clean(r["fixed"], 120)
    return r


def since(today, days):
    return (today - dt.timedelta(days=days)).isoformat()


def versions(items):
    """Lowest fixed versions from requirement strings such as '>= 3.5.1', '~> 2.5.3', '^0.13.4'."""
    out = []
    for i in items or []:
        m = re.match(r"\s*(?:>=|~>|\^|=|~)?\s*v?(\d[^\s,]*)", str(i))
        if m and not str(i).strip().startswith(("<", "> ")):
            out.append(m[1])
    return ", ".join(dict.fromkeys(out))


# 1. FreeBSD VuXML -------------------------------------------------------------------------------------------------

def parse_vuxml(body):
    text = body.decode("utf-8", "replace") if isinstance(body, bytes) else body
    if re.search(r"<!(?:DOCTYPE|ENTITY)", text, re.I):
        raise FeedError("unexpected XML declarations")
    try:
        root = ET.fromstring("<r>" + re.sub(r"<\?xml.*?\?>", "", text) + "</r>")
    except ET.ParseError as e:
        raise FeedError(f"bad XML: {e}") from None
    out = []
    for v in root.iter("vuln"):
        if v.find("cancelled") is not None:
            continue
        whole = ET.tostring(v, "unicode")
        topic = v.findtext("topic") or ""
        name = v.findtext("affects/package/name") or v.findtext("affects/system/name") or ""
        product, _, title = topic.partition(" -- ")
        if not title:
            product, title = name, topic
        fixed = dict.fromkeys(re.sub(r",\d+$", "", x.text or "") for x in v.iter("lt"))
        body_text = " ".join((v.find("description").itertext())) if v.find("description") is not None else ""
        named = cves(" ".join(x.text or "" for x in v.iter("cvename")))
        # The flaws themselves: references, quoted advisories and list items. Free text may mention unrelated ones.
        own = " ".join([x.text or "" for x in v.iter("url")] + [x.get("cite", "") for x in v.iter()] + [" ".join(x.itertext()) for x in v.iter() if x.tag.endswith("}li")])
        r = rec(product, title[:1].upper() + title[1:], v.findtext("dates/entry") or "",
                f"https://vuxml.freebsd.org/freebsd/{v.get('vid')}.html", fixed=", ".join(f for f in fixed if f and f != "0"),
                ids=ghsas(own) or ghsas(whole), cves=named, match="vuxml:" + str(v.get("vid")), mention=bool(CVE.search(whole)), nologin=no_login(topic, body_text))
        if named:
            # Some flaws have a CVE and some do not: usable only when the advisory lists them one by one.
            items = [" ".join(x.itertext()) for x in v.iter() if x.tag.endswith("}li")]
            clear = [i for i in items if GHSA.search(i) and not CVE.search(i)]
            if clear and set(named) <= set(cves(" ".join(items))):
                numbered = set(ghsas(" ".join(i for i in items if CVE.search(i))))
                for i in clear:
                    left = [g for g in ghsas(i) if g not in numbered]
                    if left:
                        t = clean(re.sub(r"^[\s:–-]+|[\s:–(-]+$", "", re.sub(r"\(?\b" + GHSA.pattern + r"\b\)?:?", "", i, flags=re.I)))
                        out.append({**r, "title": t or r["title"], "ids": left, "cves": [], "mention": False, "nologin": no_login(i)})
                continue
        out.append(r)
    return out, len(out)


def vuxml(today, tmp, mem):
    out, total = [], 0
    for year in (today.year, today.year - 1):
        try:
            body, _ = fetch(f"https://raw.githubusercontent.com/freebsd/freebsd-ports/main/security/vuxml/vuln/{year}.xml")
        except NotFound:
            if year == today.year:
                continue  # normal in the first days of a year
            raise FeedError("last year's file is missing") from None
        r, n = parse_vuxml(body)
        out, total = out + r, total + n
    return out, total


# 2. Packagist -----------------------------------------------------------------------------------------------------

def parse_packagist(data):
    out, total = [], 0
    for a in (x for v in data["advisories"].values() for x in (v.values() if isinstance(v, dict) else v)):
        total += 1
        sev = (a.get("severity") or "").lower()
        if sev not in ("high", "critical"):
            continue
        ids = ghsas(" ".join([a.get("remoteId") or "", a.get("link") or ""] + [s.get("remoteId") or "" for s in a.get("sources") or []]))
        parts = re.split(r"\|+", a.get("affectedVersions") or "")
        ups = [re.search(r"<(?!=)\s*v?(\d[^\s,|]*)", p) for p in parts]
        fixed = ", ".join(dict.fromkeys(m[1] for m in ups if m)) if ups and all(ups) else ""
        link = https(a.get("link")) or f"https://packagist.org/security-advisories/{a['advisoryId']}"
        out.append(rec(a["packageName"], a.get("title"), (a.get("reportedAt") or "")[:10], link, sev=sev, fixed=fixed,
                       ids=ids + [a["advisoryId"]], cves=cves(a.get("cve") or ""), mention=bool(CVE.search(json.dumps(a))),
                       nologin=no_login(a.get("title"))))
    return out, total


def packagist(today, tmp, mem):
    start = int((dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=MAIN_DAYS + 5)).timestamp())
    return parse_packagist(fetch_json(f"https://packagist.org/api/security-advisories/?updatedSince={start}")[0])


# 3. RustSec -------------------------------------------------------------------------------------------------------

def parse_rustsec(text, path=""):
    m = re.search(r"```toml\s*\n(.*?)```", text, re.S)
    t = tomllib.loads(m[1])
    a = t["advisory"]
    if a.get("withdrawn") or a.get("informational") or "malicious" in a.get("categories", []) or "malicious code" in text[m.end():m.end() + 300].lower():
        return None
    title = re.search(r"^#\s+(.*)", text[m.end():], re.M)
    known = a.get("aliases", []) + a.get("related", [])
    score = cvss3(a.get("cvss", ""))
    return rec(a["package"], (title[1] if title else a["id"]).replace("`", ""), str(a["date"]), f"https://rustsec.org/advisories/{a['id']}.html",
               sev=band(score) if score else "", score=score or "", fixed=versions(t.get("versions", {}).get("patched")),
               ids=ghsas(" ".join(a.get("aliases", []))) + [a["id"]], cves=cves(" ".join(a.get("aliases", []))),
               mention=bool(CVE.search(text) or cves(" ".join(known))), nologin=no_login(title[1] if title else "", text[m.end():]))


def files(repo, tmp, patterns, parse, keep):
    d = clone(repo, tmp / repo.replace("/", "_"))
    paths = [p for pat in patterns for p in sorted(d.glob(pat)) if p.is_file() and not p.is_symlink()]
    out, bad = [], 0
    for p in paths:
        try:
            r = parse(p.read_text("utf-8", "replace"), str(p.relative_to(d)))
        except (ValueError, KeyError, TypeError, AttributeError, yaml.YAMLError):
            bad += 1
            continue
        if r and r["date"] >= keep:
            out.append(r)
    if bad > max(5, len(paths) // 10):
        raise FeedError(f"{bad} of {len(paths)} files could not be read; the format may have changed")
    return out, len(paths)


def rustsec(today, tmp, mem):
    return files("rustsec/advisory-db", tmp, ["crates/*/RUSTSEC-*.md", "rust/*/RUSTSEC-*.md"], parse_rustsec, since(today, MAIN_DAYS))


# 4. RubySec -------------------------------------------------------------------------------------------------------

def parse_rubysec(text, path):
    y = yaml.safe_load(text)
    score = y.get("cvss_v4") or y.get("cvss_v3") or ""
    ids = ghsas(f"GHSA-{y['ghsa']}") if y.get("ghsa") else ghsas(path)
    named = cves(f"CVE-{y['cve']}") if y.get("cve") else []
    return rec(y.get("gem") or y.get("engine") or y.get("library"), y.get("title"), str(y["date"])[:10],
               https(y.get("url")) or f"https://github.com/rubysec/ruby-advisory-db/blob/master/{path}", sev=band(score) if score else "", score=score,
               fixed=versions(y.get("patched_versions")), ids=ids + ([] if ids else [Path(path).stem]), cves=named,
               mention=bool(CVE.search(text)), nologin=no_login(y.get("title"), y.get("description")))


def rubysec(today, tmp, mem):
    return files("rubysec/ruby-advisory-db", tmp, ["gems/*/*.yml", "rubies/*/*.yml"], parse_rubysec, since(today, MAIN_DAYS))


# 5. OCaml ---------------------------------------------------------------------------------------------------------

def parse_ocaml(text, path=""):
    head, _, rest = text.partition("```")[2].partition("```")
    if re.search(r"^withdrawn:", head, re.M):
        return None
    get = lambda k: (re.search(rf"^{k}:\s*(.+)", head, re.M) or [None, ""])[1]
    ident = get("id").strip('" ')
    affected = (re.search(r"^affected:(.*?)(?=^\w+:|\Z)", head, re.M | re.S) or [None, ""])[1]
    title = re.search(r"^#\s+(.*)", rest, re.M)
    sev = re.match(r'"([\d.]+) \((\w+)\)', get("severity_score"))
    alias = (re.search(r"^aliases:\s*\[(.*?)\]", head, re.M | re.S) or [None, ""])[1]
    name = re.search(r'"([^"]+)"', affected) or re.search(r'https://github\.com/[^/"]+/([^/"]+?)(?:\.git)?"', head)
    return rec(name[1], title[1], get("published").strip('" ')[:10],
               f"https://github.com/ocaml/security-advisories/blob/main/{path}", sev=sev[2].lower() if sev and sev[2].lower() != "none" else "",
               score=sev[1] if sev else "", fixed=", ".join(dict.fromkeys(re.findall(r'<\s*"([^"]+)"', affected))),
               ids=ghsas(alias) + [ident], cves=cves(alias), mention=bool(CVE.search(text)), nologin=no_login(title[1], rest))


def ocaml(today, tmp, mem):
    return files("ocaml/security-advisories", tmp, ["advisories/*/OSEC-*.md"], parse_ocaml, since(today, MAIN_DAYS))


# 6. Debian temporary names ----------------------------------------------------------------------------------------

def parse_debian(page, packages):
    sections = page.split("<h2>")[1:]
    rows = [(n, untag(d), "unfixed" in s[:40].lower()) for s in sections
            for n, d in re.findall(r'<a href="/tracker/(TEMP-[0-9A-F-]+)">[^<]*</a></td><td>(.*?)</td>', s, re.S)]
    out, seen = [], set()
    for name, desc, unfixed in rows:
        if name in seen:
            continue
        seen.add(name)
        ids, pkgs = ghsas(desc), packages.get(name) or []
        text = clean(re.sub(r"^[\s:,;–-]+", "", re.sub(GHSA.pattern + r"\s*:?", "", desc, flags=re.I)))
        bare = not text or bool(re.fullmatch(r"[A-Z]+(?:-[A-Z]+)*-\d{4}-\d+", text))
        out.append(rec(", ".join(pkgs[:3]) or "Debian package", f"Debian lists this only as {clean(desc)}" if bare else text, "",
                       f"https://security-tracker.debian.org/tracker/{name}", ids=ids, cves=cves(desc), mention=bool(CVE.search(desc)),
                       match="deb:" + ",".join(pkgs) + "|" + re.sub(r"\W+", " ", desc).strip().lower(), unfixed=unfixed, bare=bare,
                       fixed="No fix in Debian yet" if unfixed else "", nologin=no_login(desc)))
    return out, len(out)


def debian(today, tmp, mem):
    base = "https://security-tracker.debian.org/tracker/data/"
    page = fetch(base + "fake-names")[0].decode("utf-8", "replace")
    names = set(re.findall(r'/tracker/(TEMP-[0-9A-F-]+)"', page))
    known = {n: p for n, p in mem.get("packages", {}).items() if n in names}
    if names - set(known):  # the page has no package names; Debian's own JSON does. Fetched only when a name is new.
        data = fetch_json(base + "json", limit=250_000_000, timeout=120)[0]
        found = {}
        for pkg, issues in data.items():
            for n in issues:
                if n in names:
                    found.setdefault(n, []).append(pkg)
        known.update(found)
    mem["packages"] = known
    return parse_debian(page, known)


# 7. OpenBSD errata ------------------------------------------------------------------------------------------------

def parse_openbsd(page, release):
    out = []
    for m in re.finditer(r'<li id="(p(\d+)_(\w+))">\s*<strong>\d+: SECURITY FIX: (\w+ \d+, \d{4})</strong>(.*?)(?=<li id="p\d|\Z)', page, re.S):
        slug, num, word, day, rest = m.groups()
        text = clean(untag(re.sub(r"^.*?</i>\s*(?:<br>)?", "", re.split(r'<a href="[^"]*\.patch', rest)[0], flags=re.S)), 2000)
        out.append(rec(f"OpenBSD {release}", text, dt.datetime.strptime(day, "%B %d, %Y").date().isoformat(),
                       f"https://www.openbsd.org/errata{release.replace('.', '')}.html#{slug}", fixed=f"OpenBSD {release} patch {num}",
                       match=f"openbsd:{release}:{slug}", twin=f"openbsd:{word}:{day}", cves=cves(rest), ids=ghsas(rest), nologin=no_login(text)))
    if not out:
        raise FeedError(f"no security fixes found on the {release} page")
    return out


def openbsd(today, tmp, mem):
    out, n = [], 80
    while n < 110:
        try:
            page = fetch(f"https://www.openbsd.org/errata{n}.html")[0].decode("utf-8", "replace")
        except NotFound:
            break
        try:
            out += parse_openbsd(page, f"{n // 10}.{n % 10}")
        except FeedError:
            if n == 80:
                raise  # a brand-new release has no fixes yet, but 8.0 does
        n += 1
    return out, len(out)


# 8. OSS-Fuzz ------------------------------------------------------------------------------------------------------

def parse_fuzz(text, path):
    y = yaml.safe_load(text)
    if y.get("withdrawn"):
        return None
    levels = {str((a.get("ecosystem_specific") or {}).get("severity") or "").upper() for a in y["affected"]}
    if "HIGH" not in levels:
        return None
    a = y["affected"][0]
    fix = next((e["fixed"] for r in a.get("ranges") or [] for e in r.get("events") or [] if "fixed" in e), "")
    return rec(a["package"]["name"], y.get("summary"), str(y["published"])[:10], f"https://github.com/google/oss-fuzz-vulns/blob/main/{path}", sev="high",
               fixed=f"commit {fix[:12]}" if fix else "", ids=[y["id"]], cves=cves(" ".join(y.get("aliases") or [])), mention=bool(CVE.search(text)), fuzz=True)


def ossfuzz(today, tmp, mem):
    d = clone("google/oss-fuzz-vulns", tmp / "fuzz")
    names = sorted(str(p.relative_to(d)) for p in d.glob("vulns/*/OSV-*.yaml") if p.is_file() and not p.is_symlink())
    keep = since(today, MAIN_DAYS)
    want = [n for n in names if n.rsplit("OSV-", 1)[1][:4] >= keep[:4]]
    out = [parse_fuzz((d / n).read_text("utf-8"), n) for n in want]
    return [r for r in out if r and r["date"] >= keep], len(names)


# 9. Metasploit ----------------------------------------------------------------------------------------------------

FLAW = re.compile(r"vulnerab|flaw|bypass|injection|overflow|unrestricted|sandbox|deseriali|traversal|use.after.free|\bRCE\b|poison|out.of.bounds", re.I)
NOT_FLAW = re.compile(r"intended functionality|not a patched CVE|documents this feature|social engineering|persistence|clickfix", re.I)
EXPLOIT_LINK = re.compile(r"exploit|poc\b|/blob/|/raw/|gist\.|packetstorm|0day|metasploit|proof.of.concept", re.I)
ADVISORY_LINK = re.compile(r"advisor|security-update|securite|release-notes|bulletin", re.I)
CUT = re.compile(r"\s+(?:(?:un|pre-?)?auth\w*|arbitrary|remote|command|code|sql|rce|sandbox|file|path|directory|stack|heap|buffer|deseriali\w*|local|privilege|session|autosave|json|\(?cve)\b.*", re.I)


def parse_metasploit(data, keep, skip):
    out = []
    for path, m in data.items():
        full = m.get("fullname") or path
        if m.get("type") != "exploit" or (m.get("disclosure_date") or "") < keep:
            continue
        refs, desc = m.get("references") or [], m.get("description") or ""
        everything = f"{full} {m['name']} {desc}"
        if "/persistence/" in full or "handler" in full or re.search(r"\bgeneric\b", m["name"], re.I) or full in skip or NOT_FLAW.search(everything) or not FLAW.search(everything):
            continue
        ids = ghsas(" ".join(refs))
        urls = sorted((https(r[4:]) for r in refs if r.startswith("URL-")), key=lambda u: not ADVISORY_LINK.search(u))  # security notices first
        repo = next((u for u in urls if re.fullmatch(r"https://github\.com/(?!advisories/)[\w.-]+/[\w.-]+/?", u) and not EXPLOIT_LINK.search(u) and not CVE.search(u)), "")
        link = f"{repo.rstrip('/')}/security/advisories/{ids[0]}" if ids and repo else next((u for u in urls if u and not EXPLOIT_LINK.search(u) and u != repo), "")
        if not link:
            continue  # no advisory to point to
        out.append(rec(CUT.sub("", m["name"]), m["name"], m["disclosure_date"], link, ids=ids, cves=cves(" ".join(refs)), match="msf:" + full,
                       mention=bool(CVE.search(" ".join(refs) + desc)), exploit=True, nologin=no_login(m["name"], desc)))
    return out, len(data)


def metasploit(today, tmp, mem):
    data = fetch_json("https://raw.githubusercontent.com/rapid7/metasploit-framework/master/db/modules_metadata_base.json", limit=80_000_000)[0]
    return parse_metasploit(data, since(today, MSF_DAYS), json.loads((ROOT / "config/metasploit_skip.json").read_text("utf-8")))


# 10 and 11: separate sections -------------------------------------------------------------------------------------

def parse_zdi(body):
    if re.search(rb"<!(?:DOCTYPE|ENTITY)", body, re.I):
        raise FeedError("unexpected XML declarations")
    out = []
    for i in ET.fromstring(body).iter("item"):
        t, d = i.findtext("title") or "", i.findtext("description") or ""
        date = re.search(r"vendor on: (\d{4}-\d\d-\d\d)", d)
        score = re.search(r"CVSS score (\d+(?:\.\d)?)", d)
        if date:
            out.append({"vendor": clean(t.partition(": ")[2], 80), "score": score[1] if score else "", "date": date[1]})
    return sorted(out, key=lambda r: r["date"], reverse=True), len(out)


def zdi(today, tmp, mem):
    try:
        return parse_zdi(fetch("https://www.zerodayinitiative.com/rss/upcoming/")[0])
    except ET.ParseError as e:
        raise FeedError(f"bad XML: {e}") from None


def parse_oss(page, year, month, keep):
    out, total = [], 0
    for num, subject in re.findall(r'<li><a href="(\d+/\d+)">(.*?)</a>', page, re.S):
        total += 1
        s, date = clean(untag(subject)), f"{year}-{month:02}-{int(num.split('/')[0]):02}"
        if date >= keep and re.search(r"\bno cve\b|\bwithout (?:a )?cve\b|\bcve requests?\b", s, re.I):
            out.append({"subject": s, "date": date, "link": f"https://www.openwall.com/lists/oss-security/{year}/{month:02}/{num}"})
    return out, total


def oss(today, tmp, mem):
    out, total = [], 0
    for d in (today, today.replace(day=1) - dt.timedelta(days=1)):
        try:
            page = fetch(f"https://www.openwall.com/lists/oss-security/{d.year}/{d.month:02}/")[0].decode("utf-8", "replace")
        except NotFound:
            if d == today:
                continue  # no messages yet this month
            raise FeedError("last month's page is missing") from None
        r, n = parse_oss(page, d.year, d.month, since(today, 14))
        out, total = out + r, total + n
    threads = {}
    for r in sorted(out, key=lambda r: (r["date"], int(r["link"].rsplit("/", 1)[1]))):  # one line per thread: its first message
        threads.setdefault(re.sub(r"^(?:re|fwd?):\s*", "", r["subject"], flags=re.I).lower(), r)
    return list(threads.values())[::-1], total


SOURCES = {  # id: (reader, name, home page, why people overlook it)
    "freebsd": (vuxml, "FreeBSD VuXML", "https://vuxml.freebsd.org/", "FreeBSD's own list of flaws in the software it packages. Many people assume it only matters to FreeBSD users, but the same software runs on Linux and Windows."),
    "packagist": (packagist, "Packagist", "https://packagist.org/", "The PHP package site collects advisories straight from maintainers' repositories, often before anyone else has them. Only high and critical ones are shown here."),
    "rustsec": (rustsec, "RustSec", "https://rustsec.org/", "The Rust community's advisory list. It uses its own numbers and does not wait for a CVE."),
    "rubysec": (rubysec, "RubySec", "https://rubysec.com/", "Volunteers record flaws in Ruby gems, including ones that only a changelog mentions."),
    "ocaml": (ocaml, "OCaml advisories", "https://github.com/ocaml/security-advisories", "A small list for a small language, so few security tools read it."),
    "debian": (debian, "Debian temporary names", "https://security-tracker.debian.org/tracker/data/fake-names", "Debian gives a flaw a temporary name when it has no CVE. The names change, so tools ignore them."),
    "openbsd": (openbsd, "OpenBSD errata", "https://www.openbsd.org/errata.html", "OpenBSD publishes fixes as short notes on a web page, often without asking for a CVE."),
    "ossfuzz": (ossfuzz, "Google OSS-Fuzz", "https://github.com/google/oss-fuzz-vulns", "Machines find and report these bugs in open source software, and most are fixed without a CVE. Only high severity ones are shown."),
    "metasploit": (metasploit, "Metasploit", "https://github.com/rapid7/metasploit-framework", "A public attack tool. When a module has no CVE, the exploit is public but a CVE scanner sees nothing."),
    "zdi": (zdi, "Zero Day Initiative", "https://www.zerodayinitiative.com/advisories/upcoming/", "Flaws reported to vendors that are not public yet. Shown only in the waiting room."),
    "oss": (oss, "oss-security mailing list", "https://www.openwall.com/lists/oss-security/", "Open source security news arrives here as email, which scanners do not read."),
}
