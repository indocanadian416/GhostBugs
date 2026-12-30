"""Collect every source, check for CVE numbers and save the result: python -m ghostbugs.collect --data databranch"""
import argparse
import concurrent.futures as cf
import datetime as dt
import hashlib
import json
import re
import sys
import tempfile
from pathlib import Path

from . import check as checker
from .sources import MAIN_DAYS, MSF_DAYS, SOURCES, since

LISTS = {"zdi", "oss"}          # separate sections, never the main list
ROLLING = {"oss"}               # the total naturally drops at the start of a month
LEVELS = ["", "low", "medium", "high", "critical"]
COMMON = {"core", "api", "client", "admin", "common", "utils", "server", "framework", "cms", "app", "plugin"}


def keys(r):
    """What identifies the flaws in a record: every GHSA ID, otherwise the source's own ID or a description match."""
    g = [i for i in r["ids"] if i.startswith("GHSA")]
    return g or r["ids"][:1] or [r["match"]]


def gather(state, now, tmp, sources=SOURCES):
    """Read every source on its own. A failed, empty or suddenly shrunken source keeps its last good copy."""
    today, saved, mem = now.date(), state.setdefault("sources", {}), state.setdefault("mem", {})

    def attempt(sid):
        return sources[sid][0](today, tmp, mem)

    worked = 0
    with cf.ThreadPoolExecutor(6) as pool:
        jobs = {sid: pool.submit(attempt, sid) for sid in sources}
        for sid, job in jobs.items():
            old = saved.get(sid)
            try:
                records, total = job.result()
                if not total:
                    raise ValueError("returned nothing")
                if old and sid not in ROLLING and total * 2 < old["total"]:
                    raise ValueError(f"shrank from {old['total']} to {total}")
            except Exception as e:  # any problem in one source must not stop the others
                print(f"::warning::{sid}: {type(e).__name__}: {e}", file=sys.stderr)
                saved[sid] = {**(old or {"records": [], "total": 0, "ok_at": None}), "working": False}
                continue
            if sid not in LISTS:
                keep = since(today, MSF_DAYS if sid == "metasploit" else MAIN_DAYS)
                records = [r for r in records if not r["date"] or r["date"] >= keep]
            saved[sid] = {"records": records, "total": total, "ok_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"), "working": True,
                          "first_ok": (old or {}).get("first_ok") or today.isoformat()}
            worked += 1
    return worked


def select(state, today, check, tmp):
    """Apply the CVE rule. Returns the records that qualify, each with the flaws in it that still have no number."""
    seen, numbered = state.setdefault("seen", {}), state.setdefault("numbered", [])
    known = state.setdefault("known", {})  # IDs already found to have a CVE or to be withdrawn, so a checker outage cannot bring them back
    done = {n["key"] for n in numbered}
    records = [{**r, "src": sid} for sid, s in state["sources"].items() if sid not in LISTS for r in s["records"]]
    clean = [r for r in records if not r["cves"] and not r.get("mention")]
    ids = list(dict.fromkeys(i for r in clean for i in r["ids"] if checker.CHECKABLE.fullmatch(i) and i not in known))
    facts, status = check(ids, [k for k in seen if k.startswith("GHSA") and k not in ids and k not in known], tmp)
    for i, f in facts.items():
        if f["cves"] or f["withdrawn"]:
            known[i] = f["cves"]

    # A CVE from a checker, or from a source record that is about exactly this one flaw.
    named = {k: c for k, c in known.items() if c}
    for r in records:
        if r["cves"] and len(keys(r)) == 1:
            named.setdefault(keys(r)[0], r["cves"])
    for k in [k for k in seen if k in known or k in named]:
        s = seen.pop(k)
        if k in named and s["verified"] and k not in done:
            days = (today - dt.date.fromisoformat(s["first"])).days
            numbered.append({"key": k, "cve": ", ".join(named[k][:3]), "product": s["product"], "title": s["title"], "link": s["link"],
                             "listed": s["first"], "found": today.isoformat(), "days": days})
            done.add(k)

    out = []
    for r in clean:
        ghsa = [i for i in r["ids"] if i.startswith("GHSA")]
        if any(i in known for i in r["ids"] if i not in ghsa):
            continue
        left = [k for k in keys(r) if k not in known and k not in named and k not in done]
        if not left:
            continue
        look = [i for i in r["ids"] if i in facts and (i in left or i not in ghsa)]
        r = {**r, "ids": [i for i in r["ids"] if i in left or i not in ghsa], "keys": left, "partial": len(left) < len(keys(r))}
        for k in left:
            # A flaw first listed under a source's own ID keeps its history when it gets a GHSA ID.
            old = next((seen.pop(i) for i in [*r["ids"], r.get("match")] if i in seen and i not in left), None)
            s = seen.setdefault(k, old or {"first": today.isoformat(), "base": state["sources"][r["src"]].get("first_ok") == today.isoformat(), "verified": False})
            s["verified"] = s["verified"] or all(facts[i]["done"] for i in look)
            s.update(product=r["product"], title=r["title"], link=r["link"], date=r["date"] or s.get("date") or s["first"], kind="published" if r["date"] else s.get("kind", "seen"))
            if facts.get(k, {}).get("github") is not None:
                s["github"] = facts[k]["github"]
            if facts.get(k, {}).get("summary"):
                s["summary"] = facts[k]["summary"]
        out.append(r)
    return out, status


def norm(name):
    return re.sub(r"[^a-z0-9]", "", name.lower().rsplit("/", 1)[-1])


def same_release(a, b):
    """Same product, same fixed version, close dates."""
    if not a["fixed"] or a["fixed"] != b["fixed"] or not a["date"] or not b["date"] or "debian" in (a["src"], b["src"]):
        return False
    if abs((dt.date.fromisoformat(a["date"]) - dt.date.fromisoformat(b["date"])).days) > 7:
        return False
    if a["src"] == b["src"]:
        return a["product"].lower() == b["product"].lower()
    return norm(a["product"]) == norm(b["product"]) and norm(a["product"]) not in COMMON


def merge(records):
    """Group records that are the same flaw, or several flaws fixed in one release."""
    parent = list(range(len(records)))

    def root(i):
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    first, versions = {}, {}
    for i, r in enumerate(records):
        for k in [*r["keys"], *([r["twin"]] if r.get("twin") else [])]:
            parent[root(i)] = root(first.setdefault(k, i))
        if r["fixed"]:
            for j in versions.setdefault((norm(r["product"]), r["fixed"]), []):
                if same_release(r, records[j]):
                    parent[root(i)] = root(j)
            versions[norm(r["product"]), r["fixed"]].append(i)
    groups = {}
    for i, r in enumerate(records):
        groups.setdefault(root(i), []).append(r)
    return list(groups.values())


def card(group, seen):
    dated = [r for r in group if r["date"]]
    flaws = {}
    for r in sorted(group, key=lambda r: (bool(r.get("bare")), len(r["keys"]), r["src"] == "debian")):
        for k in r["keys"]:
            f = flaws.setdefault(k, {"title": r["title"], "link": r["link"], "sev": "", "score": "", "own": len(r["keys"]) == 1 and not r.get("bare")})
            if LEVELS.index(r["sev"]) > LEVELS.index(f["sev"]):
                f["sev"], f["score"] = r["sev"], r["score"]
    for k, f in flaws.items():
        if not f.pop("own") and seen[k].get("summary"):
            f["title"] = seen[k]["summary"]
    # One advisory can appear without a GHSA ID in one source and with it in another; twins share one line.
    listed = sorted({(f["title"], f["link"]): f for f in flaws.values()}.values(), key=lambda f: -LEVELS.index(f["sev"]))
    top, best = listed[0], max(group, key=lambda r: (bool(r["date"]), r["src"] != "metasploit" or len(group) == 1, not r.get("bare")))
    products = list(dict.fromkeys(r["product"] for r in [best, *group]))
    fixed = list(dict.fromkeys(r["fixed"] for r in sorted(group, key=lambda r: r["src"] == "debian") if r["fixed"] and (r["src"] != "debian" or not dated)))
    sources = {}
    for r in group:
        sources.setdefault(r["src"], r["link"])
    all_keys = [k for r in group for k in r["keys"]]
    ghsa = [k for k in all_keys if k.startswith("GHSA")]
    c = {"id": hashlib.sha256(min(all_keys).encode()).hexdigest()[:12], "product": products[0], "also": products[1:6], "title": top["title"],
         "date": min(r["date"] for r in dated) if dated else min(seen[k]["first"] for k in all_keys), "sev": top["sev"], "score": top["score"],
         "fixed": "; ".join(fixed[:3]) or "See the advisory", "ids": list(dict.fromkeys(i for r in group for i in r["ids"]))[:40],
         "first": min(seen[k]["first"] for k in all_keys), "sources": [[s, link] for s, link in sources.items()], "link": top["link"]}
    if len(listed) > 1:
        c["flaws"] = [[f["title"], f["link"], f["sev"]] for f in listed]
    flags = {"seen": not dated, "exploit": any(r.get("exploit") for r in group), "nologin": any(r.get("nologin") for r in group), "fuzz": any(r.get("fuzz") for r in group),
             "nogh": bool(ghsa) and all(seen[k].get("github") is False for k in ghsa), "pending": any(not seen[k]["verified"] for k in all_keys),
             "partial": any(r["partial"] for r in group), "base": all(seen[k]["base"] for k in all_keys)}
    return {**c, **{k: 1 for k, v in flags.items() if v}}


def assemble(state, records, status, now):
    today, seen = now.date(), state["seen"]
    keep = since(today, MAIN_DAYS)
    main, later = [], []
    for r in records:
        if r["date"]:
            main.append(r)
        elif min(seen[k]["first"] for k in r["keys"]) >= keep and (r.get("unfixed") or not all(seen[k]["base"] for k in r["keys"])):
            main.append(r)
        else:
            later.append(r)  # Debian names that were already closed or are over 90 days on our list
    dated = {k for r in main if r["date"] for k in r["keys"]}
    main += [r for r in later if dated & set(r["keys"])]
    cards = [card(g, seen) for g in merge(main)]
    # Newest first. Names already on Debian's undated list when we started are not news, so they come last.
    cards.sort(key=lambda c: (not (c.get("seen") and c.get("base")), c["date"], LEVELS.index(c["sev"]), c["id"]), reverse=True)
    current = {k for r in main for k in r["keys"]}
    archive = sorted(({"product": s["product"], "title": s["title"], "link": s["link"], "date": s["date"], "dated": s["kind"], "first": s["first"], "id": k}
                      for k, s in seen.items() if k not in current), key=lambda a: (a["date"], a["id"]), reverse=True)
    src = state["sources"]
    listing = [{"id": sid, "name": name, "home": home, "why": why, "working": src[sid]["working"], "ok_at": src[sid]["ok_at"],
                "count": len(src[sid]["records"]) if sid in LISTS else sum(any(s[0] == sid for s in c["sources"]) for c in cards)}
               for sid, (_, name, home, why) in SOURCES.items()]
    data = {"updated": now.strftime("%Y-%m-%dT%H:%M:%SZ"), "count": len(cards), "cards": cards, "numbered": sorted(state["numbered"], key=lambda n: n["found"], reverse=True),
            "waiting": src["zdi"]["records"], "mail": [m for m in src["oss"]["records"] if m["date"] >= since(today, 14)], "sources": listing,
            "checkers": status, "archived": len(archive)}
    return data, {"updated": data["updated"], "entries": archive}


def dump(path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, separators=(",", ":")) + "\n", "utf-8")


def run(folder, now=None, sources=SOURCES, check=checker.check):
    now = now or dt.datetime.now(dt.timezone.utc)
    path = folder / "state.json"
    state = json.loads(path.read_text("utf-8")) if path.exists() else {}
    with tempfile.TemporaryDirectory() as tmp:
        if not gather(state, now, Path(tmp), sources):
            raise SystemExit("::error::Every source failed. Nothing was changed; the live site stays as it is.")
        records, status = select(state, now.date(), check, Path(tmp))
    data, archive = assemble(state, records, status, now)
    folder.mkdir(parents=True, exist_ok=True)
    for name, value in (("state.json", state), ("data.json", data), ("archive.json", archive)):
        dump(folder / name, value)
    return data


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", type=Path, required=True)
    d = run(ap.parse_args().data)
    print(f"{d['count']} entries, {len(d['numbered'])} got a number, {d['archived']} archived, checkers {d['checkers']}")
    for s in d["sources"]:
        print(f"  {s['name']}: {s['count']}{'' if s['working'] else ' (last good copy)'}")
