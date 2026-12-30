"""The two places every identifier is looked up in, to see whether a CVE already exists. They are checkers, not sources."""
import concurrent.futures as cf
import json
import re
import sys
import time

from .net import FeedError, NotFound, checkout, clone, fetch_json, git
from .sources import CVE, clean

CHECKABLE = re.compile(r"(?:GHSA|RUSTSEC|OSEC|OSV)-[\w-]+")


def _facts(j):
    return {"cves": sorted({a.upper() for a in j.get("aliases") or [] if CVE.fullmatch(a)}), "withdrawn": bool(j.get("withdrawn")),
            "summary": clean(j.get("summary"))}


def github(ids, tmp):
    """{id: facts or None}. None means GitHub's database does not have it. File names are listed first, then only the needed files are read."""
    d = clone("github/advisory-database", tmp / "ghad", names_only=True)
    paths = {n.rsplit("/", 1)[1][:-5]: n for n in git("ls-tree", "-r", "--name-only", "HEAD", "advisories", cwd=d).splitlines() if n.endswith(".json")}
    if len(paths) < 100_000:
        raise FeedError("GitHub's database looks incomplete")
    checkout(d, [paths[i] for i in ids if i in paths])
    return {i: _facts(json.loads((d / paths[i]).read_text("utf-8"))) if i in paths else None for i in ids}


def osv(ids, seconds=240):
    """{id: facts or None} for every id that could be looked up in the time allowed. An id left out was not checked."""
    end, out = time.monotonic() + seconds, {}

    def one(i):
        if time.monotonic() > end:
            return
        try:
            out[i] = _facts(fetch_json(f"https://api.osv.dev/v1/vulns/{i}", timeout=20)[0])
        except NotFound:
            out[i] = None
        except FeedError:
            pass

    with cf.ThreadPoolExecutor(20) as pool:
        list(pool.map(one, ids))
    return out


def check(ids, archived, tmp):
    """Look up ids in both checkers, and archived ones in GitHub's only. Returns {id: {cves, withdrawn, summary, github, done}} and which checkers worked."""
    ghsa = [i for i in [*ids, *archived] if i.startswith("GHSA")]
    with cf.ThreadPoolExecutor(1) as pool:  # both checkers at the same time
        second = pool.submit(osv, ids)
        try:
            gh, gh_ok = github(ghsa, tmp), True
        except (FeedError, OSError, ValueError) as e:
            print(f"::warning::GitHub Advisory Database: {e}", file=sys.stderr)
            gh, gh_ok = {}, False
        found = second.result()
    out = {}
    for i in {*ids, *archived}:
        both = [f for f in (gh.get(i), found.get(i)) if f]
        out[i] = {"cves": sorted({c for f in both for c in f["cves"]}), "withdrawn": any(f["withdrawn"] for f in both),
                  "summary": next((f["summary"] for f in both if f["summary"]), ""),
                  "github": (gh[i] is not None) if i in gh else None, "done": (i in found or bool((gh.get(i) or {}).get("cves"))) and (i in gh or not i.startswith("GHSA"))}
    missed = sum(not out[i]["done"] for i in ids)
    return out, {"github": gh_ok, "osv": not ids or len(found) > 0, "missed": missed}
