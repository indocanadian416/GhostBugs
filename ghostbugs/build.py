"""Check the saved data and put the site together: python -m ghostbugs.build --data databranch --out _site"""
import argparse
import json
import shutil
import sys
from pathlib import Path

from .sources import CVE, SOURCES, https

ROOT = Path(__file__).resolve().parent.parent


def check(folder):
    """Raise ValueError unless the data is complete and well formed."""
    data = json.loads((folder / "data.json").read_text("utf-8"))
    archive = json.loads((folder / "archive.json").read_text("utf-8"))
    cards = data["cards"]
    if not cards or data["count"] != len(cards):
        raise ValueError("the list is empty or its count is wrong")
    if [s["id"] for s in data["sources"]] != list(SOURCES) or len(archive["entries"]) != data["archived"]:
        raise ValueError("sources or archive do not match")
    if len({c["id"] for c in cards}) != len(cards):
        raise ValueError("an entry appears twice")
    for c in cards:
        links = [c["link"], *(s[1] for s in c["sources"]), *(f[1] for f in c.get("flaws", []))]
        if not c["product"] or not c["title"] or len(c["date"]) != 10 or not all(https(u) for u in links):
            raise ValueError(f"bad entry {c['id']}")
        if any(CVE.search(i) for i in c["ids"]):
            raise ValueError(f"entry {c['id']} has a CVE")
    return data


def build(folder, out):
    data = check(folder)
    shutil.rmtree(out, ignore_errors=True)
    shutil.copytree(ROOT / "site", out)
    (out / "data").mkdir()
    for name in ("data.json", "archive.json"):
        shutil.copy(folder / name, out / "data" / name)
    return data


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    a = ap.parse_args()
    try:
        print(f"Built {build(a.data, a.out)['count']} entries")
    except (OSError, ValueError, KeyError, TypeError) as e:
        sys.exit(f"::error::Build stopped, the last good site stays live: {e}")
