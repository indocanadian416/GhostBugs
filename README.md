# GhostBugs

**Real security flaws with no CVE number.**

**Live:** https://indocanadian416.github.io/GhostBugs/

Many scanners only look for CVE numbers. A flaw that never received one is invisible to them, even when it is public, fixed and documented. GhostBugs gathers those flaws from places few people check, and lets you filter them by the software you run. What you type stays in your browser.

> A CVE may exist that we did not find. Always check the original.

## What counts

- No CVE in the source's own record, in [GitHub's advisory database](https://github.com/github/advisory-database) or in [OSV](https://osv.dev/). If those two cannot be reached, new entries say "CVE check pending".
- Every listed flaw is checked again on each run. When a CVE appears, the flaw moves to "Got its number".
- The same flaw from several sources is one card. Several flaws fixed in one release are one card too, so the big number counts cards.
- The list covers 90 days, or 18 months for Metasploit entries. Older ones go to `archive.json`.
- Severity, fixed version and "No login needed" are shown only when the source states them. A CVSS score or vector from the source is turned into the standard word (7.0 and up is "High").

## Where the data comes from

FreeBSD VuXML, Packagist, RustSec, RubySec, OCaml, Debian temporary names, OpenBSD errata, Google OSS-Fuzz and Metasploit, plus separate sections for the Zero Day Initiative and the oss-security mailing list. Addresses, terms and credit are in [docs/SOURCES.md](docs/SOURCES.md).

One GitHub Action collects every 6 hours. No paid services, keys or accounts, and no AI. If a source fails, returns nothing or suddenly shrinks by more than half, its last good copy stays and the page shows its age. If every source fails, the live site is left alone.

Saved data is on the [`data` branch](https://github.com/indocanadian416/GhostBugs/tree/data).

## Fork and run it

1. Fork this repository (only the `main` branch, unless you also want the saved history).
2. In **Settings → Pages**, set **Source** to **GitHub Actions**.
3. In the **Actions** tab, enable workflows, open **Update** and choose **Run workflow**.

Your copy is then at `https://<you>.github.io/<repository>/`.

To try it on your computer you need Python 3.12 or later and git:

```sh
pip install -r requirements.txt
python -m unittest discover tests
python -m ghostbugs.collect --data databranch     # takes about a minute
python -m ghostbugs.build --data databranch --out _site
python -m http.server -d _site 8000               # open http://localhost:8000
```

## Licence

Code: MIT © 2026 Pratik. The Barlow Semi Condensed font is under the [SIL Open Font License](site/assets/fonts/OFL.txt). Advisory data belongs to its sources, under the terms in [docs/SOURCES.md](docs/SOURCES.md).

Created by [Pratik](https://github.com/indocanadian416). Independent and not affiliated with any source.
