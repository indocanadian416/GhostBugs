# Sources, terms and credit

Checked on 30 December 2026. The collector identifies itself, reads each source at most once per run and keeps only short facts with a link to the original.

| Source | Address | What is used | Terms |
|---|---|---|---|
| FreeBSD VuXML | `raw.githubusercontent.com/freebsd/freebsd-ports/main/security/vuxml/vuln/<year>.xml` | This year and last year. Cancelled entries are skipped. When only some flaws in an advisory have a CVE, the others are used only if they are listed one by one. | BSD-style licence, © Jacques Vidrine and contributors |
| Packagist | `packagist.org/api/security-advisories/` | High and critical advisories where `cve` is null | Public API. Credit: Packagist.org, FriendsOfPHP and the maintainers |
| RustSec | `github.com/rustsec/advisory-db` | Not withdrawn, informational or malicious packages | CC0 1.0; entries imported from GitHub are CC BY 4.0 |
| RubySec | `github.com/rubysec/ruby-advisory-db` | Advisories without a CVE | Public domain, except old OSVDB text, which is not used |
| OCaml | `github.com/ocaml/security-advisories` | Advisories without a CVE | CC0 1.0 |
| Debian | `security-tracker.debian.org/tracker/data/fake-names`, and `/data/json` for package names when a name is new | TEMP names, matched on package and description. The page has no dates, so the date is when we first saw it. | Public tracker. Credit: Debian security team |
| OpenBSD | `www.openbsd.org/errata80.html` and newer | SECURITY FIX entries | Public pages. Credit: the OpenBSD project |
| Google OSS-Fuzz | `github.com/google/oss-fuzz-vulns` | HIGH severity only | CC BY 4.0, © Google |
| Metasploit | `raw.githubusercontent.com/rapid7/metasploit-framework/master/db/modules_metadata_base.json` | Exploit modules without a CVE, disclosed in the last 18 months, that target a product flaw and point to an advisory. Exploit code is never linked. Skipped modules: `config/metasploit_skip.json`. | BSD 3-Clause, © Rapid7 |
| Zero Day Initiative | `www.zerodayinitiative.com/rss/upcoming/` | Vendor, score and reported date, in the waiting room only. The feed holds the newest 200, not the full list. | Public RSS feed, © Trend Micro |
| oss-security | `www.openwall.com/lists/oss-security/<year>/<month>/` | Subject, date and link of messages that say "no CVE", "without CVE" or "CVE request". One line per thread. | Public archive, hosted by Openwall |

## Checkers

| Checker | Address | Terms |
|---|---|---|
| GitHub Advisory Database | `github.com/github/advisory-database` | CC BY 4.0, © GitHub |
| OSV | `api.osv.dev/v1/vulns/<ID>` | Free public API by Google; data keeps its own licences |

When a source names a flaw only by its ID, the summary comes from these two.

## Debian's older names

On the first day Debian's page already held over a thousand undated names, some many years old. Those with no fix in Debian are listed last, marked "On Debian's list before" that day, and never as new. The rest went straight to the archive. Names that appear later are dated the day we first see them.
