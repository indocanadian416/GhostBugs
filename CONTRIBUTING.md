# Contributing

Issues and pull requests are welcome.

- **Wrong entry, or a CVE already exists?** Open an issue with the product, the advisory link and the CVE.
- **New source?** It must be public, free, allowed by its terms and list flaws without a CVE. Add a reader and a line in `SOURCES` in `ghostbugs/sources.py`, a small offline test, and credit in `docs/SOURCES.md`.
- **A Metasploit module that is not a product flaw?** Add it with a reason to `config/metasploit_skip.json`.

Keep it small: Python standard library plus PyYAML, plain HTML, CSS and JavaScript. Never guess a severity, a fix or a date. Run `python -m unittest discover tests` before sending a change.
