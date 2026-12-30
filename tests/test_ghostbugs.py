"""Offline tests on small made-up samples."""
import contextlib
import datetime as dt
import io
import tempfile
import unittest
from pathlib import Path

from ghostbugs import build, collect, sources
from ghostbugs.net import FeedError

NOW = dt.datetime(2026, 12, 30, 12, tzinfo=dt.timezone.utc)
A, B, C = "GHSA-2222-3333-4444", "GHSA-5555-6666-7777", "GHSA-8888-9999-cccc"


def rec(product, title, ghsa=None, **kw):
    return sources.rec(product, title, kw.pop("date", "2026-12-20"), "https://example.com/a", ids=[ghsa] if ghsa else [], match=title, **kw)


class Run(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.cve = {}

    def run_with(self, now=NOW, working=True, **lists):
        def reader(records):
            def read(today, tmp, mem):
                if records is None:
                    raise FeedError("down")
                return records, len(records)
            return read
        filler = {"zdi": [{"vendor": "V", "score": "7.8", "date": "2026-12-01"}], "oss": [{"subject": "s", "date": "2026-12-29", "link": "https://example.com"}]}
        lists = {**{s: [rec(s, f"{s} flaw", fixed=s)] for s in sources.SOURCES}, **filler, **lists}
        src = {s: (reader(lists[s]), *sources.SOURCES[s][1:]) for s in sources.SOURCES}

        def check(ids, archived, tmp):
            return {i: {"cves": self.cve.get(i, []), "withdrawn": False, "summary": "", "github": i in self.cve, "done": working} for i in [*ids, *archived]}, {"github": working, "osv": working}
        with contextlib.redirect_stderr(io.StringIO()):  # keep the made-up failures out of the workflow's warnings
            data = collect.run(self.dir, now, src, check)
        build.check(self.dir)
        return data

    def find(self, data, product):
        return [c for c in data["cards"] if c["product"] == product]

    def test_records_with_a_cve_are_left_out(self):
        self.cve = {B: ["CVE-2026-1111"]}
        data = self.run_with(rubysec=[rec("one", "a", A, cves=["CVE-2026-2222"]), rec("two", "b", B), rec("three", "c", C), rec("four", "d", mention=True)])
        self.assertEqual([len(self.find(data, p)) for p in ("one", "two", "three", "four")], [0, 0, 1, 0])

    def test_duplicates_merge(self):
        data = self.run_with(rubysec=[rec("tool", "Bug in tool", A, fixed="1.2")], packagist=[rec("vendor/tool", "The same bug", A, fixed="1.2", sev="high")],
                             freebsd=[rec("Other", "x", fixed="3.0"), rec("Other", "y", fixed="3.0", date="2026-12-22"), rec("Other", "z", fixed="3.0", date="2026-10-22")])
        tool = [c for c in data["cards"] if A in c["ids"]]
        self.assertEqual(len(tool), 1)
        self.assertEqual({s[0] for s in tool[0]["sources"]}, {"rubysec", "packagist"})
        self.assertEqual(sorted(len(c.get("flaws", [0])) for c in self.find(data, "Other")), [1, 2])

    def test_failed_empty_and_shrunken_sources_keep_old_data(self):
        self.run_with(rubysec=[rec("keep", "a", A)], rustsec=[rec("big", str(i)) for i in range(9)])
        data = self.run_with(NOW + dt.timedelta(hours=6), rubysec=None, rustsec=[rec("big", "0")], ocaml=[])
        self.assertEqual((len(self.find(data, "keep")), len(self.find(data, "big")), len(self.find(data, "ocaml"))), (1, 9, 1))
        self.assertEqual([s["id"] for s in data["sources"] if not s["working"]], ["rustsec", "rubysec", "ocaml"])
        before = (self.dir / "data.json").read_bytes()
        with self.assertRaises(SystemExit):
            self.run_with(**{s: None for s in sources.SOURCES})
        self.assertEqual((self.dir / "data.json").read_bytes(), before)

    def test_listed_flaw_gets_its_number(self):
        self.run_with(rubysec=[rec("late", "a", A)])
        self.cve = {A: ["CVE-2026-3333"]}
        data = self.run_with(NOW + dt.timedelta(days=5), rubysec=[rec("late", "a", A)])
        self.assertEqual(self.find(data, "late"), [])
        self.assertEqual([(n["cve"], n["days"]) for n in data["numbered"]], [("CVE-2026-3333", 5)])

    def test_pending_flaw_that_already_had_a_cve_is_dropped_quietly(self):
        self.assertTrue(self.find(self.run_with(working=False, rubysec=[rec("p", "a", A)]), "p")[0]["pending"])
        self.cve = {A: ["CVE-2026-4444"]}
        data = self.run_with(rubysec=[rec("p", "a", A)])
        self.assertEqual((self.find(data, "p"), data["numbered"]), ([], []))


class Readers(unittest.TestCase):
    def test_vuxml(self):
        def vuln(vid, refs, body="", extra=""):
            return f'''<vuln vid="{vid}"><topic>Tool -- &lt;script&gt;alert(1)&lt;/script&gt;</topic><affects><package><name>tool</name><range><lt>1.2,1</lt></range></package></affects>
            <description><body xmlns="http://www.w3.org/1999/xhtml">{body}</body></description><references>{refs}</references><dates><entry>2026-12-01</entry></dates>{extra}</vuln>'''
        some = f"<ul><li>First (CVE-2026-1111, {A})</li><li>{B}: Second flaw</li></ul>"
        out, _ = sources.parse_vuxml(vuln("1", "") + vuln("2", "<cvename>CVE-2026-1111</cvename>") + vuln("3", "", extra="<cancelled/>") + vuln("4", "<cvename>CVE-2026-1111</cvename>", some))
        self.assertEqual([(r["title"], r["cves"], r["ids"]) for r in out],
                         [("<script>alert(1)</script>", [], []), ("<script>alert(1)</script>", ["CVE-2026-1111"], []), ("Second flaw", [], [B])])
        self.assertEqual(out[0]["fixed"], "1.2")
        with self.assertRaises(FeedError):
            sources.parse_vuxml('<!DOCTYPE x [<!ENTITY a "b">]>')

    def test_only_https_links_and_only_stated_no_login(self):
        self.assertEqual([sources.https(u) for u in ("javascript:alert(1)", "http://a.b/", "https://a.b/c")], ["", "", "https://a.b/c"])
        self.assertEqual([sources.no_login(t) for t in ("An unauthenticated attacker can", "It is not exploitable by unauthenticated users", "Remote attacker")], [True, False, False])


if __name__ == "__main__":
    unittest.main()
