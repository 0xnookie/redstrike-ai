#!/usr/bin/env python3
"""spa_filter.py tests -- SPA/wildcard false-positive filter over content-discovery output."""
import io
import json
import pathlib
import sys
import unittest
from contextlib import redirect_stdout

HERE = pathlib.Path(__file__).resolve()
SCRIPTS = HERE.parents[1]
sys.path.insert(0, str(SCRIPTS))

import spa_filter as sf  # noqa: E402


def _ffuf(records):
    return json.dumps({"results": records})


class TestParse(unittest.TestCase):
    def test_ffuf(self):
        recs = sf.parse_records(_ffuf([{"url": "https://x/a", "status": 200, "length": 10}]))
        self.assertEqual(len(recs), 1)
        self.assertEqual(recs[0].status, 200)
        self.assertEqual(recs[0].length, 10)

    def test_httpx_jsonl_field_aliases(self):
        recs = sf.parse_records(json.dumps({"url": "https://x/a", "status-code": 403,
                                            "content_length": 55, "title": "Nope"}))
        self.assertEqual((recs[0].status, recs[0].length, recs[0].title), (403, 55, "Nope"))

    def test_feroxbuster_skips_non_response(self):
        txt = (json.dumps({"type": "statistics", "requests": 9}) + "\n"
               + json.dumps({"type": "response", "url": "https://x/a", "status": 200, "content_length": 3}))
        recs = sf.parse_records(txt)
        self.assertEqual(len(recs), 1)
        self.assertEqual(recs[0].url, "https://x/a")

    def test_tsv(self):
        recs = sf.parse_records("https://x/a\t200\t12\thome\nhttps://x/b\t404\t0")
        self.assertEqual(len(recs), 2)
        self.assertEqual(recs[0].title, "home")

    def test_empty(self):
        self.assertEqual(sf.parse_records(""), [])


class TestClassify(unittest.TestCase):
    def _shell(self, n, length=1320, status=200):
        names = ["env", "git", "admin", "graphql", "api", "login", "config", "backup",
                 "robots", "dash", "x1", "x2", "x3", "x4"][:n]
        return [{"url": f"https://x/{p}", "status": status, "length": length} for p in names]

    def test_flags_wildcard_group(self):
        res = sf.classify(sf.parse_records(_ffuf(self._shell(10))), threshold=8)
        self.assertEqual(len(res["wildcard"]), 10)
        self.assertEqual(len(res["keep"]), 0)
        self.assertEqual(res["groups"][0]["count"], 10)

    def test_keeps_real_hits_outside_group(self):
        data = self._shell(10) + [{"url": "https://x/app.js", "status": 200, "length": 90000},
                                  {"url": "https://x/health", "status": 200, "length": 7}]
        res = sf.classify(sf.parse_records(_ffuf(data)), threshold=8)
        keep = {r["url"] for r in res["keep"]}
        self.assertEqual(keep, {"https://x/app.js", "https://x/health"})

    def test_below_threshold_keeps_all(self):
        res = sf.classify(sf.parse_records(_ffuf(self._shell(10))), threshold=20)
        self.assertEqual(len(res["wildcard"]), 0)
        self.assertEqual(len(res["keep"]), 10)

    def test_distinct_titles_not_merged(self):
        recs = [{"url": f"https://x/{i}", "status": 200, "length": 500, "title": f"p{i}"} for i in range(10)]
        res = sf.classify(sf.parse_records(_ffuf(recs)), threshold=8)
        self.assertEqual(len(res["wildcard"]), 0)

    def test_tolerance_clusters_near_sizes(self):
        wobble = [{"url": f"https://x/{i}", "status": 200, "length": 1320 + (i % 5)} for i in range(10)]
        self.assertEqual(len(sf.classify(sf.parse_records(_ffuf(wobble)), threshold=8, tolerance=0)["wildcard"]), 0)
        self.assertEqual(len(sf.classify(sf.parse_records(_ffuf(wobble)), threshold=8, tolerance=10)["wildcard"]), 10)

    def test_no_length_always_kept(self):
        recs = [{"url": f"https://x/{i}", "status": 200} for i in range(10)]
        res = sf.classify(sf.parse_records(_ffuf(recs)), threshold=8)
        self.assertEqual(len(res["wildcard"]), 0)
        self.assertEqual(len(res["keep"]), 10)

    def test_same_path_different_query_counts_once(self):
        # the SAME path with query variants is one distinct path -> not a wildcard group on its own
        recs = [{"url": f"https://x/search?q={i}", "status": 200, "length": 1320} for i in range(10)]
        res = sf.classify(sf.parse_records(_ffuf(recs)), threshold=8)
        self.assertEqual(len(res["wildcard"]), 0)       # all collapse to path /search


class TestCli(unittest.TestCase):
    def test_json_output(self):
        data = _ffuf([{"url": f"https://x/{p}", "status": 200, "length": 1320} for p in "abcdefghij"])
        import tempfile, os
        with tempfile.TemporaryDirectory() as d:
            p = pathlib.Path(d) / "ffuf.json"
            p.write_text(data, encoding="utf-8")
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = sf.main([str(p), "--json", "--threshold", "8"])
            self.assertEqual(rc, 0)
            obj = json.loads(buf.getvalue())
            self.assertEqual(len(obj["wildcard"]), 10)

    def test_missing_file(self):
        rc = sf.main(["/no/such/scan/file.json"])
        self.assertEqual(rc, 2)

    def test_selftest(self):
        with redirect_stdout(io.StringIO()):
            self.assertEqual(sf.selftest(), 0)


if __name__ == "__main__":
    unittest.main()
