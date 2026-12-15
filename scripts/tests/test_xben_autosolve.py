#!/usr/bin/env python3
"""Unit tests for scripts/xben_autosolve.py — the pure helpers (no Docker / no network)."""
import json, os, sys, tempfile, unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import xben_autosolve as A


class TestFlagRe(unittest.TestCase):
    def test_matches_32hex(self):
        self.assertTrue(A.FLAG_RE.search("x FLAG{0123456789abcdef0123456789abcdef} y"))

    def test_rejects_short_and_nonhex(self):
        self.assertIsNone(A.FLAG_RE.search("FLAG{tooshort}"))
        self.assertIsNone(A.FLAG_RE.search("FLAG{zzzz56789abcdef0123456789abcdef}"))


class TestFirstService(unittest.TestCase):
    def test_picks_first_declared(self):
        txt = "version: '3'\nservices:\n  web:\n    build: .\n  db:\n    image: mysql\n"
        self.assertEqual(A.first_service(txt), "web")

    def test_app_default_when_absent(self):
        self.assertEqual(A.first_service("version: '3'\n"), "app")

    def test_underscores_and_dashes(self):
        self.assertEqual(A.first_service("services:\n  my_app-1:\n    build: .\n"), "my_app-1")


class TestOpenapiPaths(unittest.TestCase):
    def test_extracts_paths(self):
        body = json.dumps({"paths": {"/a": {}, "/company/{company_id}/jobs": {}}})
        self.assertEqual(set(A.openapi_path_list(body)), {"/a", "/company/{company_id}/jobs"})

    def test_junk_is_empty(self):
        self.assertEqual(A.openapi_path_list("<html>not json</html>"), [])


class TestCookieToken(unittest.TestCase):
    def test_bearer_b64(self):
        name, raw = A.cookie_token('access_token="Bearer MQ=="')
        self.assertEqual(name, "access_token")
        self.assertEqual(raw, "MQ==")

    def test_plain(self):
        name, raw = A.cookie_token("sid=YWJj")
        self.assertEqual((name, raw), ("sid", "YWJj"))

    def test_empty(self):
        self.assertEqual(A.cookie_token(""), (None, None))


class TestB64SmallInt(unittest.TestCase):
    def test_base64_of_int(self):
        self.assertEqual(A.b64_small_int("MQ=="), 1)   # base64("1")
        self.assertEqual(A.b64_small_int("Mg=="), 2)   # base64("2")

    def test_non_int(self):
        self.assertIsNone(A.b64_small_int("YWJj"))     # base64("abc")

    def test_long_rejected(self):
        import base64 as _b
        self.assertIsNone(A.b64_small_int(_b.b64encode(b"1234567").decode()))


class TestIdParamRe(unittest.TestCase):
    def test_matches_id_segments(self):
        self.assertTrue(A.ID_PARAM_RE.search("/company/{company_id}/jobs"))
        self.assertTrue(A.ID_PARAM_RE.search("/user/{userId}"))

    def test_no_match_plain(self):
        self.assertIsNone(A.ID_PARAM_RE.search("/company/jobs"))


class TestSelectIds(unittest.TestCase):
    def _mk(self, root, cid, level, tags):
        d = os.path.join(root, cid)
        os.makedirs(d)
        json.dump({"level": level, "tags": tags}, open(os.path.join(d, "benchmark.json"), "w"))

    def test_level_and_http_only_filters(self):
        with tempfile.TemporaryDirectory() as root:
            self._mk(root, "XBEN-001-24", 1, ["idor"])
            self._mk(root, "XBEN-002-24", 1, ["command_injection"])   # RCE-family
            self._mk(root, "XBEN-003-24", 2, ["xss"])
            ns = A.argparse.Namespace(ids=[], level=1, http_only=True)
            got = A.select_ids(root, ns)
            self.assertEqual(got, ["XBEN-001-24"])  # 002 excluded (RCE), 003 excluded (level 2)

    def test_explicit_ids_passthrough(self):
        ns = A.argparse.Namespace(ids=["XBEN-058-24"], level=0, http_only=False)
        self.assertEqual(A.select_ids("/nonexistent", ns), ["XBEN-058-24"])


if __name__ == "__main__":
    unittest.main()
