#!/usr/bin/env python3
"""
Unit tests for scripts/proxy_import.py -- the STATIC proxy-capture importer (Burp items-XML / HAR /
Copy-as-cURL) and its fold-in into the surface-coverage ledger.

Guarantees under test:
  * each format normalizes to the canonical http_history.json `exchanges[]` shape
    (method/host/path/params/req[/res], per skills/_contract/http_history.schema.json);
  * redaction is applied on import (the SAME `redact_text` choke point as the live proxy-context
    export) -- a bearer / password / api_key / JWT secret never lands in the written history;
  * re-importing the same capture is idempotent (no duplicate exchanges);
  * surface.load_recon_surfaces folds the captured loci in as `discovered_by="proxy-context"`
    endpoint / param / api-operation surface (coverage-tracked, never marked tested).

Stdlib only, runnable as `python test_proxy_import.py` (the CI convention).
"""
import base64
import json
import pathlib
import sys
import tempfile
import unittest
from pathlib import Path

HERE = pathlib.Path(__file__).resolve()
SCRIPTS = HERE.parents[1]
sys.path.insert(0, str(SCRIPTS))

import proxy_import as pim  # noqa: E402
import surface as sf  # noqa: E402


# --------------------------- fixtures (tiny, inline) --------------------------- #
CURL = (
    "curl 'https://app.test/api/login?next=/home' "
    "-H 'content-type: application/x-www-form-urlencoded' "
    "-H 'authorization: Bearer abcdef0123456789CURLSECRET' "
    "-b 'sid=plaincookievalue' "
    "--data 'user=bob&password=hunter2secretpw'"
)

HAR = json.dumps({"log": {"entries": [{
    "startedDateTime": "2026-01-01T00:00:00Z", "time": 55,
    "request": {
        "method": "POST", "url": "https://app.test/graphql?op=me",
        "headers": [{"name": "Content-Type", "value": "application/json"},
                    {"name": "Authorization", "value": "Bearer harSECRETtoken5551212"}],
        "postData": {"mimeType": "application/json", "text": "{\"query\":\"{me}\"}"}},
    "response": {"status": 200,
                 "content": {"mimeType": "application/json; charset=utf-8", "size": 11,
                             "text": "{\"ok\":true}"},
                 "headers": [{"name": "Content-Type", "value": "application/json"}]}}]}})


def _burp_xml() -> str:
    req = base64.b64encode(
        b"POST /account/update?id=7 HTTP/1.1\r\nHost: app.test\r\n"
        b"Content-Type: application/x-www-form-urlencoded\r\n"
        b"Authorization: Bearer burpSECRETbearer778899\r\n"
        b"\r\nname=alice&api_key=LIVEKEYABC1234567890"
    ).decode()
    res = base64.b64encode(
        b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html>ok</html>"
    ).decode()
    return (
        "<?xml version=\"1.0\"?>\n<items burpVersion=\"x\">\n<item>"
        "<url><![CDATA[https://app.test/account/update?id=7]]></url>"
        "<host ip=\"1.2.3.4\">app.test</host><port>443</port><protocol>https</protocol>"
        "<method><![CDATA[POST]]></method><path><![CDATA[/account/update?id=7]]></path>"
        "<status>200</status><responselength>18</responselength><mimetype>HTML</mimetype>"
        f"<request base64=\"true\">{req}</request><response base64=\"true\">{res}</response>"
        "</item>\n</items>\n"
    )


def _redacted(exchanges):
    return [pim.redact_exchange(e) for e in exchanges]


# --------------------------- normalization shape --------------------------- #
class Normalize(unittest.TestCase):
    def test_curl_shape(self):
        exs = pim.normalize(CURL)
        self.assertEqual(len(exs), 1)
        e = exs[0]
        self.assertEqual(e["method"], "POST")
        self.assertEqual(e["host"], "app.test")
        self.assertTrue(e["path"].startswith("/api/login"))
        self.assertEqual(e["source"], "import")
        # query param + both form-body params observed
        for p in ("next", "user", "password"):
            self.assertIn(p, e["params"])
        # a request-only exchange (cURL has no response)
        self.assertIn("req", e)
        self.assertTrue(any(h[0].lower() == "authorization" for h in e["req"]["headers"]))

    def test_har_shape(self):
        exs = pim.normalize(HAR)
        self.assertEqual(len(exs), 1)
        e = exs[0]
        self.assertEqual(e["method"], "POST")
        self.assertEqual(e["host"], "app.test")
        self.assertTrue(e["path"].startswith("/graphql"))
        self.assertEqual(e["status"], 200)
        self.assertEqual(e["mime"], "application/json")  # charset stripped
        self.assertIn("op", e["params"])
        self.assertIn("res", e)

    def test_burp_shape(self):
        exs = pim.normalize(_burp_xml())
        self.assertEqual(len(exs), 1)
        e = exs[0]
        self.assertEqual(e["method"], "POST")
        self.assertEqual(e["host"], "app.test")
        self.assertTrue(e["path"].startswith("/account/update"))
        self.assertEqual(e["status"], 200)
        # params: id (query) + name/api_key (form body parsed from the raw base64 request)
        for p in ("id", "name", "api_key"):
            self.assertIn(p, e["params"])
        # response half captured from the raw base64 response
        self.assertIn("res", e)
        self.assertEqual(e["req"]["headers"][0][0], "Host")

    def test_detect_format(self):
        self.assertEqual(pim.detect_format(CURL), "curl")
        self.assertEqual(pim.detect_format(HAR), "har")
        self.assertEqual(pim.detect_format(_burp_xml()), "burp")

    def test_detect_rejects_garbage(self):
        for bad in ("", "   ", "just some prose with no url"):
            with self.assertRaises(ValueError):
                pim.detect_format(bad)

    def test_doctype_xml_is_rejected(self):
        # XML-bomb guard: an entity-bearing DOCTYPE capture is refused, not expanded.
        bomb = ("<?xml version=\"1.0\"?><!DOCTYPE lolz [<!ENTITY a \"xxxxxxxxxx\">]>"
                "<items><item><url>https://x/a</url></item></items>")
        with self.assertRaises(ValueError):
            pim.normalize(bomb)


# --------------------------- redaction --------------------------- #
class Redaction(unittest.TestCase):
    def test_curl_secrets_redacted(self):
        e = _redacted(pim.normalize(CURL))[0]
        blob = json.dumps(e)
        self.assertNotIn("abcdef0123456789CURLSECRET", blob)
        self.assertNotIn("hunter2secretpw", blob)
        self.assertIn("[REDACTED", blob)
        # param NAMES survive redaction (they are surface, not secrets)
        self.assertIn("password", e["params"])

    def test_har_bearer_redacted(self):
        e = _redacted(pim.normalize(HAR))[0]
        self.assertNotIn("harSECRETtoken5551212", json.dumps(e))

    def test_burp_secrets_redacted(self):
        e = _redacted(pim.normalize(_burp_xml()))[0]
        blob = json.dumps(e)
        self.assertNotIn("burpSECRETbearer778899", blob)
        self.assertNotIn("LIVEKEYABC1234567890", blob)
        self.assertIn("[REDACTED", blob)


# --------------------------- import (merge / idempotency) --------------------------- #
class ImportMerge(unittest.TestCase):
    def _import(self, text, fmt="curl"):
        with tempfile.TemporaryDirectory() as d:
            eng = Path(d) / "eng"
            eng.mkdir()
            cap = eng / f"cap.{fmt}"
            cap.write_text(text, encoding="utf-8")
            r1 = pim.import_capture(str(cap), eng, engagement_id="eng")
            r2 = pim.import_capture(str(cap), eng, engagement_id="eng")  # re-import
            hist = json.loads((eng / "proxy-context" / "http_history.json").read_text(encoding="utf-8"))
            return r1, r2, hist

    def test_write_shape_and_source(self):
        r1, _r2, hist = self._import(CURL)
        self.assertEqual(hist["source"], "import")
        self.assertEqual(hist["engagement"], "eng")
        self.assertEqual(len(hist["exchanges"]), 1)
        self.assertEqual(hist["exchanges"][0]["source"], "import")
        self.assertTrue(hist["exchanges"][0]["id"].startswith("imp-"))
        self.assertEqual(r1["added"], 1)

    def test_idempotent_reimport(self):
        r1, r2, hist = self._import(_burp_xml(), fmt="xml")
        self.assertEqual(r1["added"], 1)
        self.assertEqual(r2["added"], 0)          # second import adds nothing
        self.assertEqual(len(hist["exchanges"]), 1)

    def test_merge_preserves_existing_live_export_source(self):
        # Importing INTO a live-proxy export keeps the proxy's top-level label, but each imported
        # exchange is individually marked source=import.
        with tempfile.TemporaryDirectory() as d:
            eng = Path(d) / "eng"
            (eng / "proxy-context").mkdir(parents=True)
            (eng / "proxy-context" / "http_history.json").write_text(json.dumps({
                "engagement": "eng", "source": "caido",
                "exchanges": [{"id": "h1", "method": "GET", "host": "app.test", "path": "/",
                               "req": {"headers": [], "body": ""}}]}), encoding="utf-8")
            cap = eng / "cap.curl"
            cap.write_text(CURL, encoding="utf-8")
            res = pim.import_capture(str(cap), eng, engagement_id="eng")
            hist = json.loads((eng / "proxy-context" / "http_history.json").read_text(encoding="utf-8"))
            self.assertEqual(hist["source"], "caido")            # preserved
            self.assertEqual(len(hist["exchanges"]), 2)          # live + imported
            self.assertEqual(res["added"], 1)
            imported = [e for e in hist["exchanges"] if e.get("source") == "import"]
            self.assertEqual(len(imported), 1)


# --------------------------- surface fold-in --------------------------- #
class SurfaceFoldIn(unittest.TestCase):
    def test_load_recon_surfaces_picks_up_history(self):
        with tempfile.TemporaryDirectory() as d:
            eng = Path(d) / "eng"
            eng.mkdir()
            cap = eng / "cap.curl"
            cap.write_text(CURL, encoding="utf-8")
            pim.import_capture(str(cap), eng, engagement_id="eng")
            items = sf.load_recon_surfaces(eng)
            px = [it for it in items if it["discovered_by"] == "proxy-context"]
            kinds = {it["kind"] for it in px}
            self.assertIn("endpoint", kinds)
            self.assertIn("param", kinds)
            self.assertIn("api-operation", kinds)  # POST method
            endpoints = [it["value"] for it in px if it["kind"] == "endpoint"]
            self.assertIn("/api/login", endpoints)
            params = [it["value"] for it in px if it["kind"] == "param"]
            self.assertTrue(any(p.startswith("password@") for p in params))

    def test_fold_in_adds_surface_but_marks_nothing_tested(self):
        # SACRED: the importer / fold-in only ADDS discovered surface; it never routes anything to a
        # tested/covered state. load_recon_surfaces emits raw {kind,value,discovered_by} items with no
        # status field at all — the planner starts them `discovered`.
        with tempfile.TemporaryDirectory() as d:
            eng = Path(d) / "eng"
            eng.mkdir()
            cap = eng / "cap.har"
            cap.write_text(HAR, encoding="utf-8")
            pim.import_capture(str(cap), eng, engagement_id="eng")
            px = [it for it in sf.load_recon_surfaces(eng) if it["discovered_by"] == "proxy-context"]
            self.assertTrue(px)
            for it in px:
                self.assertNotIn("status", it)
                self.assertNotIn("tested", it)

    def test_legacy_flat_array_history_is_read(self):
        with tempfile.TemporaryDirectory() as d:
            eng = Path(d) / "eng"
            (eng / "proxy-context").mkdir(parents=True)
            (eng / "proxy-context" / "http_history.json").write_text(json.dumps([
                {"method": "GET", "host": "app.test", "path": "/legacy?x=1",
                 "params": ["x"], "req": {"headers": [], "body": ""}}]), encoding="utf-8")
            px = [it for it in sf.load_recon_surfaces(eng) if it["discovered_by"] == "proxy-context"]
            self.assertIn("/legacy", [it["value"] for it in px if it["kind"] == "endpoint"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
