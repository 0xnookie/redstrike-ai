#!/usr/bin/env python3
"""
Unit tests for scripts/traffic.py -- the http_log.jsonl -> console http_history exchange-shape fold.

Guarantees under test:
  * each log record projects to the canonical http_history `exchanges[]` shape
    (per skills/_contract/http_history.schema.json), and the whole output validates against it;
  * optional body back-fill joins a sealed raw-exchange evidence file (render_exchange format:
    request block, `<<< RESPONSE >>>`, response block) on (method, host, path);
  * redaction already present in the log / evidence is carried through verbatim (never un-redacted);
  * a missing or empty http_log.jsonl yields an empty exchanges[] (no crash);
  * the fold is deterministic given a fixed `now`.

Stdlib only, runnable as `python test_traffic.py` (the CI convention).
"""
import json
import pathlib
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

HERE = pathlib.Path(__file__).resolve()
SCRIPTS = HERE.parents[1]
sys.path.insert(0, str(SCRIPTS))

import traffic as tr          # noqa: E402
import structvalidate as sv   # noqa: E402

CONTRACT = SCRIPTS.parent / "skills" / "_contract"
NOW = datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc)

# A redacted log line exactly as rs_http.log_request writes it (request_headers is a {name: value}
# object; the value arrives pre-redacted and must survive verbatim).
LOG_GET = {
    "ts": "2026-01-02T03:04:05+00:00", "method": "GET",
    "url": "https://app.test/search?q=hi&token=[REDACTED:bearer]", "host": "app.test",
    "status": 200, "elapsed_ms": 42.7, "req_bytes": 0, "resp_bytes": 128,
    "rung": "waf-safe", "proxied": True, "write_gate": "probe", "probe": True,
    "probe_basis": "baseline",
    "request_headers": {"User-Agent": "redstrike-rs_http/1", "Authorization": "[REDACTED:token]"},
    "error": None,
}
LOG_ERR = {
    "ts": "2026-01-02T03:04:06+00:00", "method": "POST", "url": "https://app.test/submit",
    "host": "app.test", "status": None, "elapsed_ms": None, "resp_bytes": 0,
    "rung": "direct", "proxied": False, "write_gate": "read", "probe": False,
    "request_headers": {}, "error": "timeout",
}

EVIDENCE_HTTP = (
    "GET /search?q=hi&token=[REDACTED:bearer] HTTP/1.1\n"
    "Host: app.test\n"
    "User-Agent: redstrike-rs_http/1\n"
    "\n"
    "\n"
    "<<< RESPONSE >>>\n"
    "HTTP/1.1 200\n"
    "Content-Type: text/html\n"
    "Set-Cookie: sid=[REDACTED:cookie]\n"
    "\n"
    "<html>ok token=[REDACTED:bearer]</html>"
)


def _exchange_schema():
    schema = sv.load_schema(CONTRACT, "http_history.schema.json")
    return schema, {"$defs": schema["$defs"], "$ref": "#/$defs/exchange"}


def _mk_engagement(tmp: Path, *, log_lines=None, evidence=None) -> Path:
    eng = tmp / "eng-traffic"
    (eng / "runtime").mkdir(parents=True)
    if log_lines is not None:
        (eng / "runtime" / "http_log.jsonl").write_text(
            "".join(json.dumps(l) + "\n" for l in log_lines), encoding="utf-8")
    for finding_id, text in (evidence or {}).items():
        d = eng / "evidence" / finding_id
        d.mkdir(parents=True, exist_ok=True)
        (d / "request_response-x.http").write_text(text, encoding="utf-8")
    return eng


class ProjectShape(unittest.TestCase):
    def test_single_record_shape(self):
        ex = tr.exchange_from_log(LOG_GET)
        self.assertTrue(ex["id"].startswith("log-"))
        self.assertEqual(ex["host"], "app.test")
        self.assertEqual(ex["method"], "GET")
        self.assertEqual(ex["path"], "/search?q=hi&token=[REDACTED:bearer]")
        self.assertEqual(ex["status"], 200)
        self.assertEqual(ex["length"], 128)
        self.assertEqual(ex["ms"], 43)                       # round(42.7)
        self.assertEqual(ex["mime"], "")
        self.assertEqual(ex["params"], ["q", "token"])       # NAMES only
        self.assertIn(["Authorization", "[REDACTED:token]"], ex["req"]["headers"])
        self.assertIn("rung=waf-safe", ex["note"])
        self.assertIn("gate=probe", ex["note"])

    def test_exchanges_are_schema_valid(self):
        _schema, exsch = _exchange_schema()
        for rec in (LOG_GET, LOG_ERR):
            self.assertEqual(sv.validate(tr.exchange_from_log(rec), exsch), [])

    def test_transport_error_omits_status_and_finding(self):
        ex = tr.exchange_from_log(LOG_ERR)
        self.assertNotIn("status", ex)      # schema types status integer|string (no null)
        self.assertNotIn("finding", ex)     # schema types finding string (no null)
        self.assertEqual(ex["note"], "rung=direct · gate=read · error=timeout")

    def test_whole_output_validates(self):
        with tempfile.TemporaryDirectory() as d:
            eng = _mk_engagement(Path(d), log_lines=[LOG_GET, LOG_ERR])
            out = tr.build_traffic(eng, now=NOW)
            schema = sv.load_schema(CONTRACT, "http_history.schema.json")
            self.assertEqual(sv.validate(out, schema, lenient=True), [])
            self.assertEqual(out["source"], "http_log")
            self.assertEqual(len(out["exchanges"]), 2)
            self.assertEqual(out["generated_at"], "2026-01-02T03:04:05Z")


class EvidenceBackfill(unittest.TestCase):
    def test_backfill_joins_on_method_host_path(self):
        with tempfile.TemporaryDirectory() as d:
            eng = _mk_engagement(Path(d), log_lines=[LOG_GET],
                                 evidence={"RS-2026-001": EVIDENCE_HTTP})
            out = tr.build_traffic(eng, now=NOW)
            self.assertEqual(out["source"], "http_log+evidence")
            ex = out["exchanges"][0]
            self.assertIn(["Content-Type", "text/html"], ex["res"]["headers"])
            self.assertTrue(ex["res"]["body"].startswith("<html>ok"))

    def test_backfill_noop_when_no_match(self):
        # evidence for a DIFFERENT path -> no join, source stays http_log, res stays empty.
        other = EVIDENCE_HTTP.replace("/search?q=hi&token=[REDACTED:bearer]", "/elsewhere")
        with tempfile.TemporaryDirectory() as d:
            eng = _mk_engagement(Path(d), log_lines=[LOG_GET], evidence={"RS-1": other})
            out = tr.build_traffic(eng, now=NOW)
            self.assertEqual(out["source"], "http_log")
            self.assertEqual(out["exchanges"][0]["res"], {"headers": [], "body": ""})


class RedactionPreserved(unittest.TestCase):
    def test_redaction_markers_survive(self):
        with tempfile.TemporaryDirectory() as d:
            eng = _mk_engagement(Path(d), log_lines=[LOG_GET],
                                 evidence={"RS-2026-001": EVIDENCE_HTTP})
            blob = json.dumps(tr.build_traffic(eng, now=NOW))
            # markers carried through verbatim from BOTH the log and the evidence body/headers
            self.assertIn("[REDACTED:token]", blob)     # request header (from log)
            self.assertIn("[REDACTED:bearer]", blob)    # query value + response body (from evidence)
            self.assertIn("[REDACTED:cookie]", blob)    # Set-Cookie response header (from evidence)
            # the producer never invents a secret value
            self.assertNotIn("Bearer ", blob)


class EmptyAndMissing(unittest.TestCase):
    def test_missing_log_is_empty_not_crash(self):
        with tempfile.TemporaryDirectory() as d:
            eng = _mk_engagement(Path(d), log_lines=None)   # no http_log.jsonl at all
            out = tr.build_traffic(eng, now=NOW)
            self.assertEqual(out["exchanges"], [])
            self.assertEqual(out["source"], "http_log")

    def test_empty_log_and_blank_lines(self):
        with tempfile.TemporaryDirectory() as d:
            eng = _mk_engagement(Path(d), log_lines=[])
            (eng / "runtime" / "http_log.jsonl").write_text("\n  \n{bad json\n", encoding="utf-8")
            out = tr.build_traffic(eng, now=NOW)
            self.assertEqual(out["exchanges"], [])          # blank + malformed lines skipped

    def test_deterministic_bytes(self):
        with tempfile.TemporaryDirectory() as d:
            eng = _mk_engagement(Path(d), log_lines=[LOG_GET, LOG_ERR])
            a = json.dumps(tr.build_traffic(eng, now=NOW))
            b = json.dumps(tr.build_traffic(eng, now=NOW))
            self.assertEqual(a, b)


class SelfTest(unittest.TestCase):
    def test_selftest_passes(self):
        tr.selftest()


if __name__ == "__main__":
    unittest.main(verbosity=2)
