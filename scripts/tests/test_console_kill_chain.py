#!/usr/bin/env python3
"""Console kill-chain panel: read-only projection of runtime/kill_chain.jsonl + the /e/<id>/kill_chain.json route."""
import json
import pathlib
import sys
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve()
SCRIPTS = HERE.parents[1]
sys.path.insert(0, str(SCRIPTS))

import console as c  # noqa: E402
import kill_chain as kc  # noqa: E402


def _eng(d, name="acme-2026-12"):
    eng = pathlib.Path(d) / name
    (eng / "runtime").mkdir(parents=True)
    (eng / "scope.yaml").write_text("engagement: acme\n", encoding="utf-8")
    return eng


class TestKillChainReport(unittest.TestCase):
    def test_empty_when_no_log(self):
        with tempfile.TemporaryDirectory() as d:
            eng = _eng(d)
            r = c.kill_chain_report(eng)
            self.assertEqual(r["step_count"], 0)
            self.assertEqual(r["phases_reached"], [])
            self.assertEqual(r["steps"], [])
            self.assertIsNone(r["latest"])

    def test_reports_recorded_steps_in_phase_order(self):
        with tempfile.TemporaryDirectory() as d:
            eng = _eng(d)
            # record out of ATT&CK order; the report must re-order phases_reached by the fixed index
            kc.record_step(eng, phase="lateral-movement", technique="psexec", host="10.0.0.6", dag=False)
            kc.record_step(eng, phase="recon", technique="nmap", host="10.0.0.5", dag=False)
            r = c.kill_chain_report(eng)
            self.assertEqual(r["step_count"], 2)
            self.assertEqual(r["phases_reached"], ["recon", "lateral-movement"])  # fixed order, not insertion
            self.assertEqual(sorted(r["hosts"]), ["10.0.0.5", "10.0.0.6"])
            self.assertEqual(len(r["steps"]), 2)
            self.assertEqual(r["latest"]["phase"], "recon")

    def test_report_carries_redacted_steps_only(self):
        with tempfile.TemporaryDirectory() as d:
            eng = _eng(d)
            kc.record_step(eng, phase="credential-access", technique="dumped creds password=hunter2",
                           host="dc01", dag=False)
            r = c.kill_chain_report(eng)
            blob = json.dumps(r)
            self.assertNotIn("hunter2", blob)   # the recorder redacts before disk; the panel never un-redacts
            self.assertIn("[REDACTED]", blob)

    def test_route_served_end_to_end(self):
        # Exercise the real /e/<id>/kill_chain.json route through the HTTP handler.
        import http.server
        import socket
        import threading
        import urllib.request
        with tempfile.TemporaryDirectory() as d:
            eng = _eng(d, name="acme-rt")
            kc.record_step(eng, phase="execution", technique="whoami", host="h1", dag=False)
            Handler = c.make_handler(eng.parent)   # discover() finds the engagement under the parent
            srv = http.server.HTTPServer(("127.0.0.1", 0), Handler)
            port = srv.socket.getsockname()[1]
            t = threading.Thread(target=srv.handle_request, daemon=True)
            t.start()
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/e/acme-rt/kill_chain.json",
                                            timeout=5) as resp:
                    self.assertEqual(resp.status, 200)
                    body = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(body["step_count"], 1)
                self.assertEqual(body["phases_reached"], ["execution"])
                self.assertEqual(body["steps"][0]["host"], "h1")
            finally:
                srv.server_close()
                t.join(timeout=5)


if __name__ == "__main__":
    unittest.main()
