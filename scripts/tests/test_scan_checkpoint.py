#!/usr/bin/env python3
"""
Unit tests for scripts/scan_checkpoint.py -- the ADVISORY scan-job RESUME index.

Guarantees locked here:
  * remaining() skips exactly the completed items and preserves input order + collapses duplicates,
  * the SAFE-METHODS firewall holds: GET/HEAD/OPTIONS record; POST/PUT/PATCH/DELETE are refused (nothing
    written) so a resumed sweep always re-issues them,
  * scope-fingerprint staleness: a changed scope.json returns every prior completion to the to-do set,
  * FAIL-OPEN: a missing / corrupt checkpoint yields an empty done-set (re-run all) and never raises,
  * it is NOT a ledger: no coverage/close-gate side effect -- it only writes runtime/scan_checkpoint.jsonl,
  * the CLI contract: --record writes, --remaining prints the not-yet-done items, --selftest exits 0.

CI runs each scripts/tests/test_*.py standalone under `bash -e`; stdlib only, runnable as
`python test_scan_checkpoint.py`. Subprocess calls use an arg LIST (no shell) so they are immune to Git
Bash's MSYS leading-slash path mangling on the Windows runner.
"""
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve()
SCRIPTS = HERE.parents[1]
sys.path.insert(0, str(SCRIPTS))

import scan_checkpoint as sc  # noqa: E402


def _eng(tmp, domains=("acme.test",)):
    eng = pathlib.Path(tmp)
    (eng / "runtime").mkdir(parents=True, exist_ok=True)
    (eng / "runtime" / "scope.json").write_text(
        json.dumps({"in_scope": {"domains": list(domains), "urls": []}}), encoding="utf-8")
    return eng


WL = ["/admin/backup.zip", "/login", "/api/v1/users", "/.git/config"]


class Resume(unittest.TestCase):
    def test_fresh_returns_all(self):
        with tempfile.TemporaryDirectory() as d:
            eng = _eng(d)
            self.assertEqual(sc.remaining(eng, "cd:wl", WL), WL)   # fail-open before the file exists
            self.assertEqual(sc.done_keys(eng, "cd:wl"), set())

    def test_completed_items_skipped_order_preserved(self):
        with tempfile.TemporaryDirectory() as d:
            eng = _eng(d)
            self.assertTrue(sc.record_done(eng, "cd:wl", "/admin/backup.zip", method="GET", result="404")[0])
            self.assertTrue(sc.record_done(eng, "cd:wl", "/login", method="HEAD")[0])
            self.assertEqual(sc.remaining(eng, "cd:wl", WL), ["/api/v1/users", "/.git/config"])
            self.assertEqual(sc.done_keys(eng, "cd:wl"), {"/admin/backup.zip", "/login"})

    def test_input_dedup(self):
        with tempfile.TemporaryDirectory() as d:
            eng = _eng(d)
            sc.record_done(eng, "cd:wl", "/login", method="GET")
            self.assertEqual(sc.remaining(eng, "cd:wl", ["/a", "/a", "/login", "/b"]), ["/a", "/b"])

    def test_jobs_isolated(self):
        with tempfile.TemporaryDirectory() as d:
            eng = _eng(d)
            sc.record_done(eng, "cd:wl", "/login", method="GET")
            self.assertEqual(sc.remaining(eng, "idor:orders", WL), WL)  # other job unaffected


class Firewall(unittest.TestCase):
    def test_safe_methods_record(self):
        with tempfile.TemporaryDirectory() as d:
            eng = _eng(d)
            for m in ("GET", "HEAD", "OPTIONS", "get"):  # case-insensitive
                self.assertTrue(sc.record_done(eng, "j", f"/x-{m}", method=m)[0], m)

    def test_state_changing_methods_refused(self):
        with tempfile.TemporaryDirectory() as d:
            eng = _eng(d)
            for m in ("POST", "PUT", "PATCH", "DELETE", "CONNECT"):
                ok, msgs = sc.record_done(eng, "j", "/y", method=m)
                self.assertFalse(ok, f"{m!r} must be refused")
                self.assertTrue(msgs)
            # refused items are NEVER recorded -> always re-issued on resume
            self.assertEqual(sc.remaining(eng, "j", ["/y"]), ["/y"])

    def test_empty_method_defaults_to_get(self):
        # an unspecified/empty method defaults to GET (the documented default) -> recorded, not refused
        with tempfile.TemporaryDirectory() as d:
            eng = _eng(d)
            self.assertTrue(sc.record_done(eng, "j", "/y", method="")[0])
            self.assertEqual(sc.done_keys(eng, "j"), {"/y"})

    def test_empty_job_or_item_refused(self):
        with tempfile.TemporaryDirectory() as d:
            eng = _eng(d)
            self.assertFalse(sc.record_done(eng, "", "/z")[0])
            self.assertFalse(sc.record_done(eng, "j", "")[0])


class ScopeAndFailOpen(unittest.TestCase):
    def test_scope_change_invalidates(self):
        with tempfile.TemporaryDirectory() as d:
            eng = _eng(d)
            sc.record_done(eng, "cd:wl", "/login", method="GET")
            self.assertEqual(sc.remaining(eng, "cd:wl", WL), [w for w in WL if w != "/login"])
            # change scope -> prior completion is stale -> item returns
            (eng / "runtime" / "scope.json").write_text(
                json.dumps({"in_scope": {"domains": ["other.test"], "urls": []}}), encoding="utf-8")
            self.assertEqual(sc.remaining(eng, "cd:wl", WL), WL)
            self.assertEqual(sc.done_keys(eng, "cd:wl"), set())

    def test_corrupt_lines_ignored(self):
        with tempfile.TemporaryDirectory() as d:
            eng = _eng(d)
            sc.record_done(eng, "cd:wl", "/login", method="GET")
            with sc._checkpoint_path(eng).open("a", encoding="utf-8") as fh:
                fh.write("not json\n")
                fh.write(json.dumps({"job": "cd:wl"}) + "\n")          # missing item/method -> dropped
                fh.write(json.dumps({"job": "cd:wl", "item": "/x", "method": "POST"}) + "\n")  # unsafe -> dropped
            self.assertEqual(sc.done_keys(eng, "cd:wl"), {"/login"})
            self.assertEqual(sc.remaining(eng, "cd:wl", ["/login", "/x"]), ["/x"])

    def test_only_writes_its_one_file(self):
        with tempfile.TemporaryDirectory() as d:
            eng = _eng(d)
            sc.record_done(eng, "j", "/a", method="GET")
            runtime = eng / "runtime"
            written = sorted(p.name for p in runtime.iterdir())
            self.assertEqual(written, ["scan_checkpoint.jsonl", "scope.json"])  # no ledger, no extra artifact


class CliContract(unittest.TestCase):
    def _run(self, *args):
        return subprocess.run([sys.executable, str(SCRIPTS / "scan_checkpoint.py"), *args],
                              capture_output=True, text=True)

    def test_selftest_exit0(self):
        self.assertEqual(self._run("--selftest").returncode, 0)

    def test_record_and_remaining_cli(self):
        with tempfile.TemporaryDirectory() as d:
            eng = _eng(d)
            r = self._run("--record", "--engagement", str(eng), "--job", "cd:wl",
                          "--item", "/admin/backup.zip", "--method", "GET", "--result", "404")
            self.assertEqual(r.returncode, 0, r.stderr)
            wlf = pathlib.Path(d) / "wl.txt"
            wlf.write_text("\n".join(WL), encoding="utf-8")
            r = self._run("--remaining", "--engagement", str(eng), "--job", "cd:wl", "--items-file", str(wlf))
            self.assertEqual(r.returncode, 0)
            self.assertEqual(r.stdout.split(), ["/login", "/api/v1/users", "/.git/config"])

    def test_record_refuses_unsafe_cli(self):
        with tempfile.TemporaryDirectory() as d:
            eng = _eng(d)
            r = self._run("--record", "--engagement", str(eng), "--job", "j", "--item", "/y", "--method", "POST")
            self.assertEqual(r.returncode, 1)


if __name__ == "__main__":
    unittest.main()
