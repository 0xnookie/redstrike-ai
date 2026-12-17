#!/usr/bin/env python3
"""Unit tests for scripts/surface_observed.py — the wire→ledger reconciler that closes the
narrated-only re-convergence leak.

Guarantees under test:
  * only EXISTS-status endpoints count (404/400/429/5xx/missing are not discovered surface);
  * endpoint keys normalize through surface.py's helper, so an observed URL matches a ledger path row
    (scheme/host/query stripped) and a redacted query doesn't break the path;
  * http_log endpoints are reconciled (in-scope by construction); proxy-history endpoints are re-checked
    against scope (out-of-scope excluded); both canonical + legacy proxy shapes read;
  * untracked = observed − ledger; --apply folds exactly those into the inbox as `endpoint` records,
    is idempotent (dedup vs inbox + ledger), and the record obeys the re-convergence inbox shape;
  * observed_surface_hard_errors fires on an untracked endpoint and degrades to [] without http_log /
    the ledger / when clean.

Stdlib only, runnable as `python test_surface_observed.py` (the CI convention).
"""
import json
import pathlib
import sys
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve()
SCRIPTS = HERE.parents[1]
sys.path.insert(0, str(SCRIPTS))

import surface_observed as so  # noqa: E402

SCOPE_YAML = (
    "engagement: t\n"
    "in_scope:\n  domains:\n    - app.test\n    - api.test\n"
    "out_of_scope:\n  domains:\n    - admin.test\n"
    "rules:\n  rate_limit_rps: 5\n"
)


def _eng(http_log=(), ledger_endpoints=(), proxy=None, inbox=()):
    tmp = tempfile.TemporaryDirectory()
    eng = pathlib.Path(tmp.name)
    (eng / "runtime").mkdir()
    (eng / "scope.yaml").write_text(SCOPE_YAML, encoding="utf-8")
    if http_log:
        (eng / "runtime" / "http_log.jsonl").write_text(
            "\n".join(json.dumps(r) for r in http_log) + "\n", encoding="utf-8")
    led = {"engagement": "t",
           "surfaces": [{"id": f"e{i}", "kind": "endpoint", "value": v}
                        for i, v in enumerate(ledger_endpoints)]}
    (eng / "surface_ledger.json").write_text(json.dumps(led), encoding="utf-8")
    if proxy is not None:
        (eng / "proxy-context").mkdir()
        (eng / "proxy-context" / "http_history.json").write_text(json.dumps(proxy), encoding="utf-8")
    if inbox:
        (eng / "reconvergence").mkdir()
        (eng / "reconvergence" / "inbox.jsonl").write_text(
            "\n".join(json.dumps(r) for r in inbox) + "\n", encoding="utf-8")
    return tmp, eng


class TestStatusAndNorm(unittest.TestCase):
    def test_exists_status(self):
        for ok in (200, 204, 301, 302, 399, 401, 403, 405, "200", "301"):
            self.assertTrue(so._exists_status(ok), ok)
        for no in (400, 404, 429, 500, 503, None, "", "abc", 199):
            self.assertFalse(so._exists_status(no), no)

    def test_norm_endpoint_strips_scheme_host_query(self):
        self.assertEqual(so._norm_endpoint("https://app.test/a/b?x=1&y=2"), "/a/b")
        self.assertEqual(so._norm_endpoint("/a/b?x=1"), "/a/b")
        # a redacted query (secrets replaced) must not disturb the path key
        self.assertEqual(so._norm_endpoint("https://app.test/a/b?token=[REDACTED:bearer]"), "/a/b")


class TestReconcile(unittest.TestCase):
    def test_untracked_is_observed_minus_ledger(self):
        tmp, eng = _eng(
            http_log=[
                {"url": "https://app.test/known", "host": "app.test", "status": 200},
                {"url": "https://app.test/Account/ChangeEMail", "host": "app.test", "status": 200},
                {"url": "https://app.test/missing", "host": "app.test", "status": 404},   # not surface
                {"url": "https://app.test/err", "host": "app.test", "status": 500},        # not surface
            ],
            ledger_endpoints=["/known"])
        self.addCleanup(tmp.cleanup)
        self.assertEqual(so.untracked_endpoints(eng), ["/Account/ChangeEMail"])

    def test_forbidden_endpoint_counts(self):
        tmp, eng = _eng(
            http_log=[{"url": "https://app.test/admin/panel", "host": "app.test", "status": 403}],
            ledger_endpoints=[])
        self.addCleanup(tmp.cleanup)
        self.assertEqual(so.untracked_endpoints(eng), ["/admin/panel"])

    def test_proxy_history_object_shape_scoped(self):
        proxy = {"exchanges": [
            {"host": "api.test", "path": "/v1/orders", "status": 200},      # in-scope → counts
            {"host": "admin.test", "path": "/secret", "status": 200},       # out-of-scope → excluded
        ]}
        tmp, eng = _eng(http_log=[], ledger_endpoints=[], proxy=proxy)
        self.addCleanup(tmp.cleanup)
        self.assertEqual(so.untracked_endpoints(eng), ["/v1/orders"])

    def test_proxy_history_legacy_array(self):
        proxy = [{"host": "api.test", "path": "/legacy", "status": 200}]
        tmp, eng = _eng(http_log=[], ledger_endpoints=[], proxy=proxy)
        self.addCleanup(tmp.cleanup)
        self.assertEqual(so.untracked_endpoints(eng), ["/legacy"])


class TestApply(unittest.TestCase):
    def test_apply_emits_and_is_idempotent(self):
        tmp, eng = _eng(
            http_log=[{"url": "https://app.test/Account/ChangeEMail", "host": "app.test", "status": 200}],
            ledger_endpoints=[])
        self.addCleanup(tmp.cleanup)
        self.assertEqual(so.apply(eng), 1)
        self.assertEqual(so.apply(eng), 0, "already in the inbox → not re-emitted")
        recs = [json.loads(l) for l in
                (eng / "reconvergence" / "inbox.jsonl").read_text(encoding="utf-8").splitlines()]
        self.assertEqual(len(recs), 1)
        self.assertEqual(recs[0]["source"], "observed-reconciler")
        s = recs[0]["surface"][0]
        self.assertEqual((s["kind"], s["value"]), ("endpoint", "/Account/ChangeEMail"))

    def test_apply_skips_endpoint_already_in_inbox(self):
        tmp, eng = _eng(
            http_log=[{"url": "https://app.test/x", "host": "app.test", "status": 200}],
            ledger_endpoints=[],
            inbox=[{"source": "ssrf", "surface": [{"kind": "endpoint", "value": "/x"}]}])
        self.addCleanup(tmp.cleanup)
        self.assertEqual(so.apply(eng), 0)

    def test_apply_noop_when_all_tracked(self):
        tmp, eng = _eng(
            http_log=[{"url": "https://app.test/known", "host": "app.test", "status": 200}],
            ledger_endpoints=["/known"])
        self.addCleanup(tmp.cleanup)
        self.assertEqual(so.apply(eng), 0)


class TestHardGate(unittest.TestCase):
    def test_fires_on_untracked(self):
        tmp, eng = _eng(
            http_log=[{"url": "https://app.test/new", "host": "app.test", "status": 200}],
            ledger_endpoints=[])
        self.addCleanup(tmp.cleanup)
        errs = so.observed_surface_hard_errors(eng)
        self.assertTrue(errs and "/new" in errs[0])

    def test_clean_when_all_tracked(self):
        tmp, eng = _eng(
            http_log=[{"url": "https://app.test/known", "host": "app.test", "status": 200}],
            ledger_endpoints=["/known"])
        self.addCleanup(tmp.cleanup)
        self.assertEqual(so.observed_surface_hard_errors(eng), [])

    def test_degrades_without_http_log(self):
        tmp, eng = _eng(http_log=[], ledger_endpoints=[])
        self.addCleanup(tmp.cleanup)
        # no http_log.jsonl written → nothing to reconcile
        self.assertEqual(so.observed_surface_hard_errors(eng), [])

    def test_degrades_without_ledger(self):
        tmp, eng = _eng(
            http_log=[{"url": "https://app.test/new", "host": "app.test", "status": 200}])
        self.addCleanup(tmp.cleanup)
        (eng / "surface_ledger.json").unlink()   # missing ledger is the surface gate's job, not this one
        self.assertEqual(so.observed_surface_hard_errors(eng), [])


class TestCli(unittest.TestCase):
    def test_selftest_exits_zero(self):
        import subprocess
        r = subprocess.run([sys.executable, str(SCRIPTS / "surface_observed.py"), "--selftest"],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("OK", r.stdout)

    def test_validate_exit_code(self):
        import subprocess
        tmp, eng = _eng(
            http_log=[{"url": "https://app.test/new", "host": "app.test", "status": 200}],
            ledger_endpoints=[])
        self.addCleanup(tmp.cleanup)
        r = subprocess.run([sys.executable, str(SCRIPTS / "surface_observed.py"),
                            "--validate", "--engagement", str(eng)], capture_output=True, text=True)
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertIn("/new", r.stdout)


if __name__ == "__main__":
    unittest.main()
