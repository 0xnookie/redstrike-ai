#!/usr/bin/env python3
"""P1.3 optional SQLite cross-engagement state store tests."""
import json
import pathlib
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))  # cli/

from redstrike_cli import state_store  # noqa: E402


def _eng(root, name, scope, findings=None, led=None):
    eng = pathlib.Path(root) / name
    (eng / "runtime").mkdir(parents=True)
    (eng / "runtime" / "scope.json").write_text(json.dumps(scope), encoding="utf-8")
    if findings is not None:
        (eng / "findings.json").write_text(json.dumps(findings), encoding="utf-8")
    if led is not None:
        (eng / "coverage_ledger.json").write_text(json.dumps(led), encoding="utf-8")
    return eng


SCOPE_A = {"in_scope": {"domains": ["*.acme.com"], "cidrs": [], "urls": []},
           "coverage_profile": "full", "mission": "pentest", "authorized_by": "sec@acme"}
SCOPE_B = {"in_scope": {"domains": ["*.acme.com"], "cidrs": [], "urls": []},
           "coverage_profile": "full", "mission": "pentest"}
SCOPE_OTHER = {"in_scope": {"domains": ["*.unrelated.test"], "cidrs": [], "urls": []}}


class TestStateStore(unittest.TestCase):
    def test_sync_lookup_and_prior_knowledge(self):
        with tempfile.TemporaryDirectory() as d:
            db = pathlib.Path(d) / "state.sqlite3"
            eng_a = _eng(d, "acme-a", SCOPE_A, findings=[
                {"id": "RS-1", "title": "XSS on app", "severity": "high", "status": "verified",
                 "asset": "https://app.acme.com/x", "category": {"cwe": "CWE-79"},
                 "evidence": [{"ref": "secret-body", "type": "request_response"}],
                 "review": {"verdict": "accepted"}},
                {"id": "RS-2", "title": "Other host", "severity": "low", "status": "open",
                 "asset": "https://cdn.other.test/x"},
            ], led={"coverage_profile": "full"})
            (eng_a / "surface_ledger.json").write_text(json.dumps({"surfaces": [
                {"kind": "endpoint", "value": "https://api.acme.com/v1"}]}), encoding="utf-8")
            out = state_store.sync_engagement(eng_a, db_path=db)
            self.assertEqual(out["engagement_id"], "acme-a")
            self.assertEqual(out["findings"], 2)
            self.assertGreaterEqual(out["targets"], 3)
            # idempotent re-sync does not duplicate rows
            out2 = state_store.sync_engagement(eng_a, db_path=db)
            self.assertEqual(out2["findings"], 2)
            lk = state_store.lookup_target("app.acme.com", db_path=db)
            self.assertEqual(lk["host"], "app.acme.com")
            self.assertEqual([e["engagement_id"] for e in lk["engagements"]], ["acme-a"])
            self.assertEqual(len(lk["findings"]), 1)
            self.assertEqual(lk["findings"][0]["category"], "CWE-79")
            # raw evidence bodies are NOT stored
            self.assertNotIn("secret-body", json.dumps(lk))

            # engagement B (same scope) gets prior knowledge from A, never its own
            eng_b = _eng(d, "acme-b", SCOPE_B, findings=[
                {"id": "RS-9", "title": "B own", "severity": "low", "status": "verified",
                 "asset": "https://www.acme.com/y"}])
            state_store.sync_engagement(eng_b, db_path=db)
            prior = state_store.prior_knowledge(eng_b, db_path=db)
            self.assertEqual(len(prior), 1)
            self.assertEqual(prior[0]["engagement_id"], "acme-a")
            self.assertEqual(prior[0]["host"], "app.acme.com")
            self.assertEqual(prior[0]["title"], "XSS on app")
            # engagements listing newest first / includes both
            names = {e["engagement_id"] for e in state_store.list_engagements(db_path=db)}
            self.assertEqual(names, {"acme-a", "acme-b"})

            # unrelated engagement scope gets no prior knowledge
            eng_c = _eng(d, "other-c", SCOPE_OTHER)
            state_store.sync_engagement(eng_c, db_path=db)
            self.assertEqual(state_store.prior_knowledge(eng_c, db_path=db), [])

    def test_missing_db_is_read_only_no_file_created(self):
        with tempfile.TemporaryDirectory() as d:
            db = pathlib.Path(d) / "nope.sqlite3"
            eng = _eng(d, "acme-a", SCOPE_A, findings=[])
            self.assertEqual(state_store.prior_knowledge(eng, db_path=db), [])
            self.assertEqual(state_store.list_engagements(db_path=db), [])
            self.assertFalse(db.exists())

    def test_env_default_db_path(self):
        p = state_store.default_db_path(env={"REDSTRIKE_STATE_DB": "/tmp/rs.sqlite3"})
        self.assertEqual(p, pathlib.Path("/tmp/rs.sqlite3"))
        p2 = state_store.default_db_path(env={})
        self.assertTrue(str(p2).endswith("redstrike.sqlite3"))

    def test_scope_url_host_and_wildcard_matching(self):
        with tempfile.TemporaryDirectory() as d:
            db = pathlib.Path(d) / "s.sqlite3"
            eng = _eng(d, "e-url", {"in_scope": {"domains": [], "cidrs": [],
                                                 "urls": ["https://portal.acme.com/login"]}},
                       findings=[{"id": "RS-1", "title": "t", "severity": "low", "status": "verified",
                                  "asset": "https://portal.acme.com/a"}])
            state_store.sync_engagement(eng, db_path=db)
            self.assertEqual(len(state_store.lookup_target("portal.acme.com", db_path=db)["findings"]), 1)


if __name__ == "__main__":
    unittest.main()
