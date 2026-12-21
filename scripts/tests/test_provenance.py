#!/usr/bin/env python3
"""P0 provenance tests: stdlib Ed25519 receipts, dispatcher-attested model ledger, verdict binding,
manifest tamper-evidence, and the completion-gate integration (legacy warning vs armed hard fail).
Stdlib only; runnable as `python test_provenance.py` (the CI convention).
"""
import contextlib
import importlib.util
import json
import os
import pathlib
import sys
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve()
SCRIPTS = HERE.parents[1]
REPO = HERE.parents[2]
sys.path.insert(0, str(SCRIPTS))

import provenance as prov  # noqa: E402
import model_ledger as ml  # noqa: E402


def _load_vc():
    p = REPO / "skills" / "_contract" / "verify_completion.py"
    spec = importlib.util.spec_from_file_location("rs_test_vc_prov", str(p))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@contextlib.contextmanager
def _temp_key(tmp: pathlib.Path):
    old = os.environ.get(prov.KEY_ENV)
    os.environ[prov.KEY_ENV] = str(tmp / "ed25519.key")
    try:
        yield
    finally:
        if old is None:
            os.environ.pop(prov.KEY_ENV, None)
        else:
            os.environ[prov.KEY_ENV] = old


class TestEd25519(unittest.TestCase):
    def test_rfc8032_vectors(self):
        self.assertEqual(prov.selftest(), 0)

    def test_sign_rejects_tamper_and_wrong_key(self):
        seed = bytes(range(32))
        pub = prov.ed25519_public_key(seed)
        sig = prov.ed25519_sign(seed, b"hello")
        self.assertTrue(prov.ed25519_verify(pub, b"hello", sig))
        self.assertFalse(prov.ed25519_verify(pub, b"hellO", sig))
        self.assertFalse(prov.ed25519_verify(prov.ed25519_public_key(bytes(range(1, 33))), b"hello", sig))


class TestProvenanceFlow(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = pathlib.Path(self._tmp.name)
        self.eng = self.tmp / "eng"
        (self.eng / "reviews").mkdir(parents=True)
        (self.eng / "runtime").mkdir(parents=True)
        (self.eng / "evidence").mkdir()
        (self.eng / "evidence" / "resp.http").write_text("HTTP/1.1 200 OK\n", encoding="utf-8")
        # a temp repo with the reviewer agent definition (prompt hash + model pin)
        self.repo = self.tmp / "repo"
        adir = self.repo / ".claude" / "agents"
        adir.mkdir(parents=True)
        (adir / "xss-reflected-verify.md").write_text("---\nname: xss-reflected-verify\nmodel: sonnet\n---\nbody\n",
                                                      encoding="utf-8")
        (self.eng / "findings.json").write_text(json.dumps([{
            "id": "RS-2026-001", "title": "x", "evidence": [{"ref": "evidence/resp.http"}],
        }]), encoding="utf-8")
        (self.eng / "reviews" / "RS-2026-001.verdict.json").write_text(json.dumps({
            "verdict": "accepted", "reviewer": "xss-reflected-verify"}), encoding="utf-8")
        (self.eng / "runtime" / "session.json").write_text(json.dumps({"session_id": "sess-1"}), encoding="utf-8")
        self._env = _temp_key(self.tmp)
        self._env.__enter__()
        self.addCleanup(self._env.__exit__, None, None, None)

    def _attested_engagement(self):
        ml.record(self.eng, "executor", "xss", "opus", agent_id="leg-1", source="dispatch-explicit", attest=True)
        ml.record(self.eng, "reviewer", "xss", "sonnet", agent_id="xss-reflected-verify",
                  source="agent-frontmatter-pin", attest=True)
        prov.emit_dispatch(self.eng, role="executor", model="opus", source="dispatch-explicit",
                           agent_id="leg-1", engine="ClaudeCodeEngine", session_id="sess-1",
                           prompt_sha256="a" * 64, invocation_sha256="b" * 64)
        prov.attest_engagement(self.eng, repo=self.repo)

    def test_valid_attested_engagement_verifies(self):
        self._attested_engagement()
        res = prov.verify_engagement(self.eng)
        self.assertTrue(res["present"])
        self.assertTrue(res["ok"], res["errors"])
        self.assertEqual(res["dispatch_count"], 1)
        self.assertEqual(res["verdict_count"], 1)
        self.assertEqual(res["verdicts_covered"], 1)
        self.assertEqual(res["ledger_attested"], 2)
        self.assertEqual(res["ledger_entries"], 2)
        self.assertTrue(res["manifest_ok"])
        # receipt binds reviewer model + prompt hash + evidence hash + engine invocation + timestamp
        vreceipts = [json.loads(p.read_text(encoding="utf-8"))
                     for p in (self.eng / "runtime" / "provenance" / "receipts").glob("verdict-*.json")]
        self.assertEqual(len(vreceipts), 1)
        payload = vreceipts[0]["payload"]
        self.assertEqual(payload["reviewer"], "xss-reflected-verify")
        self.assertEqual(payload["reviewer_model"], "sonnet")
        self.assertTrue(payload["reviewer_prompt_sha256"])
        self.assertRegex(payload["evidence_sha256"], r"^[0-9a-f]{64}$")
        self.assertEqual(payload["engine_invocation"]["session_id"], "sess-1")
        self.assertTrue(payload["engine_invocation"]["dispatch_receipt_ids"])
        self.assertTrue(payload["ts"])

    def test_verdict_tamper_after_attestation_detected(self):
        self._attested_engagement()
        vp = self.eng / "reviews" / "RS-2026-001.verdict.json"
        vp.write_text(json.dumps({"verdict": "rejected", "reviewer": "xss-reflected-verify"}), encoding="utf-8")
        res = prov.verify_engagement(self.eng)
        self.assertFalse(res["ok"])
        self.assertTrue(any("altered since attestation" in e for e in res["errors"]), res["errors"])

    def test_unattested_or_edited_ledger_entry_detected(self):
        self._attested_engagement()
        lp = self.eng / "runtime" / "model_ledger.json"
        led = json.loads(lp.read_text(encoding="utf-8"))
        led["entries"][0]["model"] = "sonnet"          # edit an attested field
        lp.write_text(json.dumps(led, indent=2) + "\n", encoding="utf-8")
        res = prov.verify_engagement(self.eng)
        self.assertFalse(res["ok"])
        self.assertTrue(any("not dispatcher-attested" in e for e in res["errors"]), res["errors"])
        # unsigned entry (direct record(attest=False)) is also flagged
        eng2 = self.tmp / "eng2"
        (eng2 / "runtime").mkdir(parents=True)
        ml.record(eng2, "executor", "xss", "opus")
        prov.attest_engagement(eng2, repo=self.repo)
        res2 = prov.verify_engagement(eng2)
        self.assertFalse(res2["ok"])
        self.assertTrue(any("not dispatcher-attested" in e for e in res2["errors"]), res2["errors"])

    def test_receipt_tamper_and_manifest_edit_detected(self):
        self._attested_engagement()
        rp = next((self.eng / "runtime" / "provenance" / "receipts").glob("dispatch-*.json"))
        env = json.loads(rp.read_text(encoding="utf-8"))
        env["payload"]["model"] = "haiku"
        rp.write_text(json.dumps(env), encoding="utf-8")
        res = prov.verify_engagement(self.eng)
        self.assertFalse(res["ok"])
        self.assertTrue(any("signature does not verify" in e for e in res["errors"]), res["errors"])
        # manifest edited to drop a receipt -> mismatch
        mp = self.eng / "runtime" / "provenance" / "manifest.json"
        menv = json.loads(mp.read_text(encoding="utf-8"))
        menv["payload"]["receipts"] = []
        mp.write_text(json.dumps(menv), encoding="utf-8")
        res2 = prov.verify_engagement(self.eng)
        self.assertFalse(res2["ok"])
        self.assertTrue(any("manifest" in e for e in res2["errors"]), res2["errors"])

    def test_unattested_verdict_file_detected(self):
        self._attested_engagement()
        (self.eng / "reviews" / "RS-2026-002.verdict.json").write_text(json.dumps({
            "verdict": "accepted", "reviewer": "xss-reflected-verify"}), encoding="utf-8")
        res = prov.verify_engagement(self.eng)
        self.assertFalse(res["ok"])
        self.assertTrue(any("no signed receipt" in e for e in res["errors"]), res["errors"])

    def test_legacy_engagement_has_no_provenance_and_is_not_present(self):
        eng = self.tmp / "legacy"
        (eng / "runtime").mkdir(parents=True)
        res = prov.verify_engagement(eng)
        self.assertFalse(res["present"])
        self.assertTrue(res["ok"])

    def test_cli_verify_exit_codes(self):
        self._attested_engagement()
        self.assertEqual(prov.main(["--verify", "--engagement", str(self.eng)]), 0)
        (self.eng / "reviews" / "RS-2026-001.verdict.json").write_text("{}", encoding="utf-8")
        self.assertEqual(prov.main(["--verify", "--engagement", str(self.eng)]), 3)


class TestGateIntegration(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = pathlib.Path(self._tmp.name)
        self.eng = self.tmp / "eng"
        (self.eng / "reviews").mkdir(parents=True)
        (self.eng / "runtime").mkdir(parents=True)
        (self.eng / "reviews" / "RS-2026-001.verdict.json").write_text(json.dumps({
            "verdict": "accepted", "reviewer": "xss-reflected-verify"}), encoding="utf-8")
        self._env = _temp_key(self.tmp)
        self._env.__enter__()
        self.addCleanup(self._env.__exit__, None, None, None)
        self.vc = _load_vc()

    def test_legacy_engagement_warns_not_hard(self):
        hard, warns, summary = self.vc._provenance_check(self.eng, [])
        self.assertEqual(hard, [])
        self.assertTrue(any("no runtime/provenance" in w for w in warns), warns)
        self.assertFalse(summary["present"])

    def test_valid_provenance_passes(self):
        prov.attest_engagement(self.eng, repo=None)
        hard, warns, summary = self.vc._provenance_check(self.eng, [])
        self.assertEqual(hard, [])
        self.assertEqual(warns, [])
        self.assertTrue(summary["ok"])

    def test_tampered_provenance_warns_midhunt_and_hard_when_armed(self):
        prov.attest_engagement(self.eng, repo=None)
        (self.eng / "reviews" / "RS-2026-001.verdict.json").write_text(
            json.dumps({"verdict": "rejected", "reviewer": "xss-reflected-verify"}), encoding="utf-8")
        hard, warns, _ = self.vc._provenance_check(self.eng, [])
        self.assertEqual(hard, [])                         # mid-hunt: warning only
        self.assertTrue(any("altered since attestation" in w for w in warns), warns)
        # arm the gates with a consolidated report
        (self.eng / "report").mkdir()
        (self.eng / "report" / "findings_consolidated.json").write_text(
            json.dumps({"findings": [], "attack_chains": []}), encoding="utf-8")
        hard2, warns2, _ = self.vc._provenance_check(self.eng, [])
        self.assertTrue(hard2, "tampered provenance must hard-fail once the gates arm")
        self.assertTrue(any("altered since attestation" in h for h in hard2), hard2)


class TestP2ProvenanceBindings(unittest.TestCase):
    """P2 provenance tightening: verdict receipts bind the P2 contract (negative control / positive PoC /
    expected-vs-observed / CVSS), the evidence-vault seal, and the reviewer's attested model identity."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = pathlib.Path(self._tmp.name)
        self.eng = self.tmp / "eng"
        (self.eng / "reviews").mkdir(parents=True)
        (self.eng / "runtime").mkdir(parents=True)
        (self.eng / "evidence").mkdir()
        (self.eng / "evidence" / "resp.http").write_text("HTTP/1.1 200 OK\nproof\n", encoding="utf-8")
        (self.eng / "evidence" / "neg.txt").write_text("benign control: no execution\n", encoding="utf-8")
        (self.eng / "evidence" / "manifest.json").write_text(json.dumps({
            "artifacts": [{"path": "evidence/resp.http", "sha256": "a" * 64}],
            "time_anchor": {"manifest_digest": "seal-digest-1"},
        }), encoding="utf-8")
        self.finding = {
            "id": "RS-2026-001",
            "title": "x",
            "evidence": [{"type": "request_response", "ref": "evidence/resp.http"}],
            "positive_poc": {"description": "payload executes",
                             "evidence_refs": ["evidence/resp.http"]},
            "negative_control": {"description": "benign variant", "expected": "no execution",
                                 "observed": "no execution", "equivalent": True,
                                 "evidence_refs": ["evidence/neg.txt"]},
            "expected_vs_observed": {"expected": "exec", "observed": "exec"},
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        }
        (self.eng / "findings.json").write_text(json.dumps([self.finding]), encoding="utf-8")
        (self.eng / "reviews" / "RS-2026-001.verdict.json").write_text(json.dumps({
            "verdict": "accepted", "reviewer": "xss-reflected-verify"}), encoding="utf-8")
        (self.eng / "runtime" / "session.json").write_text(json.dumps({"session_id": "sess-1"}), encoding="utf-8")
        self.repo = self.tmp / "repo"
        adir = self.repo / ".claude" / "agents"
        adir.mkdir(parents=True)
        (adir / "xss-reflected-verify.md").write_text(
            "---\nname: xss-reflected-verify\nmodel: sonnet\n---\nbody\n", encoding="utf-8")
        self._env = _temp_key(self.tmp)
        self._env.__enter__()
        self.addCleanup(self._env.__exit__, None, None, None)

    def _attest(self):
        ml.record(self.eng, "executor", "xss", "opus", agent_id="leg-1", source="dispatch-explicit", attest=True)
        ml.record(self.eng, "reviewer", "xss", "sonnet", agent_id="xss-reflected-verify",
                  source="agent-frontmatter-pin", attest=True)
        prov.emit_dispatch(self.eng, role="executor", model="opus", agent_id="leg-1", session_id="sess-1")
        prov.attest_engagement(self.eng, repo=self.repo)

    def _verdict_receipt(self):
        p = next((self.eng / "runtime" / "provenance" / "receipts").glob("verdict-*.json"))
        return json.loads(p.read_text(encoding="utf-8"))

    def test_receipt_binds_contract_seal_vendor_and_identity(self):
        self._attest()
        res = prov.verify_engagement(self.eng)
        self.assertTrue(res["ok"], res["errors"])
        payload = self._verdict_receipt()["payload"]
        self.assertRegex(payload["contract"]["negative_control_sha256"], r"^[0-9a-f]{64}$")
        self.assertRegex(payload["contract"]["positive_poc_sha256"], r"^[0-9a-f]{64}$")
        self.assertEqual(payload["evidence_seal_sha256"], "seal-digest-1")
        self.assertEqual(payload["reviewer_vendor"], "anthropic")
        self.assertEqual(payload["reviewer_model_family"], "sonnet")
        self.assertTrue(payload["reviewer_dispatch"]["model_ledger_entry_sha256"])
        self.assertTrue(payload["reviewer_dispatch"]["dispatch_digest"])

    def test_negative_control_tamper_after_attestation_detected(self):
        self._attest()
        f = json.loads((self.eng / "findings.json").read_text(encoding="utf-8"))
        f[0]["negative_control"]["description"] = "rewritten after review"
        (self.eng / "findings.json").write_text(json.dumps(f), encoding="utf-8")
        res = prov.verify_engagement(self.eng)
        self.assertFalse(res["ok"])
        self.assertTrue(any("negative_control changed since attestation" in e for e in res["errors"]),
                        res["errors"])

    def test_negative_control_evidence_file_tamper_detected(self):
        self._attest()
        (self.eng / "evidence" / "neg.txt").write_text("tampered control\n", encoding="utf-8")
        res = prov.verify_engagement(self.eng)
        self.assertFalse(res["ok"])
        self.assertTrue(any("negative-control digest changed" in e for e in res["errors"]), res["errors"])

    def test_evidence_seal_tamper_detected(self):
        self._attest()
        mp = self.eng / "evidence" / "manifest.json"
        doc = json.loads(mp.read_text(encoding="utf-8"))
        doc["time_anchor"]["manifest_digest"] = "seal-digest-2"
        mp.write_text(json.dumps(doc), encoding="utf-8")
        res = prov.verify_engagement(self.eng)
        self.assertFalse(res["ok"])
        self.assertTrue(any("evidence-vault seal changed" in e for e in res["errors"]), res["errors"])

    def test_reviewer_model_identity_replacement_detected(self):
        self._attest()
        lp = self.eng / "runtime" / "model_ledger.json"
        led = json.loads(lp.read_text(encoding="utf-8"))
        new_entry = {
            "role": "reviewer", "category": "xss", "model": "opus", "model_family": "opus",
            "vendor": "anthropic", "agent_id": "xss-reflected-verify",
            "source": "agent-frontmatter-pin",
        }
        new_entry["attestation"] = prov.attest_entry(new_entry)
        led["entries"] = [e for e in led["entries"] if e.get("role") != "reviewer"] + [new_entry]
        lp.write_text(json.dumps(led, indent=2) + "\n", encoding="utf-8")
        res = prov.verify_engagement(self.eng)
        self.assertFalse(res["ok"])
        joined = " ".join(res["errors"])
        self.assertIn("no longer bound to its attested model-ledger entry", joined)
        self.assertIn("reviewer model identity drift", joined)

    def test_vendor_helper_matches_model_ledger_taxonomy(self):
        for model in ("opus", "claude-sonnet-4-5", "deepseek/deepseek-v4.1-flash",
                      "deepseek-v4-pro", "openai/gpt-4o", "mistral-large", "anthropic/claude-x", ""):
            self.assertEqual(prov._vendor_of(model), ml.vendor_of(model), model)


if __name__ == "__main__":
    unittest.main()
