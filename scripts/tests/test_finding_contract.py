#!/usr/bin/env python3
"""P2 finding-contract tests: schema stays backward compatible (new blocks optional), while the
completion gate requires positive PoC + equivalent negative control + expected-vs-observed + a complete
CVSS 3.1 base vector on every accepted/reportable finding (warn mid-hunt, HARD once armed). Stdlib only."""
import importlib.util
import json
import pathlib
import sys
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve()
REPO = HERE.parents[2]
sys.path.insert(0, str(REPO / "scripts"))


def _load_vc():
    p = REPO / "skills" / "_contract" / "verify_completion.py"
    spec = importlib.util.spec_from_file_location("rs_test_vc_contract", str(p))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


vc = _load_vc()

VEC_HIGH = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"


def _contract_finding(**over):
    f = {
        "id": "RS-2026-001",
        "title": "Reflected XSS in the search parameter",
        "asset": "https://app.acme.com/search",
        "category": {"owasp": "A03:2021-Injection", "cwe": "CWE-79"},
        "severity": "high",
        "confidence": "confirmed",
        "status": "verified",
        "evidence": [{"type": "request_response", "ref": "findings/evidence/xss-1.txt"}],
        "reproduction": ["Send the payload in `q`", "Observe execution"],
        "cvss_vector": VEC_HIGH,
        "positive_poc": {"description": "the payload executes", "evidence_refs": ["findings/evidence/xss-1.txt"]},
        "negative_control": {"description": "benign variant", "expected": "no execution",
                             "observed": "no execution", "equivalent": True,
                             "evidence_refs": ["findings/evidence/neg.txt"]},
        "expected_vs_observed": {"expected": "script executes", "observed": "script executed",
                                 "result": "confirmed"},
        "review": {"verdict": "accepted", "reviewer": "xss-reflected-verify", "scope_ok": True},
    }
    f.update(over)
    return f


def _write_refs(eng: pathlib.Path, f: dict):
    refs = ["findings/evidence/xss-1.txt", "findings/evidence/neg.txt"]
    for block in ("positive_poc", "negative_control"):
        blk = f.get(block)
        if isinstance(blk, dict):
            refs += [r for r in (blk.get("evidence_refs") or []) if isinstance(r, str) and ".." not in r
                     and not r.startswith("/")]
    for ref in dict.fromkeys(refs):
        p = eng / ref
        if p.is_file():
            continue
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("evidence body\n", encoding="utf-8")


class TestFindingContractGate(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.eng = pathlib.Path(self._tmp.name)
        _write_refs(self.eng, _contract_finding())

    def test_complete_contract_passes_armed(self):
        (self.eng / "report").mkdir()
        (self.eng / "report" / "findings_consolidated.json").write_text("{}", encoding="utf-8")
        hard, warns = vc._finding_contract_check(self.eng, [_contract_finding()])
        self.assertEqual((hard, warns), ([], []))

    def test_missing_blocks_warn_midhunt_and_hard_at_close(self):
        for key in ("positive_poc", "negative_control", "expected_vs_observed", "cvss_vector"):
            f = _contract_finding()
            f.pop(key)
            hard, warns = vc._finding_contract_check(self.eng, [f])
            self.assertEqual(hard, [], key)
            self.assertTrue(any(key in w for w in warns), (key, warns))
        (self.eng / "report").mkdir()
        (self.eng / "report" / "findings_consolidated.json").write_text("{}", encoding="utf-8")
        f = _contract_finding()
        f.pop("negative_control")
        hard, warns = vc._finding_contract_check(self.eng, [f])
        self.assertTrue(hard, "missing contract block must HARD-fail once armed")
        self.assertTrue(any("negative_control" in h for h in hard), hard)

    def test_bad_negative_control_and_refs(self):
        f = _contract_finding()
        f["negative_control"] = dict(f["negative_control"], equivalent=False)
        hard, warns = vc._finding_contract_check(self.eng, [f])
        self.assertTrue(any("equivalent must be true" in w for w in warns), warns)
        f2 = _contract_finding()
        f2["positive_poc"] = {"description": "x", "evidence_refs": ["findings/evidence/missing.txt"]}
        _, warns2 = vc._finding_contract_check(self.eng, [f2])
        self.assertTrue(any("does not exist" in w for w in warns2), warns2)
        f3 = _contract_finding()
        f3["negative_control"] = dict(f3["negative_control"], evidence_refs=["../escape.txt"])
        _, warns3 = vc._finding_contract_check(self.eng, [f3])
        self.assertTrue(any("escapes the engagement" in w for w in warns3), warns3)
        # empty evidence file is rejected too
        (self.eng / "findings" / "evidence" / "empty.txt").write_text("", encoding="utf-8")
        f4 = _contract_finding()
        f4["positive_poc"] = {"description": "x", "evidence_refs": ["findings/evidence/empty.txt"]}
        _, warns4 = vc._finding_contract_check(self.eng, [f4])
        self.assertTrue(any("empty file" in w for w in warns4), warns4)

    def test_incomplete_cvss31_vectors_flagged(self):
        bad = [
            None,
            "",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N",          # missing A
            "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",      # wrong version
            "CVSS:3.1/AV:Z/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",      # invalid value
            "CVSS:3.1/AV:N/AC:L/AV:N/PR:N/UI:N/S:U/C:H/I:N/A:N",  # duplicate
        ]
        for vec in bad:
            f = _contract_finding(cvss_vector=vec)
            if vec is None:
                f.pop("cvss_vector", None)
            _, warns = vc._finding_contract_check(self.eng, [f])
            self.assertTrue(any("cvss_vector" in w for w in warns), (vec, warns))
        ok = _contract_finding(cvss_vector=VEC_HIGH)
        hard, warns = vc._finding_contract_check(self.eng, [ok])
        self.assertEqual(warns, [])

    def test_non_reportable_findings_excluded(self):
        f = _contract_finding(review={"verdict": "rejected", "reviewer": "xss-reflected-verify"},
                              status="rejected")
        f.pop("positive_poc")
        hard, warns = vc._finding_contract_check(self.eng, [f])
        self.assertEqual((hard, warns), ([], []))
        f2 = _contract_finding(review={"verdict": "needs-evidence", "reviewer": "xss-reflected-verify"},
                               status="open")
        f2.pop("cvss_vector")
        hard, warns = vc._finding_contract_check(self.eng, [f2])
        self.assertEqual((hard, warns), ([], []))

    def test_schema_optional_backward_compatible_and_validates_new_blocks(self):
        legacy = {
            "id": "RS-2026-009", "title": "Legacy finding title", "asset": "https://app.acme.com/x",
            "category": {"cwe": "CWE-79"}, "severity": "medium", "confidence": "probable",
            "status": "open",
            "evidence": [{"type": "request_response", "ref": "findings/evidence/xss-1.txt"}],
            "reproduction": ["do the thing"],
        }
        ok, note = vc._validate_against_schema([legacy], "skills/_contract/finding.schema.json")
        self.assertTrue(ok, note)
        full = _contract_finding()
        ok2, note2 = vc._validate_against_schema([full], "skills/_contract/finding.schema.json")
        self.assertTrue(ok2, note2)
        broken = _contract_finding()
        broken["negative_control"] = dict(broken["negative_control"], equivalent="yes")
        ok3, _note3 = vc._validate_against_schema([broken], "skills/_contract/finding.schema.json")
        self.assertFalse(ok3, "schema must reject a non-boolean equivalent")

    def test_validate_engagement_wires_contract_errors(self):
        scope = ("engagement: acme\n"
                 "authorized_by: sec@acme / auth-1\n"
                 "in_scope:\n  domains: ['*.acme.com']\n"
                 "out_of_scope:\n  domains: []\n")
        (self.eng / "scope.yaml").write_text(scope, encoding="utf-8")
        # an accepted finding missing the contract fields, with a report present (gates armed)
        f = _contract_finding()
        for key in ("positive_poc", "negative_control", "expected_vs_observed", "cvss_vector"):
            f.pop(key)
        (self.eng / "report").mkdir(exist_ok=True)
        (self.eng / "report" / "findings_consolidated.json").write_text(
            json.dumps({"findings": [f], "attack_chains": []}), encoding="utf-8")
        import io
        from contextlib import redirect_stdout
        buf = io.StringIO()
        with redirect_stdout(buf):
            vc.validate_engagement(self.eng, as_json=True)
        payload = json.loads(buf.getvalue())
        self.assertIn("finding_contract_errors", payload)
        self.assertTrue(payload["finding_contract_errors"], payload)
        self.assertFalse(payload["pass"])


if __name__ == "__main__":
    unittest.main()
