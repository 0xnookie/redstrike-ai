#!/usr/bin/env python3
"""
Unit tests for the reviewer-rigor surfacing lint in scripts/validate.py (check #12,
`reviewer_rigor_errors`) -- the fix that makes the MEASURED evidence-sufficiency gate as uniform as the
weaker cvss gate already was.

Background: `scripts/evidence_score.py` is redstrike's "measured not asserted" crown jewel -- a 0-100
evidence-sufficiency score with 55/75 accept/downgrade bands. The shared rule lives in
`skills/_contract/verify-base.md`, but until this fix it was surfaced as an explicit reviewer STEP in
0 of 97 per-class `verify.md` gauntlets, while the weaker `scripts/cvss.py` step was surfaced in all 97.
`reviewer_rigor_errors` now enforces that EVERY findings-producer gauntlet names BOTH gate scripts, exactly
as the cvss step was already enforced -- so the stronger gate can never silently fall out of a reviewer's
runbook.

Core guarantees:
  * the REAL repo tree is clean -- every `skills/<class>/verify.md` surfaces BOTH scripts/cvss.py AND
    scripts/evidence_score.py (the check PASSES as shipped), and validate's own top-level scan records no
    reviewer-rigor error;
  * `reviewer_rigor_errors` FLAGS a gauntlet that drops the evidence-score step (the regression the lint
    exists to catch), FLAGS one that drops the cvss step, and passes a gauntlet that names both;
  * independent recomputation: every invokable producer verify.md contains both gate-script tokens.

validate.py's top-level repo scan appends to `validate.errors` but only prints/exits under
`if __name__ == "__main__"`, so importing it here binds its pure helpers and populates `errors` without an
interpreter exit. Stdlib only, runnable as `python test_validate_evidence_surface.py`.
"""
import pathlib
import sys
import unittest

HERE = pathlib.Path(__file__).resolve()
SCRIPTS = HERE.parents[1]
ROOT = HERE.parents[2]
sys.path.insert(0, str(SCRIPTS))

import validate as v  # noqa: E402

SKILLS = ROOT / "skills"
_PRODUCER_VERIFY = sorted(d / "verify.md" for d in SKILLS.iterdir()
                          if d.is_dir() and d.name != "_contract" and (d / "verify.md").is_file())


class RealTree(unittest.TestCase):
    """The shipped roster must surface the evidence-score step in every gauntlet -- the check vs reality."""

    def test_every_producer_verify_surfaces_both_gates(self):
        offenders = []
        for vf in _PRODUCER_VERIFY:
            errs = v.reviewer_rigor_errors(vf.parent.name, vf.read_text(encoding="utf-8", errors="replace"))
            if errs:
                offenders.extend(errs)
        self.assertEqual(offenders, [], f"every verify.md must surface both measured gates, got: {offenders}")

    def test_real_tree_has_no_reviewer_rigor_error(self):
        # validate's module-level scan (run at import) must record no reviewer-rigor surfacing error.
        rr = [e for e in v.errors if "/verify.md: " in e
              and ("scripts/evidence_score.py" in e or "scripts/cvss.py" in e)]
        self.assertEqual(rr, [], f"the top-level scan must flag no missing gate step, got: {rr}")

    def test_evidence_score_token_present_in_every_gauntlet(self):
        # independent recomputation of the invariant (not trusting the helper alone).
        self.assertTrue(_PRODUCER_VERIFY, "there must be producer verify.md files to check")
        missing = [vf.parent.name for vf in _PRODUCER_VERIFY
                   if "scripts/evidence_score.py" not in vf.read_text(encoding="utf-8", errors="replace")]
        self.assertEqual(missing, [], f"these gauntlets do not surface evidence_score.py: {missing}")

    def test_cvss_token_still_present_in_every_gauntlet(self):
        # the pre-existing cvss surfacing must be preserved by the refactor.
        missing = [vf.parent.name for vf in _PRODUCER_VERIFY
                   if "scripts/cvss.py" not in vf.read_text(encoding="utf-8", errors="replace")]
        self.assertEqual(missing, [], f"these gauntlets dropped the cvss.py step: {missing}")


class ReviewerRigorFixture(unittest.TestCase):
    """Synthesized gauntlet texts prove the helper FLAGS a dropped step and PASSES a complete one."""

    _COMPLETE = (
        "Run `scripts/cvss.py \"<CVSS vector>\"` for any Medium+ finding.\n"
        "Run `scripts/evidence_score.py --file <skill>/findings.json --id <id> --readback --impact`.\n")

    def test_complete_gauntlet_passes(self):
        self.assertEqual(v.reviewer_rigor_errors("foo", self._COMPLETE), [],
                         "a gauntlet naming both gate scripts must pass clean")

    def test_missing_evidence_score_is_flagged(self):
        text = "Run `scripts/cvss.py \"<CVSS vector>\"` for any Medium+ finding.\n"  # no evidence_score step
        errs = v.reviewer_rigor_errors("foo", text)
        self.assertTrue(errs, "dropping the evidence-score step must be flagged")
        self.assertTrue(any("foo/verify.md" in e and "scripts/evidence_score.py" in e for e in errs),
                        f"the foo evidence-score gap must be named, got: {errs}")
        self.assertFalse(any("scripts/cvss.py" in e for e in errs),
                         "the cvss step was present, so only the evidence-score error may fire")

    def test_missing_cvss_is_flagged(self):
        text = "Run `scripts/evidence_score.py --readback --impact` for every finding.\n"  # no cvss step
        errs = v.reviewer_rigor_errors("foo", text)
        self.assertTrue(any("foo/verify.md" in e and "scripts/cvss.py" in e for e in errs),
                        f"the foo cvss gap must be named, got: {errs}")

    def test_missing_both_is_flagged_twice(self):
        errs = v.reviewer_rigor_errors("foo", "a gauntlet that names neither gate script\n")
        self.assertEqual(len(errs), 2, f"both measured-gate steps must be flagged, got: {errs}")


if __name__ == "__main__":
    unittest.main()
