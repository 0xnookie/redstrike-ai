#!/usr/bin/env python3
"""
Unit tests for scripts/model_ledger.py -- the cross-model dispatch ledger (roadmap L-H): MEASURE what the
`model:` pin ASSERTS.

Covers: model_family normalization (the exact "same model family" rule), record/read round-trip, lock-safe
CONCURRENT appends (a wave's parallel subagents each record without clobbering), diversity_assessment
(cross_model True when the adversary ran on a different family than the executors, False when all same /
unmeasurable), and that the schema VALIDATES a well-formed ledger and REJECTS a malformed entry.

Stdlib only, runnable as `python test_model_ledger.py` (the CI convention).
"""
import json
import pathlib
import sys
import tempfile
import threading
import unittest

HERE = pathlib.Path(__file__).resolve()
SCRIPTS = HERE.parents[1]
REPO = HERE.parents[2]
sys.path.insert(0, str(SCRIPTS))
sys.path.insert(0, str(REPO / "skills" / "_contract"))

import model_ledger as ml  # noqa: E402
import verify_completion as vc  # noqa: E402 — reuse the real schema-validation path the gate uses

SCHEMA_REL = "skills/_contract/model_ledger.schema.json"


class ModelFamily(unittest.TestCase):
    """The exact normalization the same-model check compares."""

    def test_opus_spellings(self):
        for s in ("opus", "Opus", "claude-opus-4-8", "Opus 4.8", "us.anthropic.claude-opus-4"):
            self.assertEqual(ml.model_family(s), "opus", s)

    def test_sonnet_and_haiku(self):
        self.assertEqual(ml.model_family("claude-sonnet-4-5-20250101"), "sonnet")
        self.assertEqual(ml.model_family("Sonnet 5.5"), "sonnet")
        self.assertEqual(ml.model_family("claude-3-5-haiku-20241022"), "haiku")

    def test_empty(self):
        self.assertEqual(ml.model_family(""), "")
        self.assertEqual(ml.model_family(None), "")

    def test_same_family_different_spelling(self):
        self.assertEqual(ml.model_family("opus"), ml.model_family("claude-opus-4-8"))
        self.assertNotEqual(ml.model_family("opus"), ml.model_family("sonnet"))


class VendorOf(unittest.TestCase):
    """The LOCKED vendor taxonomy (spec §2.1) — NARROWER than model_family: the default opus executor and
    sonnet reviewer are DIFFERENT families but the SAME vendor 'anthropic', so every new vendor rule
    no-ops on the all-Claude default."""

    def test_anchor_vendor_constant(self):
        self.assertEqual(ml.ANCHOR_VENDOR, "anthropic")

    def test_anthropic_from_claude_and_family_tokens(self):
        for s in ("claude-opus-5-5", "opus", "sonnet", "haiku", "Opus 4.8",
                  "claude-3-5-haiku-20241022", "anthropic/claude-sonnet-5-5",
                  "us.anthropic.claude-opus-4"):
            self.assertEqual(ml.vendor_of(s), "anthropic", s)

    def test_deepseek(self):
        self.assertEqual(ml.vendor_of("deepseek/deepseek-chat"), "deepseek")
        self.assertEqual(ml.vendor_of("deepseek-reasoner"), "deepseek")
        self.assertEqual(ml.vendor_of("deepseek-chat"), "deepseek")

    def test_slug_prefix(self):
        self.assertEqual(ml.vendor_of("openai/gpt-4o"), "openai")
        self.assertEqual(ml.vendor_of("meta-llama/llama-3-70b"), "meta-llama")

    def test_unknown_and_empty(self):
        self.assertEqual(ml.vendor_of("mistral-large"), "unknown")   # no slug, not anchor/deepseek
        self.assertEqual(ml.vendor_of(""), "")
        self.assertEqual(ml.vendor_of(None), "")

    def test_vendor_is_narrower_than_family(self):
        # opus and sonnet are DIFFERENT families but the SAME vendor
        self.assertNotEqual(ml.model_family("opus"), ml.model_family("sonnet"))
        self.assertEqual(ml.vendor_of("opus"), ml.vendor_of("sonnet"))


class RecordRead(unittest.TestCase):
    def test_round_trip(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            e = ml.record(eng, "executor", "xss", "claude-opus-4-8", agent_id="xss-reflected")
            self.assertEqual(e["role"], "executor")
            self.assertEqual(e["model_family"], "opus")
            self.assertEqual(e["vendor"], "anthropic")        # additive vendor field (spec §2.2)
            self.assertEqual(e["agent_id"], "xss-reflected")
            led = ml.read(eng)
            self.assertEqual(led["version"], ml.SCHEMA_VERSION)
            self.assertEqual(led["engagement"], eng.name)
            self.assertEqual(len(led["entries"]), 1)
            self.assertEqual(led["entries"][0]["category"], "xss")
            # the file lives under runtime/
            self.assertTrue((eng / "runtime" / "model_ledger.json").is_file())

    def test_adversary_category_is_null(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            e = ml.record(eng, "exhaustion-adversary", None, "sonnet")
            self.assertIsNone(e["category"])

    def test_missing_ledger_reads_empty(self):
        with tempfile.TemporaryDirectory() as d:
            led = ml.read(pathlib.Path(d))
            self.assertEqual(led["entries"], [])

    def test_bad_role_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(ValueError):
                ml.record(pathlib.Path(d), "banana", "xss", "opus")

    def test_empty_model_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(ValueError):
                ml.record(pathlib.Path(d), "executor", "xss", "")

    def test_concurrent_appends_are_lock_safe(self):
        """A wave's parallel subagents each record once; every record must survive (no last-write-wins clobber)."""
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            N = 24

            def worker(i):
                ml.record(eng, "executor", f"class-{i}", "opus" if i % 2 else "sonnet")

            threads = [threading.Thread(target=worker, args=(i,)) for i in range(N)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
            led = ml.read(eng)
            self.assertEqual(len(led["entries"]), N, "a concurrent record was clobbered")
            self.assertEqual({e["category"] for e in led["entries"]}, {f"class-{i}" for i in range(N)})


class Diversity(unittest.TestCase):
    def test_cross_model_true_when_adversary_differs(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            ml.record(eng, "executor", "xss", "opus")
            ml.record(eng, "executor", "sqli", "claude-opus-4-8")   # same family, different spelling
            ml.record(eng, "exhaustion-adversary", None, "sonnet")
            a = ml.diversity_assessment(eng)
            self.assertTrue(a["cross_model_available"])
            self.assertEqual(a["executors_models"], ["opus"])
            self.assertEqual(a["adversary_model"], "sonnet")

    def test_cross_model_false_when_all_same(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            ml.record(eng, "executor", "xss", "opus")
            ml.record(eng, "reviewer", "xss", "opus", agent_id="xss-reflected-verify")
            ml.record(eng, "exhaustion-adversary", None, "claude-opus-4-8")   # STILL opus — the collapse
            a = ml.diversity_assessment(eng)
            self.assertFalse(a["cross_model_available"])
            self.assertEqual(a["adversary_model"], "opus")
            self.assertIn("same model family", a["reason"].lower())

    def test_cross_model_true_via_reviewer(self):
        """A `*-verify` reviewer on a different family than the executors also counts as cross-model."""
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            ml.record(eng, "executor", "xss", "opus")
            ml.record(eng, "reviewer", "xss", "sonnet", agent_id="xss-reflected-verify")
            a = ml.diversity_assessment(eng)
            self.assertTrue(a["cross_model_available"])
            self.assertEqual(a["reviewers_models"], ["sonnet"])

    def test_unmeasurable_without_executors(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            ml.record(eng, "exhaustion-adversary", None, "sonnet")  # no executor recorded
            a = ml.diversity_assessment(eng)
            self.assertFalse(a["cross_model_available"])
            self.assertEqual(a["executors_models"], [])
            self.assertIn("cannot be measured", a["reason"])


class VendorDiversity(unittest.TestCase):
    """The ADDITIVE vendor axis (spec §2.1/§3): distinguishes cross-FAMILY-same-vendor (opus vs sonnet ->
    NOT cross-vendor) from cross-VENDOR (anthropic vs deepseek). The all-Claude default MUST report
    cross_vendor_available=False with an honest 'by design' reason, while the family-based guarantee is
    unchanged."""

    def test_default_all_anthropic_is_not_cross_vendor(self):
        """THE INVARIANT: opus executor + sonnet reviewer + sonnet adversary = family-diverse but one
        vendor 'anthropic' -> cross_vendor_available False, by design (NOT a defect)."""
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            ml.record(eng, "executor", "xss", "opus")
            ml.record(eng, "reviewer", "xss", "sonnet", agent_id="xss-reflected-verify")
            ml.record(eng, "exhaustion-adversary", None, "sonnet")
            # the family axis still sees the designed diversity (unchanged behaviour)
            self.assertTrue(ml.diversity_assessment(eng)["cross_model_available"])
            self.assertTrue(ml.reviewer_cross_model(eng)["reviewer_diverse"])
            # the vendor axis sees ONE vendor -> no cross-vendor, by design
            va = ml.vendor_diversity_assessment(eng)
            self.assertFalse(va["cross_vendor_available"])
            self.assertEqual(va["executor_vendors"], ["anthropic"])
            self.assertEqual(va["reviewer_vendors"], ["anthropic"])
            self.assertEqual(va["adversary_vendor"], "anthropic")
            self.assertIn("by design", va["reason"].lower())

    def test_cross_vendor_true_via_reviewer(self):
        """A non-anchor (deepseek) executor verified by the anchor (anthropic) reviewer IS cross-vendor."""
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            ml.record(eng, "executor", "xss", "deepseek/deepseek-chat")
            ml.record(eng, "reviewer", "xss", "sonnet", agent_id="xss-reflected-verify")
            va = ml.vendor_diversity_assessment(eng)
            self.assertTrue(va["cross_vendor_available"])
            self.assertEqual(va["executor_vendors"], ["deepseek"])
            self.assertEqual(va["reviewer_vendors"], ["anthropic"])

    def test_cross_vendor_true_via_adversary(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            ml.record(eng, "executor", "xss", "deepseek-chat")
            ml.record(eng, "exhaustion-adversary", None, "opus")   # anchor adversary over deepseek exec
            va = ml.vendor_diversity_assessment(eng)
            self.assertTrue(va["cross_vendor_available"])
            self.assertEqual(va["adversary_vendor"], "anthropic")

    def test_non_anchor_same_vendor_collapse_is_not_cross_vendor(self):
        """A deepseek executor verified by a deepseek reviewer is same-vendor -> NOT cross-vendor (and the
        reason is NOT the 'by design' anchor message)."""
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            ml.record(eng, "executor", "xss", "deepseek/deepseek-chat")
            ml.record(eng, "reviewer", "xss", "deepseek-reasoner", agent_id="xss-reflected-verify")
            va = ml.vendor_diversity_assessment(eng)
            self.assertFalse(va["cross_vendor_available"])
            self.assertEqual(va["executor_vendors"], ["deepseek"])
            self.assertNotIn("by design", va["reason"].lower())
            self.assertIn("not achieved", va["reason"].lower())

    def test_unmeasurable_without_executors(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            ml.record(eng, "reviewer", "xss", "sonnet")   # no executor recorded
            va = ml.vendor_diversity_assessment(eng)
            self.assertFalse(va["cross_vendor_available"])
            self.assertEqual(va["executor_vendors"], [])
            self.assertIn("cannot be measured", va["reason"])

    def test_missing_ledger_never_raises(self):
        with tempfile.TemporaryDirectory() as d:
            va = ml.vendor_diversity_assessment(pathlib.Path(d))   # empty/missing ledger
            self.assertFalse(va["cross_vendor_available"])
            self.assertEqual(va["executor_vendors"], [])

    def test_back_compat_derives_vendor_on_read(self):
        """An older record WITHOUT a stored `vendor` field derives it from `model` on read (same verdict)."""
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            ml.record(eng, "executor", "xss", "deepseek/deepseek-chat")
            ml.record(eng, "reviewer", "xss", "sonnet", agent_id="xss-reflected-verify")
            led = ml.read(eng)
            for e in led["entries"]:
                e.pop("vendor", None)   # simulate a pre-vendor ledger on disk
            ml.atomic_write(ml._ledger_path(eng), json.dumps(led, indent=2) + "\n")
            # confirm the field is actually gone on disk
            self.assertTrue(all("vendor" not in e for e in ml.read(eng)["entries"]))
            va = ml.vendor_diversity_assessment(eng)
            self.assertTrue(va["cross_vendor_available"])   # derived from model, same result
            self.assertEqual(va["executor_vendors"], ["deepseek"])


class RecordSafe(unittest.TestCase):
    """The non-raising dispatch-path wrapper (Keystone A): it must NEVER raise and must SKIP an
    unknown/falsy model rather than fabricate a meaningless entry."""

    def test_skips_falsy_model(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            self.assertIsNone(ml.record_safe(eng, "executor", ""))
            self.assertIsNone(ml.record_safe(eng, "executor", None))
            self.assertEqual(ml.read(eng)["entries"], [])  # nothing fabricated

    def test_swallows_bad_role(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            self.assertIsNone(ml.record_safe(eng, "wizard", "opus"))  # bad role -> swallowed, not raised

    def test_records_a_good_dispatch(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            e = ml.record_safe(eng, "executor", "claude-opus-4-8", "xss", agent_id="xss-reflected")
            self.assertEqual(e["model_family"], "opus")
            self.assertEqual(len(ml.read(eng)["entries"]), 1)


class ReviewerSplit(unittest.TestCase):
    """Routing-$ observability: the realized reviewer family split vs the sonnet pin."""

    def test_not_measured_without_reviewers(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            ml.record(eng, "executor", "xss", "opus")       # executors don't count toward the reviewer split
            sp = ml.reviewer_split(eng)
            self.assertFalse(sp["measured"])
            self.assertEqual(sp["total"], 0)

    def test_all_on_pin(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            ml.record(eng, "reviewer", "xss", "sonnet")
            ml.record(eng, "secondary-review", None, "claude-sonnet-4-5")  # folded into the review population
            sp = ml.reviewer_split(eng)
            self.assertTrue(sp["measured"])
            self.assertEqual(sp["total"], 2)
            self.assertEqual(sp["off_pin"], 0)
            self.assertFalse(sp["ran_opus_despite_pin"])

    def test_opus_despite_pin_is_flagged(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            ml.record(eng, "reviewer", "xss", "sonnet")
            ml.record(eng, "reviewer", "idor", "opus")      # the cost-saving that did NOT materialize
            sp = ml.reviewer_split(eng)
            self.assertEqual(sp["off_pin"], 1)
            self.assertEqual(sp["off_pin_families"], ["opus"])
            self.assertTrue(sp["ran_opus_despite_pin"])


class Schema(unittest.TestCase):
    def test_valid_ledger_validates(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            ml.record(eng, "executor", "xss", "opus", agent_id="xss-reflected")
            ml.record(eng, "exhaustion-adversary", None, "sonnet")
            led = ml.read(eng)
            ok, note = vc._validate_against_schema(led, SCHEMA_REL)
            self.assertTrue(ok, note)

    def test_vendor_field_validates(self):
        """The additive `vendor` field (spec §2.2) is an allowed optional property in the schema."""
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            ml.record(eng, "executor", "xss", "deepseek/deepseek-chat")  # stores vendor='deepseek'
            led = ml.read(eng)
            self.assertEqual(led["entries"][0]["vendor"], "deepseek")
            ok, note = vc._validate_against_schema(led, SCHEMA_REL)
            self.assertTrue(ok, note)

    def test_malformed_entry_rejected(self):
        bad = {"version": 1, "engagement": "x", "entries": [
            {"role": "wizard", "model": "opus", "ts": "2026-01-01T00:00:00Z"}]}  # role not in enum
        ok, note = vc._validate_against_schema(bad, SCHEMA_REL)
        self.assertFalse(ok, note)

    def test_unexpected_property_rejected(self):
        bad = {"version": 1, "engagement": "x", "entries": [
            {"role": "executor", "model": "opus", "ts": "2026-01-01T00:00:00Z", "surprise": 1}]}
        ok, note = vc._validate_against_schema(bad, SCHEMA_REL)
        self.assertFalse(ok, note)

    def test_missing_required_field_rejected(self):
        bad = {"version": 1, "engagement": "x", "entries": [{"role": "executor", "ts": "t"}]}  # no model
        ok, note = vc._validate_against_schema(bad, SCHEMA_REL)
        self.assertFalse(ok, note)


class SourceProvenance(unittest.TestCase):
    """A3/A4 honesty: the optional `source` tag is stored + schema-valid, absent when not given."""

    def test_source_stored_and_absent(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            e1 = ml.record(eng, "executor", "xss", "opus", source="executor-convention-pin")
            self.assertEqual(e1["source"], "executor-convention-pin")
            e2 = ml.record(eng, "executor", "xss", "opus")
            self.assertNotIn("source", e2)

    def test_schema_accepts_source(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            ml.record(eng, "reviewer", "cors", "sonnet", agent_id="cors-verify",
                      source="agent-frontmatter-pin")
            ok, note = vc._validate_against_schema(ml.read(eng), SCHEMA_REL)
            self.assertTrue(ok, note)


class FrontmatterPinInference(unittest.TestCase):
    """A3: record reviewer/adversary model FAMILIES at close from the agent `model:` frontmatter pins."""

    def _repo_with_agents(self, base):
        adir = base / "_repo" / ".claude" / "agents"
        adir.mkdir(parents=True)
        (adir / "cors-verify.md").write_text("---\nname: cors-verify\nmodel: sonnet\n---\nbody\n", encoding="utf-8")
        (adir / "exhaustion-adversary.md").write_text("---\nmodel: sonnet\n---\n", encoding="utf-8")
        (adir / "adversarial-verify.md").write_text("---\nmodel: opus\n---\n", encoding="utf-8")
        return base / "_repo"

    def test_agent_model_pin(self):
        with tempfile.TemporaryDirectory() as d:
            repo = self._repo_with_agents(pathlib.Path(d))
            self.assertEqual(ml.agent_model_pin(repo, "cors-verify"), "sonnet")
            self.assertEqual(ml.agent_model_pin(repo, "adversarial-verify.md"), "opus")
            self.assertIsNone(ml.agent_model_pin(repo, "no-such"))

    def test_records_roles_and_is_idempotent(self):
        with tempfile.TemporaryDirectory() as d:
            base = pathlib.Path(d)
            repo = self._repo_with_agents(base)
            eng = base / "eng"
            ml.record(eng, "executor", "xss", "opus", agent_id="leg-1", source="executor-convention-pin")
            (eng / "reviews").mkdir(parents=True)
            (eng / "reviews" / "RS-1.verdict.json").write_text(
                json.dumps({"verdict": "accepted", "reviewer": "cors-verify"}), encoding="utf-8")
            (eng / "reviews" / "RS-1.secondary.verdict.json").write_text(
                json.dumps({"verdict": "accepted", "reviewer": "adversarial-verify"}), encoding="utf-8")
            (eng / "runtime").mkdir(parents=True, exist_ok=True)
            (eng / "runtime" / "exhaustion_review.json").write_text(
                json.dumps({"verdict": "no_gaps_found"}), encoding="utf-8")
            wrote = ml.record_review_models_from_pins(eng, repo)
            self.assertEqual(sorted(w["role"] for w in wrote),
                             ["exhaustion-adversary", "reviewer", "secondary-review"])
            self.assertTrue(all(w["source"] == "agent-frontmatter-pin" for w in wrote))
            # a second close must NOT duplicate the inferred records (idempotent)
            self.assertEqual(ml.record_review_models_from_pins(eng, repo), [])
            # with a sonnet adversary over opus executors, cross-model is now MEASURED available
            a = ml.diversity_assessment(eng)
            self.assertTrue(a["cross_model_available"])
            self.assertEqual(a["adversary_model"], "sonnet")


class SelfTest(unittest.TestCase):
    def test_selftest_passes(self):
        import io
        import contextlib
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(ml.selftest(), 0)


if __name__ == "__main__":
    unittest.main()
