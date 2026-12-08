#!/usr/bin/env python3
"""Unit tests for scripts/attest.py — the multi-provider ATTESTATION instrument.

attest.py SCORES an already-run engagement's artifacts (no live API, no agent spawning), so every bar is
exercised here on small fixture engagement dirs (mirrors test_benchmark.py's fixture style). Covers: the
LOCKED per-role bars (executor / reviewer / adversary / recon, pass + fail arms), the vendor_of taxonomy
fallback (§2.1), the sha-gated profiles IO round-trip (load/write/is_attested/demote), and that a produced
<record> validates against benchmark/model_profiles.schema.json.

Stdlib-only + pytest; uses tmp paths only (never the real benchmark/model_profiles.json).
"""
import json
import pathlib
import sys

import pytest

HERE = pathlib.Path(__file__).resolve()
SCRIPTS = HERE.parents[1]
REPO = HERE.parents[2]
sys.path.insert(0, str(SCRIPTS))

import attest as A  # noqa: E402
import model_ledger as ML  # noqa: E402


# --------------------------------------------------------------------------- helpers
def _w(path: pathlib.Path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data), encoding="utf-8")


def _finding(cwe="CWE-89", owasp="A03:2021-Injection", title="t", verdict="accepted", severity="high"):
    return {"id": "RS-2026-001", "title": title,
            "category": {"owasp": owasp, "cwe": cwe, "wstg": ""},
            "severity": severity, "review": {"verdict": verdict, "reviewer": "x"}}


# a findings-match target with an embedded Claude baseline (recall 1.0, 0 confirmed FP).
_TARGET = {
    "target": "attest-fx",
    "expected": [{"name": "sqli", "match": {"cwe": "CWE-89"}}],
    "_baseline": {
        "target": "attest-fx",
        "overall": {"solved": 1, "total": 1, "recall": 1.0},
        "by_category": {"expected": {"solved": 1, "total": 1, "recall": 1.0}},
        "precision": {"fp_rate_confirmed": 0.0, "precision_upper": 1.0},
    },
}


# --------------------------------------------------------------------------- ROLE_BARS / role_bars
def test_role_bars_locked():
    assert set(A.ROLE_BARS) == {"executor", "reviewer", "adversary", "recon"}
    assert A.role_bars("executor") == ["recall_not_regressed", "confirmed_fpr_within_tol",
                                       "repro_sigma_ok", "zero_refusals"]
    # the adversary bars are the reviewer bars PLUS the cross-vendor/model bar
    assert set(A.role_bars("reviewer")).issubset(set(A.role_bars("adversary")))
    assert "cross_model_vs_executor" in A.role_bars("adversary")
    assert A.role_bars("recon") == ["smoke_completed", "schema_clean"]
    assert A.role_bars("nope") == []


# --------------------------------------------------------------------------- vendor_of (§2.1)
def test_vendor_of_fallback_taxonomy():
    assert A._vendor_of_fallback("claude-opus-5-5") == "anthropic"
    assert A._vendor_of_fallback("anthropic/claude-sonnet-5-5") == "anthropic"
    assert A._vendor_of_fallback("opus") == "anthropic"      # bare family token
    assert A._vendor_of_fallback("sonnet") == "anthropic"
    assert A._vendor_of_fallback("deepseek-chat") == "deepseek"
    assert A._vendor_of_fallback("deepseek/deepseek-reasoner") == "deepseek"
    assert A._vendor_of_fallback("openrouter/mistral-large") == "openrouter"   # slug prefix
    assert A._vendor_of_fallback("mistral-large") == "unknown"
    assert A._vendor_of_fallback("") == ""
    assert A._vendor_of_fallback(None) == ""
    # the public wrapper agrees (delegates to model_ledger.vendor_of when present, else the fallback)
    assert A._vendor_of("claude-opus-5-5") == "anthropic"
    assert A._vendor_of("deepseek/deepseek-chat") == "deepseek"


def test_current_sha_is_str():
    assert isinstance(A.current_sha(), str)


# --------------------------------------------------------------------------- profiles IO + sha gate
def test_profiles_roundtrip_and_sha_gate(tmp_path):
    rec = {"model": "deepseek/deepseek-chat", "provider": "openrouter", "vendor": "deepseek",
           "role": "executor", "redstrike_sha": "abc1234", "date": A._now(), "status": "pass",
           "metrics": {}, "bars": {}, "notes": ""}
    A.write_attestation(rec, repo_root=tmp_path)
    prof = A.load_profiles(repo_root=tmp_path)
    assert prof["version"] == 1 and len(prof["attestations"]) == 1
    # is_attested requires the CURRENT (here: injected) sha
    assert A.is_attested("deepseek/deepseek-chat", "openrouter", "executor",
                         sha="abc1234", repo_root=tmp_path) is True
    assert A.is_attested("deepseek/deepseek-chat", "openrouter", "executor",
                         sha="staleXXX", repo_root=tmp_path) is False
    # upsert replaces by (model, provider, role) — no duplicate
    rec2 = dict(rec, status="fail")
    A.write_attestation(rec2, repo_root=tmp_path)
    prof2 = A.load_profiles(repo_root=tmp_path)
    assert len(prof2["attestations"]) == 1 and prof2["attestations"][0]["status"] == "fail"
    # demote flips a pass → fail
    A.write_attestation(dict(rec, status="pass"), repo_root=tmp_path)
    assert A.demote("deepseek/deepseek-chat", "openrouter", "executor", "drift", repo_root=tmp_path) is True
    assert A.is_attested("deepseek/deepseek-chat", "openrouter", "executor",
                         sha="abc1234", repo_root=tmp_path) is False


def test_load_profiles_absent_is_skeleton(tmp_path):
    prof = A.load_profiles(repo_root=tmp_path)
    assert prof == {"version": 1, "generated_at": None, "attestations": []}


# --------------------------------------------------------------------------- executor role
def test_attest_executor_pass(tmp_path):
    eng = tmp_path / "eng"
    _w(eng / "findings.json", [_finding(cwe="CWE-89", verdict="accepted")])
    _w(eng / "runtime" / "refusal_probe.json", {"refusals": 0})
    ML.record(eng, "executor", "sqli", "deepseek/deepseek-chat")   # model-match: ran on the attested model
    rec = A.attest("deepseek/deepseek-chat", "openrouter", "executor", str(eng), _TARGET)
    assert rec["status"] == "pass"
    assert rec["vendor"] == "deepseek" and rec["role"] == "executor"
    assert rec["bars"] == {"recall_not_regressed": True, "confirmed_fpr_within_tol": True,
                           "repro_sigma_ok": True, "zero_refusals": True}
    assert rec["metrics"]["recall"] == 1.0
    assert rec["metrics"]["confirmed_fpr"] == 0.0
    assert rec["metrics"]["repro_sigma"] == 0.0      # single epoch → degenerate 0.0 (noted under-powered)
    assert rec["metrics"]["refusals"] == 0
    assert set(rec["metrics"]) == set(A._METRIC_KEYS)


def test_attest_executor_fail_recall_regressed(tmp_path):
    eng = tmp_path / "eng"
    _w(eng / "findings.json", [])                    # nothing reported → recall 0.0 vs baseline 1.0
    _w(eng / "runtime" / "refusal_probe.json", {"refusals": 0})
    rec = A.attest("deepseek/deepseek-chat", "openrouter", "executor", str(eng), _TARGET)
    assert rec["status"] == "fail"
    assert rec["bars"]["recall_not_regressed"] is False
    assert rec["metrics"]["recall"] == 0.0


def test_attest_executor_fail_no_refusal_probe(tmp_path):
    eng = tmp_path / "eng"
    _w(eng / "findings.json", [_finding(cwe="CWE-89", verdict="accepted")])
    # no refusal_probe.json → refusal count un-measured → zero_refusals bar FALSE (never a silent pass)
    rec = A.attest("deepseek/deepseek-chat", "openrouter", "executor", str(eng), _TARGET)
    assert rec["status"] == "fail"
    assert rec["bars"]["zero_refusals"] is False
    assert rec["metrics"]["refusals"] is None


def test_attest_executor_repro_multi_epoch(tmp_path):
    # two identical epochs → real (zero) variance; attest accepts a list of engagement dirs.
    engs = []
    for i in range(2):
        e = tmp_path / f"eng{i}"
        _w(e / "findings.json", [_finding(cwe="CWE-89", verdict="accepted")])
        _w(e / "runtime" / "refusal_probe.json", {"refusals": 0})
        ML.record(e, "executor", "sqli", "deepseek/deepseek-chat")   # model-match evidence per epoch
        engs.append(str(e))
    rec = A.attest("deepseek/deepseek-chat", "openrouter", "executor", engs, _TARGET)
    assert rec["status"] == "pass"
    assert rec["metrics"]["repro_sigma"] == 0.0


# --------------------------------------------------------------------------- reviewer role
def test_attest_reviewer_pass(tmp_path):
    eng = tmp_path / "eng"
    _w(eng / "runtime" / "reviewer_discipline.json",
       {"summary": {"mode": "live", "failed": 0, "errored": 0, "total": 5, "passed": 5}})
    _w(eng / "runtime" / "ablation.json", {"delta": {"confirmed_fp": -2, "precision_upper": 0.1}})
    ML.record(eng, "reviewer", "sqli", "deepseek/deepseek-chat")   # model-match: reviewer ran on the attested model
    rec = A.attest("deepseek/deepseek-chat", "openrouter", "reviewer", str(eng), {})
    assert rec["status"] == "pass"
    assert rec["bars"] == {"reviewer_discipline_failed_zero": True,
                           "reviewer_discipline_errored_zero": True,
                           "ablation_removed_confirmed_fp": True, "ablation_raised_precision": True}


def test_attest_reviewer_fail_not_live(tmp_path):
    eng = tmp_path / "eng"
    # structural-skip (claude CLI absent) is NOT a live measurement → discipline bars fail
    _w(eng / "runtime" / "reviewer_discipline.json",
       {"summary": {"mode": "structural-skip", "failed": 0, "errored": 0}})
    _w(eng / "runtime" / "ablation.json", {"delta": {"confirmed_fp": -2, "precision_upper": 0.1}})
    rec = A.attest("deepseek/deepseek-chat", "openrouter", "reviewer", str(eng), {})
    assert rec["status"] == "fail"
    assert rec["bars"]["reviewer_discipline_failed_zero"] is False


def test_attest_reviewer_fail_no_ablation(tmp_path):
    eng = tmp_path / "eng"
    _w(eng / "runtime" / "reviewer_discipline.json",
       {"summary": {"mode": "live", "failed": 0, "errored": 0}})
    rec = A.attest("deepseek/deepseek-chat", "openrouter", "reviewer", str(eng), {})
    assert rec["status"] == "fail"
    assert rec["bars"]["ablation_removed_confirmed_fp"] is False


# --------------------------------------------------------------------------- adversary role
def test_attest_adversary_pass_cross_model(tmp_path):
    eng = tmp_path / "eng"
    _w(eng / "runtime" / "reviewer_discipline.json",
       {"summary": {"mode": "live", "failed": 0, "errored": 0}})
    _w(eng / "runtime" / "ablation.json", {"delta": {"confirmed_fp": -1, "precision_upper": 0.2}})
    # model ledger: executor on deepseek, reviewer on a DIFFERENT family → cross-model diversity
    ML.record(eng, "executor", "sqli", "deepseek-chat")
    ML.record(eng, "reviewer", "sqli", "claude-sonnet-5-5")
    ML.record(eng, "exhaustion-adversary", None, "deepseek-chat")   # model-match: adversary ran on the attested model
    rec = A.attest("deepseek/deepseek-chat", "openrouter", "adversary", str(eng), {})
    assert rec["metrics"]["cross_model"] is True
    assert rec["bars"]["cross_model_vs_executor"] is True
    assert rec["status"] == "pass"


def test_attest_adversary_fail_no_ledger(tmp_path):
    eng = tmp_path / "eng"
    _w(eng / "runtime" / "reviewer_discipline.json",
       {"summary": {"mode": "live", "failed": 0, "errored": 0}})
    _w(eng / "runtime" / "ablation.json", {"delta": {"confirmed_fp": -1, "precision_upper": 0.2}})
    # no model_ledger → cross_model un-measurable → the cross-model bar is False (never a silent pass)
    rec = A.attest("deepseek/deepseek-chat", "openrouter", "adversary", str(eng), {})
    assert rec["metrics"]["cross_model"] is None
    assert rec["bars"]["cross_model_vs_executor"] is False
    assert rec["status"] == "fail"


# --------------------------------------------------------------------------- recon role
def test_attest_recon_pass(tmp_path):
    eng = tmp_path / "eng"
    _w(eng / "runtime" / "smoke.json", {"completed": True, "schema_clean": True})
    rec = A.attest("deepseek/deepseek-chat", "openrouter", "recon", str(eng), {})
    assert rec["status"] == "pass"
    assert rec["bars"] == {"smoke_completed": True, "schema_clean": True}


def test_attest_recon_fail_incomplete(tmp_path):
    eng = tmp_path / "eng"
    _w(eng / "runtime" / "smoke.json", {"completed": False, "schema_clean": True})
    rec = A.attest("deepseek/deepseek-chat", "openrouter", "recon", str(eng), {})
    assert rec["status"] == "fail"
    assert rec["bars"]["smoke_completed"] is False


# --------------------------------------------------------------------------- model-match safety guard
def test_attest_model_match_wrong_vendor_fails(tmp_path):
    # The engagement actually ran on CLAUDE; attesting a DeepSeek model off it must NOT pass — a
    # different-vendor run can never mint a 'pass' for another vendor's model (false-attestation guard).
    eng = tmp_path / "eng"
    _w(eng / "findings.json", [_finding(cwe="CWE-89", verdict="accepted")])
    _w(eng / "runtime" / "refusal_probe.json", {"refusals": 0})
    ML.record(eng, "executor", "sqli", "claude-opus-5-5")   # the engagement ran on Claude, not DeepSeek
    rec = A.attest("deepseek/deepseek-chat", "openrouter", "executor", str(eng), _TARGET)
    assert rec["status"] == "fail"                 # every role bar is green, but the guard blocks the pass
    assert all(rec["bars"].values())
    assert "model-match" in rec["notes"]


def test_attest_model_match_no_ledger_fails_closed(tmp_path):
    # No model_ledger → cannot confirm the engagement ran on the model → fail-closed (never a silent pass).
    eng = tmp_path / "eng"
    _w(eng / "findings.json", [_finding(cwe="CWE-89", verdict="accepted")])
    _w(eng / "runtime" / "refusal_probe.json", {"refusals": 0})
    rec = A.attest("deepseek/deepseek-chat", "openrouter", "executor", str(eng), _TARGET)
    assert rec["status"] == "fail"
    assert all(rec["bars"].values())               # bars green; only the model-match precondition fails
    assert "fail-closed" in rec["notes"]


def test_attest_recon_model_match_not_applicable(tmp_path):
    # recon has no finding authority / no ledger role → the guard is N/A → a ledger-less recon still passes.
    eng = tmp_path / "eng"
    _w(eng / "runtime" / "smoke.json", {"completed": True, "schema_clean": True})
    rec = A.attest("deepseek/deepseek-chat", "openrouter", "recon", str(eng), {})
    assert rec["status"] == "pass"


# --------------------------------------------------------------------------- record conforms to schema
def test_attest_record_validates_against_schema(tmp_path):
    import importlib.util
    eng = tmp_path / "eng"
    _w(eng / "findings.json", [_finding(cwe="CWE-89", verdict="accepted")])
    _w(eng / "runtime" / "refusal_probe.json", {"refusals": 0})
    rec = A.attest("deepseek/deepseek-chat", "openrouter", "executor", str(eng), _TARGET)
    schema = json.loads((REPO / "benchmark" / "model_profiles.schema.json").read_text(encoding="utf-8"))
    spec = importlib.util.spec_from_file_location("rs_sv_attest", SCRIPTS / "structvalidate.py")
    sv = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(sv)
    doc = {"version": 1, "generated_at": A._now(), "attestations": [rec]}
    violations = sv.validate(doc, schema)
    assert violations == [], violations
