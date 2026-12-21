#!/usr/bin/env python3
"""
verify_completion.py -- Redstrike MECHANICAL completion gate (the review.md altitude).

Reads the fenced ```json manifest from a skill's review.md, checks each declared
artifact in an engagement output directory (exists, non-zero, valid format,
plausible size), prints a per-item PASS/FAIL ledger, and exits non-zero if any
REQUIRED artifact fails -- so an orchestrator can treat a nonzero exit as
"re-run the unchecked steps".

This gate is deterministic and makes NO judgment about whether findings are real.
That is the job of verify.md (the semantic gate). See _contract/README.md.

Stdlib only. Usage:
  python verify_completion.py --skill skills/js-analysis --out <engagement_out_dir>
  python verify_completion.py --review skills/js-analysis/review.md --out <dir> --json
  python verify_completion.py --engagement engagements/<client>-<date>   # consolidated mode

Consolidated (`--engagement`) mode validates an orchestrator-led engagement regardless of which layout
it uses — it discovers findings from `<eng>/findings.json` (single shared vault), else the union of
`<eng>/*/findings.json` (the per-skill executor layout), else `<eng>/report/findings_consolidated.json`
(reporting output). For every finding it HARD-fails on a missing required field, missing/empty evidence,
or a finding/`review{}` schema violation (enum + additionalProperties, validated against finding.schema.json
via `jsonschema` when present, else a stdlib subset validator), and soft-warns on CVSS/severity drift
(via scripts/cvss.py), out-of-scope assets, and missing reviewer verdicts.

It also enforces the INDEPENDENT-REVIEW gate (#1): once a report exists, every finding that reaches
reporting (verdict accepted/blocked) must have been reviewed by a real independent `<class>-verify` agent.
A finding "verified" only by the orchestrator/executor itself ('orchestrator-self-verify', a human, blank,
or any non-roster name) HARD-fails unless an explicit operator-accept is recorded in
`<eng>/reviews/self_verified_accepts.json` ({"RS-...": "why no reviewer covers this class"}) — so
self-attestation is never a silent pass, and the missing reviewer class is named for backfill.
"""
import argparse
import glob as globmod
import json
import os
import re
import sys
from collections import Counter
from pathlib import Path

FENCE_RE = re.compile(r"```json\s*(\{.*?\})\s*```", re.DOTALL)


def load_manifest(review_path: Path) -> dict:
    if not review_path.is_file():
        sys.exit(f"[!] no review.md at {review_path}")
    text = review_path.read_text(encoding="utf-8", errors="replace")
    for m in FENCE_RE.finditer(text):
        try:
            obj = json.loads(m.group(1))
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict) and "artifacts" in obj:
            return obj
    sys.exit(f"[!] no JSON manifest (object with 'artifacts') found in {review_path}")


def check_artifact(a: dict, out: Path):
    typ = a.get("type", "text")
    rel = a.get("path", "")
    p = out / rel
    # a jsonl declared allow_empty may legitimately be 0 bytes (e.g. async callbacks not in yet)
    jsonl_empty_ok = typ == "jsonl" and a.get("allow_empty", False)
    min_bytes = a.get("min_bytes", 0 if jsonl_empty_ok else 1)

    if typ == "glob":
        matches = [x for x in globmod.glob(str(out / rel), recursive=True)
                   if os.path.isfile(x) and os.path.getsize(x) > 0]
        need = a.get("min_matches", 1)
        if len(matches) >= need:
            return True, f"{len(matches)} non-empty match(es)"
        return False, f"glob '{rel}' matched {len(matches)} non-empty file(s), need {need}"

    if typ == "dir":
        if not p.is_dir():
            return False, f"missing dir {rel}"
        children = list(p.iterdir())
        need = a.get("min_children", 1)
        if len(children) < need:
            return False, f"dir {rel} has {len(children)} child(ren), need {need}"
        return True, f"{len(children)} child(ren)"

    if not p.is_file():
        return False, f"missing file {rel}"
    size = p.stat().st_size
    if size < min_bytes:
        return False, f"{rel} is {size} B, need >= {min_bytes} B"

    if typ in ("json", "jsonl"):
        raw = p.read_text(encoding="utf-8", errors="replace")
        if typ == "json":
            try:
                data = json.loads(raw)
            except json.JSONDecodeError as e:
                return False, f"{rel} invalid JSON: {e}"
            if isinstance(data, list) and not data and not a.get("allow_empty_array", False):
                return False, f"{rel} is an empty array"
            if isinstance(data, dict) and not data and not a.get("allow_empty_object", False):
                return False, f"{rel} is an empty object"
            sch = a.get("schema")
            if sch:
                ok, note = _validate_against_schema(data, sch)
                if not ok:
                    return False, f"{rel} fails schema {sch}: {note}"
        else:  # jsonl
            lines = [ln for ln in raw.splitlines() if ln.strip()]
            need = a.get("min_items", 1)
            if len(lines) < need and not a.get("allow_empty", False):
                return False, f"{rel} has {len(lines)} record(s), need >= {need}"
            for i, ln in enumerate(lines[:50], 1):
                try:
                    json.loads(ln)
                except json.JSONDecodeError as e:
                    return False, f"{rel} line {i} invalid JSON: {e}"

    must = a.get("must_contain")
    if must and must not in p.read_text(encoding="utf-8", errors="replace"):
        return False, f"{rel} missing expected token {must!r}"

    return True, f"{size} B"


_RS_ID_RE = re.compile(r"^RS-[0-9]{4}-[0-9]{3,}$")
_REQUIRED_FINDING_FIELDS = ("id", "title", "asset", "category", "severity",
                            "confidence", "status", "evidence", "reproduction")
# statuses that imply review already happened (the lifecycle axis) — used ONLY to flag a finding that
# claims a reviewed status but carries no review.verdict record. `review.verdict` is the authoritative
# axis; `status` is derived from it (see verify-base.md "Two axes").
_REVIEWED_STATUSES = {"verified", "rejected", "remediated"}

# Post-exploitation / persistence classes that PLANT or MODIFY state and must prove benign reversion.
# Conservative on purpose (the task's scope): persistence + the AD/credential post-ex classes. A finding
# from one of these REQUIRES a verified `cleanup` object (see finding.schema.json). Detected by the
# producing skill (per-skill layout tags it); a consolidated report loses the tag, and the per-skill
# mechanical gate + verify.md already enforce cleanup.md upstream there.
_CLEANUP_REQUIRED_SKILLS = {
    "persistence", "credential-access",
    "ad-initial-access", "ad-kerberos", "ad-acl-abuse", "ad-adcs", "ad-lateral-movement",
    "sccm-exploitation",
}


def _requires_cleanup(f: dict) -> bool:
    """True iff this finding came from a post-ex/persistence class that plants/modifies state and so must
    carry a verified reversion record. Keyed on the producing skill (zero false positives on web findings)."""
    return f.get("_rs_source_skill") in _CLEANUP_REQUIRED_SKILLS


def _repo_root() -> Path:
    # skills/_contract/verify_completion.py -> repo root is two levels up.
    return Path(__file__).resolve().parents[2]


def _stdlib_schema_errors(data, schema, root=None, path="<root>"):
    """A tiny, dependency-free JSON-Schema *subset* validator used when the
    `jsonschema` package isn't installed. It covers exactly the constraints the
    Redstrike schemas rely on — $ref (local #/$defs/...), type, enum, required,
    properties, items, anyOf, `additionalProperties` (both `false` and a
    sub-schema), and the scalar/array bounds the schemas declare: `pattern`,
    `minLength`/`maxLength`, `minItems`/`maxItems`, `minimum`/`maximum`. Only
    `format` is left advisory (jsonschema doesn't enforce it by default either),
    so this covers the real constraints even when jsonschema is absent.
    Returns a list of human-readable error strings."""
    if root is None:
        root = schema
    errs = []
    if not isinstance(schema, dict):
        return errs
    if "$ref" in schema:
        target = root
        for part in schema["$ref"].lstrip("#/").split("/"):
            if part:
                target = (target or {}).get(part, {})
        return _stdlib_schema_errors(data, target, root, path)
    if "anyOf" in schema:
        if not any(not _stdlib_schema_errors(data, s, root, path) for s in schema["anyOf"]):
            errs.append(f"{path}: does not satisfy anyOf")
        return errs
    if "enum" in schema and data not in schema["enum"]:
        errs.append(f"{path}: {data!r} not one of {schema['enum']}")
    if isinstance(data, str):
        pat = schema.get("pattern")
        if pat is not None and re.search(pat, data) is None:
            errs.append(f"{path}: {data!r} does not match pattern {pat!r}")
        if isinstance(schema.get("minLength"), int) and len(data) < schema["minLength"]:
            errs.append(f"{path}: string shorter than minLength {schema['minLength']}")
        if isinstance(schema.get("maxLength"), int) and len(data) > schema["maxLength"]:
            errs.append(f"{path}: string longer than maxLength {schema['maxLength']}")
    elif isinstance(data, (int, float)) and not isinstance(data, bool):
        if isinstance(schema.get("minimum"), (int, float)) and data < schema["minimum"]:
            errs.append(f"{path}: {data} below minimum {schema['minimum']}")
        if isinstance(schema.get("maximum"), (int, float)) and data > schema["maximum"]:
            errs.append(f"{path}: {data} above maximum {schema['maximum']}")
    t = schema.get("type")
    if t == "array" or (t is None and "items" in schema):
        if not isinstance(data, list):
            return errs + [f"{path}: expected array"]
        if isinstance(schema.get("minItems"), int) and len(data) < schema["minItems"]:
            errs.append(f"{path}: array has {len(data)} item(s), need >= {schema['minItems']}")
        if isinstance(schema.get("maxItems"), int) and len(data) > schema["maxItems"]:
            errs.append(f"{path}: array has {len(data)} item(s), max {schema['maxItems']}")
        items = schema.get("items")
        if isinstance(items, dict):
            for i, el in enumerate(data):
                errs += _stdlib_schema_errors(el, items, root, f"{path}[{i}]")
        return errs
    if t == "object" or "properties" in schema or "required" in schema:
        if not isinstance(data, dict):
            return errs + [f"{path}: expected object"]
        props = schema.get("properties", {})
        for req in schema.get("required", []):
            if req not in data:
                errs.append(f"{path}: missing required '{req}'")
        ap = schema.get("additionalProperties", True)
        for k, v in data.items():
            if k in props:
                errs += _stdlib_schema_errors(v, props[k], root, f"{path}/{k}")
            elif ap is False:
                errs.append(f"{path}: unexpected property '{k}'")
            elif isinstance(ap, dict):
                errs += _stdlib_schema_errors(v, ap, root, f"{path}/{k}")
    return errs


def _try_import_structvalidate():
    """Import scripts/structvalidate.py by PATH (the shared, reusable structural validator) so nothing on
    sys.path can shadow it. It covers the full _contract keyword subset — crucially `patternProperties`
    and `anyOf`-with-siblings, which the local `_stdlib_schema_errors` subset does not. None when
    unavailable (the caller then falls back to the local subset so the gate still runs)."""
    try:
        import importlib.util
        p = _repo_root() / "scripts" / "structvalidate.py"
        if not p.is_file():
            return None
        spec = importlib.util.spec_from_file_location("rs_structvalidate", p)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod
    except Exception:  # noqa: BLE001
        return None


def _validate_against_schema(data, schema_rel: str):
    """Best-effort JSON-Schema validation for an artifact that declares `schema`.
    Returns (ok, note). Prefers the `jsonschema` package; in the no-jsonschema path it uses the shared
    structural validator (scripts/structvalidate.py) — which handles `patternProperties` +
    `additionalProperties` and `anyOf`-with-siblings correctly — falling back to the local
    `_stdlib_schema_errors` subset only if structvalidate itself is unavailable, so a real violation still
    FAILS even without the dependency. A missing schema file SKIPS (ok=True)."""
    schema_path = _repo_root() / schema_rel
    if not schema_path.is_file():
        return True, f"schema {schema_rel} not found (skipped)"
    try:
        schema = json.loads(schema_path.read_text(encoding="utf-8"))
    except Exception as e:  # malformed schema — don't block the gate
        return True, f"schema unreadable: {e} (skipped)"
    try:
        import jsonschema  # type: ignore
        try:
            jsonschema.validate(data, schema)
        except jsonschema.ValidationError as e:  # type: ignore
            loc = "/".join(str(x) for x in e.absolute_path) or "<root>"
            return False, f"{e.message} (at {loc})"
        return True, "schema ok"
    except ImportError:
        sv = _try_import_structvalidate()
        if sv is not None:
            # STRICT (default): enforce required / additionalProperties:false / pattern, matching the
            # jsonschema path. structvalidate correctly treats a patternProperties-matched key as expected
            # and keeps anyOf's sibling checks (required/type/properties) alive.
            viols = sv.validate(data, schema)
            errs = [f"{v.get('path', '<root>')}: expected {v.get('expected')}, got {v.get('got')}"
                    for v in viols]
        else:
            errs = _stdlib_schema_errors(data, schema)  # last-resort local subset
        if errs:
            return False, "; ".join(errs[:4]) + (" …" if len(errs) > 4 else "") + " (stdlib check)"
        return True, "schema ok (stdlib check)"
    except Exception as e:
        return True, f"schema check error: {e} (skipped)"


def _finding_schema_def():
    """Return the single-finding sub-schema ($defs/finding) + the full root schema,
    or (None, None) if unavailable. Cached on the function object."""
    cache = getattr(_finding_schema_def, "_cache", False)
    if cache is not False:
        return cache
    result = (None, None)
    sp = _repo_root() / "skills" / "_contract" / "finding.schema.json"
    if sp.is_file():
        try:
            root = json.loads(sp.read_text(encoding="utf-8"))
            result = (root.get("$defs", {}).get("finding"), root)
        except Exception:
            result = (None, None)
    _finding_schema_def._cache = result
    return result


def _try_import_cvss():
    try:
        sys.path.insert(0, str(_repo_root() / "scripts"))
        import cvss  # type: ignore
        return cvss
    except Exception:
        return None


def _try_import_vrt():
    """Import scripts/vrt.py (the deterministic VRT resolver) by path. None when unavailable —
    the VRT governance gate then no-ops rather than crashing an engagement."""
    try:
        sys.path.insert(0, str(_repo_root() / "scripts"))
        import vrt  # type: ignore
        return vrt
    except Exception:
        return None


def _try_import_evidence_score():
    """Import scripts/evidence_score.py (the measured evidence-sufficiency scorer) by path. None when
    unavailable — the evidence-score FLOOR gate then falls back to mirrored band constants (below) rather
    than crashing. We only ever READ its decision/band constants here; the SCORE itself is computed upstream
    by the reviewer and recorded in the finding, so this gate only ENFORCES the recorded decision (W0.2)."""
    try:
        sys.path.insert(0, str(_repo_root() / "scripts"))
        import evidence_score  # type: ignore
        return evidence_score
    except Exception:
        return None


# W0.2 fallback band constants — mirror scripts/evidence_score.py (the single source of truth). Used ONLY
# when that module cannot be imported, so the evidence-score FLOOR gate still enforces the recorded decision.
_EVIDENCE_BAND_KILL = 55
_EVIDENCE_DECISION_KILL = "kill"


def _scope_text(eng: Path) -> str:
    sp = eng / "scope.yaml"
    return sp.read_text(encoding="utf-8", errors="replace") if sp.is_file() else ""


def _scope_program(eng: Path) -> dict:
    """Parse the OPTIONAL `program:` block from scope.yaml into {platform, taxonomy, name}.
    Absent / platform:none => an ordinary pentest (the VRT gate no-ops). Stdlib-only: reads
    the direct keys of the top-level `program:` mapping (mirrors validate.py's block parser)."""
    txt = _scope_text(eng)
    out = {}
    in_block = False
    indent = None
    for ln in txt.splitlines():
        if re.match(r"^program\s*:\s*(#.*)?$", ln):
            in_block = True
            continue
        if not in_block:
            continue
        if not ln.strip() or ln.lstrip().startswith("#"):
            continue
        if not ln.startswith((" ", "\t")):
            break  # a non-indented line ends the block
        m = re.match(r"^(\s+)([A-Za-z0-9_]+)\s*:\s*(.*)$", ln)
        if not m:
            continue
        sp, k, v = m.groups()
        if indent is None:
            indent = len(sp)
        if len(sp) != indent:
            continue  # only the block's own direct keys
        v = v.split("#", 1)[0].strip().strip('"').strip("'")
        out[k] = v
    return out


def _try_import_coverage():
    # import scripts/coverage.py by PATH (not name) so the pip 'coverage' package can't shadow it
    try:
        import importlib.util
        p = _repo_root() / "scripts" / "coverage.py"
        if not p.is_file():
            return None
        spec = importlib.util.spec_from_file_location("rs_coverage", p)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod
    except Exception:
        return None


def _try_import_model_ledger():
    # import scripts/model_ledger.py by PATH so nothing on sys.path can shadow it (mirrors _try_import_coverage)
    try:
        import importlib.util
        p = _repo_root() / "scripts" / "model_ledger.py"
        if not p.is_file():
            return None
        spec = importlib.util.spec_from_file_location("rs_model_ledger", p)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod
    except Exception:
        return None


def _try_import_provenance():
    """Path-import scripts/provenance.py (P0 launcher-signed receipts). None on any failure."""
    try:
        import importlib.util
        p = _repo_root() / "scripts" / "provenance.py"
        if not p.is_file():
            return None
        spec = importlib.util.spec_from_file_location("rs_provenance", p)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod
    except Exception:
        return None


def _try_import_workflow_pin():
    """Path-import scripts/workflow_pin.py (P2 engagement-start workflow SHA pin). None on failure."""
    try:
        import importlib.util
        p = _repo_root() / "scripts" / "workflow_pin.py"
        if not p.is_file():
            return None
        spec = importlib.util.spec_from_file_location("rs_workflow_pin", p)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod
    except Exception:
        return None


def _try_import_mcp_pin():
    """Path-import scripts/mcp_pin.py (P3 MCP config + tool-descriptor pin). None on failure."""
    try:
        import importlib.util
        p = _repo_root() / "scripts" / "mcp_pin.py"
        if not p.is_file():
            return None
        spec = importlib.util.spec_from_file_location("rs_mcp_pin", p)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod
    except Exception:
        return None


def _try_import_objective_dag():
    """Path-import scripts/objective_dag.py (P2 versioned objective DAG). None on failure."""
    try:
        import importlib.util
        p = _repo_root() / "scripts" / "objective_dag.py"
        if not p.is_file():
            return None
        spec = importlib.util.spec_from_file_location("rs_objective_dag", p)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod
    except Exception:
        return None


def _workflow_pin_check(eng: Path, findings: list) -> tuple:
    """(hard_errors, warnings, summary) for the P2 engagement-start workflow SHA pin.

    A pin is written by ``launch.prepare_runtime`` at engagement start. When it is present, the current
    skills / agents / policy scripts must still match it. Drift is a warning while hunting and HARD once
    the gates arm (so an upgrade or prompt edit cannot silently alter the methodology mid-engagement). A
    legacy engagement with no pin gets a visible warning only (never a false hard fail)."""
    wp = _try_import_workflow_pin()
    if wp is None:
        return [], [], {"present": None, "ok": None, "reason": "scripts/workflow_pin.py not importable"}
    try:
        res = wp.verify_pin(eng, _repo_root())
    except Exception as e:  # noqa: BLE001 - a pin read must never crash the completion gate
        return [], [], {"present": None, "ok": None, "reason": f"workflow pin check error: {type(e).__name__}"}
    summary = dict(res) if isinstance(res, dict) else {"present": False, "ok": False, "reason": "bad result"}
    if not summary.get("present"):
        summary["warned"] = True
        return [], [("workflow pin: no runtime/workflow_pin.json for this engagement - the workflow "
                     "(skills/agents/policy) it ran on is not pinned (legacy engagement; not a hard fail). "
                     "New launcher runs pin at engagement start. [warning]")], summary
    if summary.get("ok"):
        return [], [], summary
    armed = _gates_armed(eng, findings)
    why = str(summary.get("reason") or "workflow drifted from the engagement-start pin")
    detail = f"{why}. Re-pin intentionally with `redstrike workflow pin <eng> --force` after reviewing the drift."
    if armed:
        return [f"workflow-pin gate FAILED (report/close present -> the skills/agents/policy workflow must "
                f"still match the engagement-start SHA snapshot): {detail}"], [], summary
    return [], [f"workflow pin: {detail} [becomes a hard gate once a report exists]"], summary


def _mcp_pin_check(eng: Path, findings: list) -> tuple:
    """(hard_errors, warnings, summary) for the P3 MCP config + tool-descriptor pin.

    When an engagement declares governed MCP servers, ``launch.prepare_runtime`` pins their config
    hashes and approves their tool descriptors into ``runtime/mcp_pin.json``. A later config change,
    tool added/removed, or changed tool description/schema is drift and requires explicit operator
    re-approval (``redstrike mcp approve``). Warn mid-hunt, HARD once the gates arm. No governed
    servers and no pin -> silent no-op; servers declared without a pin -> a visible warning."""
    mp = _try_import_mcp_pin()
    if mp is None:
        return [], [], {"present": None, "ok": None, "reason": "scripts/mcp_pin.py not importable"}
    try:
        res = mp.verify_pin(eng)
    except Exception as e:  # noqa: BLE001 - a pin read must never crash the completion gate
        return [], [], {"present": None, "ok": None, "reason": f"MCP pin check error: {type(e).__name__}"}
    summary = dict(res) if isinstance(res, dict) else {"present": False, "ok": False, "reason": "bad result"}
    if not summary.get("present"):
        declared = [str(x) for x in (summary.get("servers_declared") or [])]
        if not declared:
            return [], [], summary
        msg = ("MCP pin: governed MCP server(s) declared (" + ", ".join(declared) +
               ") but runtime/mcp_pin.json is absent - server configs/tool descriptors are not pinned. "
               "New launcher runs pin at engagement start; pin now with `redstrike mcp pin <eng>`.")
        return [], [msg + " [warning]"], summary
    if summary.get("ok"):
        return [], [], summary
    armed = _gates_armed(eng, findings)
    why = str(summary.get("reason") or "MCP pin drift / re-approval required")
    detail = (f"{why}. Review the changed server/tool descriptions and re-approve deliberately with "
              f"`redstrike mcp approve <eng> --server <name>` (or re-pin with `redstrike mcp pin <eng>`) "
              f"before relying on the server.")
    if armed:
        return [f"MCP-pin gate FAILED (report/close present -> governed MCP server configs and approved tool "
                f"descriptors must match runtime/mcp_pin.json): {detail}"], [], summary
    return [], [f"MCP pin: {detail} [becomes a hard gate once a report exists]"], summary


def _objective_dag_check(eng: Path, findings: list) -> tuple:
    """(hard_errors, warnings, summary) for the P2 versioned objective/evidence DAG.

    Opt-in artifact (``runtime/objective_dag.json``): no file -> no-op. When present its integrity
    (ids/revisions/prerequisites/cycle-free/evidence refs) and blocked objectives (transitive blocking
    after a revocation) are checked; a soft warning while hunting, HARD once the gates arm."""
    od = _try_import_objective_dag()
    if od is None or not hasattr(od, "engagement_dag_check"):
        return [], [], {"present": None, "ok": None, "reason": "scripts/objective_dag.py not importable"}
    try:
        errs, warns, summary = od.engagement_dag_check(eng)
    except Exception as e:  # noqa: BLE001 - a DAG read must never crash the completion gate
        return [], [], {"present": None, "ok": None, "reason": f"objective DAG check error: {type(e).__name__}"}
    summary = dict(summary) if isinstance(summary, dict) else {"present": False}
    errs = [str(x) for x in (errs or [])]
    warns = [str(x) for x in (warns or [])]
    if not summary.get("present"):
        return [], [], summary
    if not errs:
        return [], warns, summary
    armed = _gates_armed(eng, findings)
    if armed:
        return [f"objective-dag gate (report/close present -> the objective DAG must be consistent and no "
                f"objective may be left blocked by a revoked prerequisite): {e}" for e in errs], warns, summary
    return [], [f"objective DAG: {e} [becomes a hard gate once a report exists]" for e in errs] + warns, summary


def _provenance_check(eng: Path, findings: list) -> tuple:
    """(hard_errors, warnings, summary) for launcher-signed provenance (P0).

    When receipts exist (every new launcher-run engagement), the Ed25519 receipts, signed manifest,
    verdict-file coverage/immutability, and model-ledger attestations MUST verify; once the gates arm
    (a report exists / the run is terminal) any failure is a HARD error. A legacy engagement with no
    provenance directory is not failed -- it gets a visible warning that its verdicts/ledger are
    un-attested, so old artifacts stay verifiable but a new run is held to the signed standard."""
    prov = _try_import_provenance()
    if prov is None:
        return [], [], {"present": None, "ok": None, "reason": "scripts/provenance.py not importable"}
    try:
        res = prov.verify_engagement(eng)
    except Exception as e:  # noqa: BLE001 - a provenance read must never crash the completion gate
        return [], [], {"present": None, "ok": None, "reason": f"provenance verification error: {type(e).__name__}"}
    summary = dict(res) if isinstance(res, dict) else {"present": False, "ok": False, "errors": ["bad result"]}
    summary["warned"] = False
    if not summary.get("present"):
        msg = ("provenance (launcher-signed receipts): no runtime/provenance/ receipts for this engagement - "
               "verdicts/model ledger are un-attested (legacy engagement; not a hard fail). New launcher "
               "runs emit Ed25519 dispatch + verdict receipts at close. [warning]")
        summary["warned"] = True
        return [], [msg], summary
    if summary.get("ok"):
        return [], [], summary
    armed = _gates_armed(eng, findings)
    errs = [str(e) for e in (summary.get("errors") or ["provenance verification failed"])]
    if armed:
        hard = [f"provenance gate FAILED (report present -> launcher-signed receipts, manifest, verdict "
                f"coverage and dispatcher-attested model ledger must verify): {e}" for e in errs]
        return hard, [], summary
    return [], [f"provenance: {e} [becomes a hard gate once a report exists]" for e in errs], summary


def _report_present(eng: Path) -> bool:
    """A consolidated report means the engagement is claiming DONE (reporting ran)."""
    return (eng / "report" / "findings_consolidated.json").is_file()


# --- gate-arming: fire the completeness gates at CLOSE, not only on report-presence ---------------- #
# "A gate the real workflow routes around is not a gate." The hard completeness gates used to arm ONLY
# when `report/findings_consolidated.json` existed. When the autorun pipeline crashed and a hunter swarm
# wrote findings.json / report.md DIRECTLY (the shopware-2026-11-19 failure), the report file was never
# produced, every hard gate early-returned [], and a 175-surface-untested / all-pending-coverage audit
# passed the gate and was narrated "hardened". The gates now ALSO arm on run-COMPLETION: executor findings
# exist AND the run is terminal (a concluded runtime/diagnostics.json run) — so they fire at audit close
# even when reporting was skipped. Report-present stays an arming trigger (reporting ran = DONE), just not
# the only one.

# The outcomes diagnostics.py ever writes — each means a run leg CONCLUDED (diagnostics is written only
# after a post-run gate), so a latest run carrying one of these is a terminal (closed) run.
_TERMINAL_DIAG_OUTCOMES = {"produced-findings", "clean-tested", "degraded-empty", "failed"}


def _run_is_terminal(eng: Path) -> bool:
    """True when the engagement's latest runtime/diagnostics.json run CONCLUDED (a recognized terminal
    outcome). A terminal run means the engine leg ended — the audit is AT CLOSE even if reporting was
    skipped/crashed. A mid-hunt engagement with no concluded run (no diagnostics) is NOT terminal."""
    run = _latest_run(_load_diagnostics(eng))
    return bool(run) and run.get("outcome") in _TERMINAL_DIAG_OUTCOMES


def _gates_armed(eng: Path, findings=None) -> bool:
    """Gate-arming predicate — the completeness gates fire when the engagement is at CLOSE. Signals, in order:
      1. a consolidated report exists (reporting ran); OR
      2. executor findings exist AND the run is terminal (a concluded diagnostics run); OR
      3. (B3b) executor findings exist AND a POSITIVE close signal is present even though neither 1 nor 2 is —
         a human DELIVERABLE doc (report.md / attestation.md / summary.md) was written (the engagement is
         CLAIMING done), OR a runtime/diagnostics.json exists but its latest run is NON-terminal (an engine run
         was recorded yet never CONCLUDED). Without B3b, a findings-present engagement that wrote a report.md
         directly / crashed mid-run with no terminal diagnostics armed NOTHING: every hard gate early-returned
         [] and a 175-surface-untested audit read "clean/complete" and was narrated "hardened"
         (shopware-2026-11-19). B3b closes that: a run that produced findings and has any positive close signal
         CANNOT route around the completeness gates.

    For a ZERO-finding engagement this still collapses to exactly `_report_present` (no findings → none of the
    findings-triggers can fire), so the no-findings mid-hunt carve-out is preserved byte-for-byte. A BARE
    findings-only engagement (no report doc, no diagnostics at all) is deliberately NOT force-armed here — it
    is indistinguishable from an early mid-hunt state — but it is surfaced by `_close_readiness_warnings`
    (a loud warning, never a silent clean/complete)."""
    if _report_present(eng):
        return True
    if findings is None:
        findings, _ = _discover_engagement_findings(eng)
    if not findings:
        return False
    if _run_is_terminal(eng):
        return True
    # B3b positive close signals (findings present, no report, not terminal):
    if any(p.is_file() for p in _deliverable_doc_paths(eng)):
        return True  # a human report/attestation/summary was written -> claiming done
    diag = _load_diagnostics(eng)
    if diag is not None and not _run_is_terminal(eng):
        return True  # an engine run was recorded but never concluded (a crashed/unconcluded close)
    return False


def _close_readiness_warnings(eng: Path, findings: list) -> list:
    """SOFT close-readiness nudge (B3b) — a findings-present engagement with NO structured report, NO human
    deliverable doc, and NO runtime/diagnostics.json has produced findings but nothing marks it CONCLUDED, so
    it cannot be certified complete/clean. Surfaced as a loud warning (never a silent "clean/complete"). No-op
    when there are no findings (the mid-hunt carve-out) or when the gates are already armed (a report /
    deliverable / diagnostics signal exists). Reaching the warning requires NO diagnostics.json at all — a
    non-terminal diagnostics run already arms via B3b, a terminal one via signal 2."""
    if not findings or _gates_armed(eng, findings):
        return []
    return ["close-readiness: this engagement carries findings but has no consolidated report, no human "
            "deliverable doc (report.md / attestation.md / summary.md), and no runtime/diagnostics.json — it "
            "has produced findings yet nothing marks it CONCLUDED, so it cannot be certified complete/clean "
            "(empty ≠ clean, and neither is an unconcluded run). Emit a terminal runtime/diagnostics.json "
            "(python scripts/close.py --engagement <dir>) or a report before close."]


def _scope_is_source(eng: Path) -> bool:
    """True when this engagement was granted SOURCE access (white-box), i.e. scope carries a `source:`
    block. Best-effort + stdlib-only: prefers the generated runtime/scope.json (`source_repo`, written by
    scope.build_projection), and falls back to detecting a top-level `source:` mapping in scope.yaml so a
    hand-authored engagement with no runtime projection is still recognized. `scope.source` is the signal
    that gates the WHITE-BOX requirements (app_model required, a populated code-audit surface slice,
    candidate→finding reconciliation) — so a black-box engagement never trips them."""
    sj = eng / "runtime" / "scope.json"
    if sj.is_file():
        try:
            d = json.loads(sj.read_text(encoding="utf-8"))
            if isinstance(d, dict) and isinstance(d.get("source_repo"), dict) and d["source_repo"]:
                return True
        except Exception:  # noqa: BLE001 — a half-written projection must never crash the gate
            pass
    txt = _scope_text(eng)
    # a `source:` key at column 0 whose block carries a repo_url/local_path/commit/branch sub-key
    if re.search(r"(?m)^source:\s*$", txt) and re.search(r"(?m)^\s+(repo_url|local_path|commit|branch):", txt):
        return True
    return False


# --- engagement diagnostics (Phase-2 consumer of runtime/diagnostics.json) ----------------------- #
# runtime/diagnostics.json is produced per-engagement by the run engine (its schema lives in
# skills/_contract/diagnostics.schema.json, owned elsewhere — referenced read-only here). We CONSUME
# its latest run to make "we were blocked / produced nothing" visible and gated, not left to the model:
#   (a) AUTO-POPULATE — a transport-`blocked` host flips its web coverage categories to `blocked`, so a
#       clean-looking clear on a WAF-blocked host is attributed to the block deterministically.
#   (b) HARD GATE — a zero-finding report must prove it was a real clean test (an explained outcome),
#       never a silent empty (empty ≠ clean).

def _load_diagnostics(eng: Path):
    """Parse runtime/diagnostics.json (the per-engagement health log), or None when absent/invalid."""
    p = eng / "runtime" / "diagnostics.json"
    if not p.is_file():
        return None
    try:
        d = json.loads(p.read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001 — a half-written health log must never crash the gate
        return None
    return d if isinstance(d, dict) else None


def _latest_run(diag):
    """The latest runs[] entry (the contract says: use the last one), or None."""
    if not isinstance(diag, dict):
        return None
    runs = diag.get("runs")
    if not isinstance(runs, list) or not runs:
        return None
    last = runs[-1]
    return last if isinstance(last, dict) else None


def _transport_blocked_hosts(run):
    """[(host, block_rate, waf), ...] for every transport_health host classified 'blocked' in this run,
    worst (highest block_rate) first. [] when transport health is absent/healthy."""
    if not isinstance(run, dict):
        return []
    th = run.get("transport_health")
    hosts = th.get("hosts") if isinstance(th, dict) else None
    out = []
    if isinstance(hosts, list):
        for h in hosts:
            if isinstance(h, dict) and h.get("classification") == "blocked":
                try:
                    rate = float(h.get("block_rate") or 0)
                except (TypeError, ValueError):
                    rate = 0.0
                out.append((str(h.get("host") or "?"), rate, h.get("waf")))
    out.sort(key=lambda t: t[1], reverse=True)
    return out


def _transport_reason(host, rate, waf) -> str:
    """The coverage-ledger reason for a transport-blocked category — sourced from transport health."""
    waf_s = str(waf).strip() if waf else "WAF unidentified"
    return f"transport: WAF block_rate {rate:.0%} on {host} ({waf_s})"


# Coverage categories eligible for the transport-blocked auto-mark: a routed web class that never ran
# (`pending`) or ran clean (`attempted`, 0 findings). A class WITH findings got through the block;
# `skipped`/`n/a`/`pipeline` were a deliberate route decision a transport block doesn't change.
_TRANSPORT_BLOCK_PHASES = {"web"}


def _auto_populate_blocked_coverage(eng: Path) -> list:
    """AUTO-POPULATE (reliability): when the latest diagnostics run shows a transport-`blocked` host,
    mark the engagement's web coverage categories still `pending` or `attempted`-empty as `blocked`
    with a transport-sourced reason — so a clean-looking clear on a WAF-blocked host is attributed to
    the block deterministically, NOT left to the model to notice. Mutates coverage_ledger.json in place
    (atomic, via coverage.py's writer so the ledger stays single-owner). Returns the flipped category
    ids (surfaced as a warning). No-op without diagnostics / a blocked host / the ledger / coverage.py."""
    blocked = _transport_blocked_hosts(_latest_run(_load_diagnostics(eng)))
    if not blocked:
        return []
    ledger_path = eng / "coverage_ledger.json"
    if not ledger_path.is_file():
        return []
    try:
        led = json.loads(ledger_path.read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001
        return []
    cats = led.get("categories")
    if not isinstance(cats, list):
        return []
    host, rate, waf = blocked[0]  # worst host for the reason; the mark covers the web surface
    reason = _transport_reason(host, rate, waf)
    flipped = []
    for c in cats:
        if not isinstance(c, dict) or c.get("phase") not in _TRANSPORT_BLOCK_PHASES:
            continue
        st = c.get("status")
        empty_clear = st == "attempted" and not (c.get("findings_count") or 0)
        if st == "pending" or empty_clear:
            c["status"] = "blocked"
            c["reason"] = reason
            flipped.append(c.get("id"))
    if not flipped:
        return []
    payload = json.dumps(led, indent=2) + "\n"
    cov = _try_import_coverage()  # reuse its atomic ledger writer (ledger stays single-owner)
    try:
        if cov is not None and hasattr(cov, "atomic_write"):
            cov.atomic_write(ledger_path, payload)
        else:
            ledger_path.write_text(payload, encoding="utf-8")
    except Exception:  # noqa: BLE001
        return []
    return flipped


def _reportable_findings_count(eng: Path, findings: list) -> int:
    """Findings that reach the report (effective verdict accepted/blocked, non-composite) — mirrors the
    reporting skill's `_reportable`, so 'zero-finding' here means exactly what the report means."""
    n = 0
    for f in findings:
        if not isinstance(f, dict) or f.get("composite") or f.get("_composite"):
            continue
        verdict, _ = _review_of(f, eng)
        if verdict in ("accepted", "blocked"):
            n += 1
    return n


def _diagnostics_hard_errors(eng: Path, findings: list) -> list:
    """HARD diagnostics gate (reliability) — active once a report exists. Two cases:

    * report WITH reportable findings — the latest diagnostics run must not CONTRADICT it. The only
      diagnostics writer is the launcher's post-run gate, so an engagement driven through the interactive
      Skill path keeps a stale CLI-init / blocked-on-approval `runs[-1]` (outcome `degraded-empty`,
      `findings_count` 0) → a false "Assessment degraded" even over accepted findings. If a run exists and
      its outcome/findings_count contradict the report, HARD-fail with the `scripts/close.py` remedy. A
      report WITH findings and NO diagnostics file stays a non-error (close.py is advised, never required
      here — nothing stale to contradict).
    * zero-finding report — the empty must PROVE it was a real clean test, not a silent 'we were blocked /
      produced nothing'. The latest run must carry an EXPLAINED outcome: `clean-tested`, or
      `degraded-empty`/`failed` WITH a `degraded_reason`. A missing diagnostics file, a missing/contradictory
      outcome, or an unexplained empty HARD-fails (empty ≠ clean).

    Reads only the stable run-record fields (`outcome`, `findings_count`, `degraded_reason`). [] until the
    gates arm (a report exists, or executor findings + a terminal run)."""
    if not _gates_armed(eng, findings):
        return []
    rc = _reportable_findings_count(eng, findings)
    if rc > 0:
        run = _latest_run(_load_diagnostics(eng))
        if run is None:
            return []  # no diagnostics recorded → nothing stale to contradict (close.py advised, not required)
        outcome = run.get("outcome")
        try:
            fc = int(run.get("findings_count") or 0)
        except (TypeError, ValueError):
            fc = 0
        if outcome != "produced-findings" or fc == 0:
            return [("diagnostics gate (report has findings → the latest runtime/diagnostics.json run must "
                     "agree): latest runtime/diagnostics.json run is stale / contradicts the report "
                     f"(outcome={outcome!r}, findings_count={fc}, but the report carries {rc} reportable "
                     "finding(s)) — run `python scripts/close.py --engagement <dir>` to record this "
                     "engagement's outcome.")]
        return []
    run = _latest_run(_load_diagnostics(eng))
    pre = ("diagnostics gate (zero-finding report → the latest runtime/diagnostics.json run must carry an "
           "explained outcome): ")
    if run is None:
        return [pre + "no runtime/diagnostics.json with a runs[] entry — an empty report cannot prove it was "
                "a real clean test rather than a silent block/failure (empty ≠ clean). Emit "
                "runtime/diagnostics.json recording the run's outcome."]
    outcome = run.get("outcome")
    reason = str(run.get("degraded_reason") or "").strip()
    if outcome == "clean-tested":
        return []
    if outcome in ("degraded-empty", "failed"):
        if reason:
            return []
        return [pre + f"latest run outcome is '{outcome}' but degraded_reason is empty — an unexplained empty "
                "is not a clean result (empty ≠ clean). Record why the run produced nothing."]
    shown = repr(outcome) if outcome is not None else "missing"
    return [pre + f"latest run outcome is {shown}, which does not explain an empty report — set it to "
            "'clean-tested' (a genuine clean run), or to 'degraded-empty'/'failed' with a degraded_reason "
            "(empty ≠ clean)."]


def _coverage_warnings(eng: Path) -> list:
    """Soft, non-fatal coverage-ledger check folded into the engagement gate. The hard gate is the
    dedicated `scripts/coverage.py --validate`; here a gap is surfaced as a warning only."""
    cov = _try_import_coverage()
    if not cov:
        return []
    try:
        m = cov.load_map()
    except SystemExit:
        return []
    if not (eng / "coverage_ledger.json").is_file():
        return ["no coverage_ledger.json — category coverage untracked "
                "(run scripts/coverage.py --plan --engagement <dir>)"]
    try:
        ok, _lines, msgs = cov.validate(eng, m, strict=False)
    except Exception:
        return []
    if not ok:
        return [f"coverage: {msg}" for msg in msgs if not str(msg).startswith("no coverage_ledger")]
    return []


def _coverage_hard_errors(eng: Path) -> list:
    """HARD coverage gate — only active once a consolidated report exists.

    While the hunt is in progress, coverage gaps are legitimately open and stay a warning (above).
    But once `report/findings_consolidated.json` exists the engagement is claiming to be finished,
    and a report cannot honestly coexist with routed-but-never-run vuln classes or an untracked
    ledger (the juice-shop-2026-10-20 failure: XSS/auth/XXE never ran, clean report anyway). At that
    point a MISSING ledger (strict) or any `pending`/absent category is a FAIL, not a warning.

    Returns [] until the gates arm (hunting phase) or coverage can't be checked (surfaced
    elsewhere — don't fabricate a failure)."""
    if not _gates_armed(eng):
        return []
    cov = _try_import_coverage()
    if not cov:
        return []
    try:
        m = cov.load_map()
    except (SystemExit, Exception):  # noqa: BLE001
        return []
    try:
        ok, _lines, msgs = cov.validate(eng, m, strict=True)
    except Exception:  # noqa: BLE001
        return []
    if ok:
        return []
    return [f"coverage gate (report present → ledger must be complete): {msg}" for msg in msgs]


# --- close-time COVERAGE-FLOOR assertion (empty ≠ complete; drive every category off `pending`) ------- #
# `_coverage_hard_errors` delegates to coverage.py --validate and NO-OPS when coverage.py can't be imported.
# This is the dependency-free, LOUD floor it leaves uncovered — the forcing function that converts a recorded
# stop / a thin half-driven hunt into recovered output instead of a silent "clean". At close EVERY routed
# category must be driven off `pending` (attempted, or explicitly WAIVED with a reason), and the diagnostics
# `clean-tested`/complete outcome is gated on an ATTEMPTED-RATIO floor: the diagnostics classifier reads
# `clean-tested` off a SINGLE attempted category (any positive evidence of testing), so a run with 1/50
# attempted and 49 pending would otherwise read green. A large pending share ⇒ degraded, not clean. Mirrored
# in scripts/close.py, which DOWNGRADES a clean-tested record that fails this floor to degraded-empty + a reason.
_COVERAGE_ATTEMPTED_FLOOR = 0.80  # share of ROUTED (pending+attempted+blocked) categories that must be attempted


def _coverage_tally(eng: Path) -> dict:
    """{attempted,pending,blocked,skipped,na,routed,pending_ids} from coverage_ledger.json (routed =
    pending+attempted+blocked; skipped/n-a are deliberate non-runs, excluded). All-zero when the ledger is
    absent/unreadable (that absence is caught by _coverage_hard_errors/_surface_hard_errors, not here)."""
    out = {"attempted": 0, "pending": 0, "blocked": 0, "skipped": 0, "na": 0, "routed": 0, "pending_ids": []}
    p = eng / "coverage_ledger.json"
    if not p.is_file():
        return out
    try:
        led = json.loads(p.read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001
        return out
    for c in (led.get("categories") or []):
        if not isinstance(c, dict):
            continue
        st = str(c.get("status", "")).lower()
        if st == "attempted":
            out["attempted"] += 1
        elif st == "pending":
            out["pending"] += 1
            out["pending_ids"].append(str(c.get("id") or c.get("name") or "?"))
        elif st == "blocked":
            out["blocked"] += 1
        elif st == "skipped":
            out["skipped"] += 1
        elif st in ("n/a", "na"):
            out["na"] += 1
    out["routed"] = out["attempted"] + out["pending"] + out["blocked"]
    return out


def _coverage_floor_errors(eng: Path, findings: list) -> list:
    """HARD close-time coverage-floor assertion — active once the gates arm. LOUDLY flags every routed
    category still `pending` (attempted:false) as INCOMPLETE/degraded (never silently 'clean'), and gates the
    diagnostics `clean-tested`/complete outcome on the attempted-ratio floor. Dependency-free (reads the
    ledger directly), so it still bites when coverage.py can't be imported. [] until the gates arm, or when no
    category is routed (nothing to assert — ledger absence is handled elsewhere)."""
    if not _gates_armed(eng, findings):
        return []
    t = _coverage_tally(eng)
    if t["routed"] == 0:
        return []
    ratio = t["attempted"] / t["routed"]
    errs = []
    if t["pending_ids"]:
        shown = ", ".join(sorted(t["pending_ids"])[:12]) + ("…" if len(t["pending_ids"]) > 12 else "")
        errs.append("coverage-floor assertion (close → every routed category must be driven off `pending`): "
                    f"{len(t['pending_ids'])}/{t['routed']} routed categor"
                    f"{'y is' if len(t['pending_ids']) == 1 else 'ies are'} still pending + attempted:false — "
                    f"INCOMPLETE/degraded, never silently 'clean' ({shown}). Attempt each (run it) or explicitly "
                    "WAIVE it with a reason (scripts/coverage.py --mark <class> --status skipped --reason …). "
                    f"Attempted-ratio {ratio:.0%} (floor {_COVERAGE_ATTEMPTED_FLOOR:.0%}).")
    # clean-tested / complete gating: if the latest diagnostics run still claims a clean/complete outcome
    # while the floor is not met, it is DEGRADED, not clean — re-run scripts/close.py (which downgrades it).
    run = _latest_run(_load_diagnostics(eng))
    if isinstance(run, dict) and run.get("outcome") == "clean-tested" \
            and (t["pending_ids"] or ratio < _COVERAGE_ATTEMPTED_FLOOR):
        errs.append("coverage-floor assertion (close → a 'clean-tested' diagnostics outcome must meet the "
                    f"attempted-ratio floor): runtime/diagnostics.json latest run is 'clean-tested' but "
                    f"{len(t['pending_ids'])} categor{'y is' if len(t['pending_ids']) == 1 else 'ies are'} "
                    f"still pending and attempted-ratio is {ratio:.0%} (floor {_COVERAGE_ATTEMPTED_FLOOR:.0%}) "
                    "— empty is not clean. Re-run scripts/close.py so the outcome is recorded as "
                    "degraded-empty with a reason.")
    return errs


def _try_import_surface():
    try:
        import importlib.util
        p = _repo_root() / "scripts" / "surface.py"
        if not p.is_file():
            return None
        spec = importlib.util.spec_from_file_location("rs_surface", p)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod
    except Exception:
        return None


def _try_import_surface_observed():
    # import scripts/surface_observed.py by PATH (mirrors _try_import_surface); it adds scripts/ to
    # sys.path itself so its sibling imports (surface, rs_http) resolve when loaded this way.
    try:
        import importlib.util
        p = _repo_root() / "scripts" / "surface_observed.py"
        if not p.is_file():
            return None
        spec = importlib.util.spec_from_file_location("rs_surface_observed", p)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod
    except Exception:
        return None


def _observed_surface_hard_errors(eng: Path) -> list:
    """HARD observed-surface gate — the mechanical backstop for the one VOLUNTARY re-convergence seam.
    An endpoint TOUCHED on the wire (runtime/http_log.jsonl / proxy history) but never recorded as
    surface was discovered mid-hunt and only narrated — invisible to both the surface gate (recon-time
    only) and the re-convergence gate (inbox-conditional). Active once the gates arm; degrades to [] when
    the reconciler or the wire evidence is absent (surface_observed.py itself no-ops without http_log /
    the ledger). The autonomous loop folds these into the inbox between legs, so a converged run clears
    this; it fires for a single-shot run that never reconciled."""
    if not _gates_armed(eng):
        return []
    so = _try_import_surface_observed()
    if so is None:
        return []
    try:
        return so.observed_surface_hard_errors(eng)
    except Exception:
        return []


def _surface_hard_errors(eng: Path) -> list:
    """HARD surface gate (fix #5, strict since fix: universal emission) — active once the gates arm.

    A closed audit must not ship with surface recon discovered but no executor tested (the leak category
    coverage can't see). Now that the recon feeders emit the ledger universally and `surface.py --plan`
    is idempotent, a MISSING ledger at close is itself a FAIL (not a warning) — it means surface
    coverage was never tracked, the juice-shop-2026-10-20 blind spot. A PRESENT ledger is validated
    STRICT, so an empty-but-present ledger (feeders didn't populate it) also fails.

    For a `scope.source` (white-box) engagement the strict check is SCOPED to the `routed_to:code-audit`
    slice: the code-audit executor is the one consumer that must prove it closed the whole SOURCE surface
    (entry points / source-audit leads / high-risk files / state-ops / authz-routes), independently of a
    sibling's still-pending black-box recon surface in the same shared ledger. Scoping + strict also means
    the gate CANNOT pass vacuously on zero code-audit surfaces — an empty slice fails, so a ledger holding
    only black-box kinds is a recall gap, not a pass. Mirrors `_coverage_hard_errors`."""
    if not _gates_armed(eng):
        return []
    if not (eng / "surface_ledger.json").is_file():
        return ["surface gate (close → a surface ledger is required): no surface_ledger.json — "
                "surface coverage was never tracked (run scripts/surface.py --plan --engagement <dir> "
                "after recon; it is idempotent and safe to re-run)"]
    sf = _try_import_surface()
    if not sf:
        return []
    source = _scope_is_source(eng)
    routed_to = "code-audit" if source else None
    try:
        led = json.loads((eng / "surface_ledger.json").read_text(encoding="utf-8"))
        ok, _lines, msgs = sf.validate(led, strict=True, routed_to=routed_to)
    except Exception:  # noqa: BLE001
        return []
    if ok:
        return []
    tag = ("surface gate (scope.source → the code-audit source surface must be tested/accounted)" if source
           else "surface gate (close → surface must be tested/accounted)")
    return [f"{tag}: {m}" for m in msgs]


def _surface_warnings(eng: Path) -> list:
    """Soft nudge DURING the hunt (gates not yet armed): emit the surface ledger after recon so the
    close-time strict gate has something to check."""
    if not _gates_armed(eng) and not (eng / "surface_ledger.json").is_file():
        return ["no surface_ledger.json yet — emit it after recon (scripts/surface.py --plan "
                "--engagement <dir>); it becomes a hard gate at close"]
    return []


def _code_audit_surface_count(eng: Path) -> int:
    """How many ledger surfaces are routed to the code-audit consumer (the white-box source slice).
    0 means the source surface was never enumerated (the ledger holds only black-box recon kinds)."""
    sl = eng / "surface_ledger.json"
    if not sl.is_file():
        return 0
    try:
        led = json.loads(sl.read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001
        return 0
    return sum(1 for s in (led.get("surfaces") or [])
               if isinstance(s, dict) and "code-audit" in (s.get("routed_to") or []))


def _whitebox_shape_errors(eng: Path) -> list:
    """HARD white-box-shape gate (fix #3) — active only for a `scope.source` engagement once the gates
    arm. A source-granted audit MUST have produced the white-box model and enumerated the source surface,
    or it isn't a white-box audit at all — it is a black-box recon run wearing a source grant:

      * `code-audit/app_model.json` (the required white-box model artifact) must exist; AND
      * the surface ledger must carry >=1 `routed_to:code-audit` surface.

    A ledger holding only black-box kinds (endpoint/form/sink, all discovered_by content-discovery) with
    ZERO code-audit-routed surfaces is a RECALL GAP — the white-box pipeline never modeled the app or
    enumerated its source surface (the shopware-2026-11-19 failure: 175 black-box surfaces, 0 code-audit,
    no app_model) — not a pass. [] for a black-box engagement or before the gates arm."""
    if not _scope_is_source(eng):
        return []
    if not _gates_armed(eng):
        return []
    errs = []
    if not (eng / "code-audit" / "app_model.json").is_file():
        errs.append("white-box gate (scope.source → the app model is required): no code-audit/app_model.json "
                    "— the required white-box model artifact was never written. Model the app (entry points / "
                    "state-ops / authz-routes / high-risk files) first; scripts/surface.py --plan seeds the "
                    "code-audit surface slice from it.")
    if _code_audit_surface_count(eng) == 0:
        errs.append("white-box gate (scope.source → the source surface must be enumerated + routed): the "
                    "surface ledger has ZERO routed_to:code-audit surfaces — it holds only black-box recon "
                    "surface, so the white-box source surface (entry points / source-audit leads / high-risk "
                    "files / state-ops / authz-routes) was never enumerated. Run scripts/surface.py --plan "
                    "after the source-audit + app_model so the code-audit slice is populated.")
    return errs


# --- BLACK-BOX recon-depth gate (discovery completeness) — symmetric to _whitebox_shape_errors --------- #
def _recon_depth_errors(eng: Path) -> list:
    """HARD black-box recon-depth gate — active once the gates arm. The symmetric partner to the white-box
    shape gate (`_whitebox_shape_errors`): where that proves a SOURCE-granted audit modelled the app, this
    proves a BLACK-BOX recon actually MAPPED each live host. Recon discovery-completeness was never gated, so
    a shallow crawl-only pass read 100% green while most of the surface went undiscovered (juice-shop: recall
    34.5%, 65% missed). A live host is "mapped" only when content-discovery ran EACH discovery RUNG (dir/file
    brute-force or an explicit blocker · build-artifact probe · historical-URL pull · param-mining · recursive
    mount) with evidence, or recorded an explicit blocker/skip per rung — declared in
    content-discovery/recon_depth.json. A rung that neither ran nor blocked is INCOMPLETE recon, not a mapped
    host. Reuses the deterministic engine in scripts/recall_audit.py so the HARD gate and the recall altitude
    stay ONE implementation. [] for an engagement with no live host (pure source audit / empty recon — covered
    by the diagnostics empty-recon gate), before the gates arm, or when recall_audit can't be imported."""
    if not _gates_armed(eng):
        return []
    ra = _try_import_recall_audit()
    if not ra or not hasattr(ra, "recon_depth_gaps"):
        return []
    try:
        # pass the available test identities so a host's AUTHED surface (post-login crawl + state-flow map) is
        # ALSO required when accounts are in hand — the symmetric authed partner to the discovery-rung check.
        idents = ra._identities(eng) if hasattr(ra, "_identities") else None
        # pass eng so a `ran:true` rung's evidence must RESOLVE to a real artifact (or carry a result count)
        # — a self-attested free-text "evidence" string no longer satisfies the HARD close-gate.
        gaps = ra.recon_depth_gaps(ra._live_host_names(eng), ra._load_recon_depth(eng), idents, eng)
    except Exception:  # noqa: BLE001 — a recon-depth read must never crash the completion gate
        return []
    out = []
    for g in gaps:
        if g.get("type") == "authed-surface-unmapped":
            out.append("recon-depth gate (close → with identities, the AUTHED surface must be mapped too): "
                       f"{g.get('detail', '')} — {g.get('suggested_action', '')}")
        else:
            out.append("recon-depth gate (close → every live host must be MAPPED, not shallow-crawled): "
                       f"{g.get('detail', '')} — {g.get('suggested_action', '')}")
    return out


# --- PER-SOURCE recon-provenance gate (G1) — symmetric partner to _recon_depth_errors ------------------ #
def _recon_source_errors(eng: Path) -> list:
    """HARD per-source recon-provenance gate — active once the gates arm, armed IDENTICALLY to
    `_recon_depth_errors`. Where recon-depth proves content-discovery MAPPED each host, this proves the
    UPSTREAM feeders (OSINT + host-discovery) actually RAN each SOURCE. A feeder that PARTIALLY failed — a
    subdomain enumerator that found 1 of 40, a CT-log pull empty on a registered apex, a degraded-tool source
    with no fallback — read 100% green while the engagement ran on a thin surface and produced few/0 findings,
    narrated 'clean'. Reuses the deterministic engine in scripts/recall_audit.py (source_provenance_gaps) so
    the HARD gate and the recall altitude stay ONE implementation. [] for an engagement that declared no
    source_provenance and has no live host (pure source audit / empty recon), before the gates arm, or when
    recall_audit can't be imported."""
    if not _gates_armed(eng):
        return []
    ra = _try_import_recall_audit()
    if not ra or not hasattr(ra, "_source_provenance_for_engagement"):
        return []
    try:
        gaps = ra._source_provenance_for_engagement(eng)
    except Exception:  # noqa: BLE001 — a provenance read must never crash the completion gate
        return []
    return ["recon-source gate (close → every OSINT / host-discovery source must prove it RAN, not partially "
            f"fail green): {g.get('detail', '')} — {g.get('suggested_action', '')}" for g in gaps]


# --- CROSS-FEEDER subdomain-reconciliation gate (G2) — closes the ledger leak -------------------------- #
def _subdomain_reconciliation_errors(eng: Path) -> list:
    """HARD cross-feeder subdomain-reconciliation gate — active once the gates arm, armed IDENTICALLY to
    `_recon_depth_errors`. Every enumerated subdomain (OSINT ∪ host-discovery) must land in EXACTLY ONE bucket
    — live (in the host ledger), out_of_scope (ownership-accounted), or non-live WITH an explicit reason — so a
    non-live subdomain routes back as a host-discovery follow-up instead of silently vanishing from the surface
    ledger. Reuses the deterministic engine (recall_audit.subdomain_reconciliation_gaps). [] when no subdomain
    was enumerated, before the gates arm, or when recall_audit can't be imported."""
    if not _gates_armed(eng):
        return []
    ra = _try_import_recall_audit()
    if not ra or not hasattr(ra, "_subdomain_reconciliation_for_engagement"):
        return []
    try:
        gaps = ra._subdomain_reconciliation_for_engagement(eng)
    except Exception:  # noqa: BLE001 — a subdomain read must never crash the completion gate
        return []
    return ["subdomain-reconciliation gate (close → every enumerated subdomain must land in a bucket, not "
            f"vanish): {g.get('detail', '')} — {g.get('suggested_action', '')}" for g in gaps]


# --- INTRA-RECON cross-pollination (feeder->feeder seeding) fixpoint gate (T2.2) ----------------------- #
def _try_import_recon_converge():
    """Import scripts/recon_converge.py by PATH (mirrors _try_import_surface / _try_import_recall_audit) so
    nothing on sys.path can shadow it. None when unavailable — the gate then no-ops (additive, safe)."""
    try:
        import importlib.util
        p = _repo_root() / "scripts" / "recon_converge.py"
        if not p.is_file():
            return None
        sys.path.insert(0, str(_repo_root() / "scripts"))  # recon_converge imports surface
        spec = importlib.util.spec_from_file_location("rs_recon_converge", p)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod
    except Exception:  # noqa: BLE001
        return None


def _recon_converge_errors(eng: Path) -> list:
    """HARD intra-recon cross-pollination (feeder->feeder seeding) fixpoint gate — active once the gates arm,
    armed IDENTICALLY to `_recon_depth_errors`. recon-depth proves content-discovery MAPPED each host and
    recon-source proves the upstream feeders RAN; THIS proves the feeders CROSS-POLLINATED. A feeder output
    discovered but never PROPAGATED to the next feeder (js-analysis endpoints/params content-discovery never
    mined · a live host content-discovery never mapped · a content-discovery script js-analysis never analyzed
    · an OSINT subdomain host-discovery never probed) means recon ran ONCE instead of iterating to a fixpoint,
    so another round would still add surface.

    SELF-COMPUTING: it DERIVES un-convergence from data that ALREADY EXISTS (the feeder artifacts via
    surface.load_recon_surfaces + the recon_depth / host-discovery / osint ledgers) and fires ONLY on a
    demonstrable unpropagated seed — never on a missing artifact (a feeder that never ran contributes nothing
    to compare, so it cannot trip the gate). [] before the gates arm, when recon has already reached a
    fixpoint, or when recon_converge can't be imported. Reuses the deterministic engine in
    scripts/recon_converge.py so the HARD gate and any altitude stay ONE implementation."""
    if not _gates_armed(eng):
        return []
    rc = _try_import_recon_converge()
    if not rc or not hasattr(rc, "build"):
        return []
    try:
        res = rc.build(eng)
    except Exception:  # noqa: BLE001 — a recon-convergence read must never crash the completion gate
        return []
    if not isinstance(res, dict) or res.get("converged"):
        return []
    seeds = res.get("unpropagated") or []
    if not seeds:
        return []
    # group by feeder->feeder edge so the gate stays concise (one line per pending hand-off)
    by_edge = {}
    order = []
    for s in seeds:
        if not isinstance(s, dict):
            continue
        edge = (str(s.get("from", "?")), str(s.get("to", "?")))
        if edge not in by_edge:
            by_edge[edge] = []
            order.append(edge)
        by_edge[edge].append(str(s.get("item", "")))
    out = []
    for edge in order:
        src, dst = edge
        items = by_edge[edge]
        shown = ", ".join(items[:8]) + ("…" if len(items) > 8 else "")
        out.append(f"recon-converge gate (close → recon must iterate to a cross-feeder fixpoint): {len(items)} "
                   f"{src} output(s) were never propagated to {dst} ({shown}) — recon ran once, not to a "
                   f"fixpoint; re-run {dst} seeded with them (or record them) so the next round adds no surface")
    return out


def _source_candidate_ids(eng: Path) -> list:
    """The source-audit candidate ids (sa-*) from source-audit/source_context.json — the sink/lead
    candidates a white-box audit must each reconcile (confirm/refute as a finding, or test/skip as a
    source-lead surface). [] when there is no source_context.json."""
    sc = eng / "source-audit" / "source_context.json"
    if not sc.is_file():
        return []
    try:
        d = json.loads(sc.read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001
        return []
    out = []
    for c in (d.get("candidates") or []):
        if isinstance(c, dict) and c.get("id"):
            out.append(str(c["id"]))
    return out


def _reconciled_candidate_ids(eng: Path, findings: list) -> set:
    """Candidate ids that ARE accounted for: referenced by a finding's `candidate_refs`, OR carried by a
    `source-lead` surface marked tested/skipped (the surface value begins with the candidate id, e.g.
    'sa-001 sqli @ db.py:20')."""
    reconciled = set()
    for f in (findings or []):
        if isinstance(f, dict):
            for r in (f.get("candidate_refs") or []):
                reconciled.add(str(r))
    sl = eng / "surface_ledger.json"
    if sl.is_file():
        try:
            led = json.loads(sl.read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001
            led = {}
        for s in (led.get("surfaces") or []):
            if not isinstance(s, dict) or s.get("kind") != "source-lead":
                continue
            if str(s.get("status")) not in ("tested", "skipped"):
                continue
            tok = str(s.get("value") or "").split(" ", 1)[0]  # "sa-001 sqli @ ..." -> "sa-001"
            if tok:
                reconciled.add(tok)
    return reconciled


def _candidate_reconciliation_errors(eng: Path, findings: list) -> list:
    """HARD candidate→finding reconciliation gate (fix #6) — `scope.source` engagements, once armed.

    Every source_context candidate id must be RECONCILED: either referenced by a finding's `candidate_refs`
    (the lead became a confirmed/refuted finding), OR carried as a `source-lead` surface marked tested or
    skipped (accounted for in the ledger). An unreconciled candidate is a recall gap — a dangerous-sink
    lead the white-box audit neither turned into a finding nor explicitly accounted for. [] for a black-box
    engagement, before the gates arm, or when there is no source_context."""
    if not _scope_is_source(eng):
        return []
    if not _gates_armed(eng, findings):
        return []
    cand_ids = _source_candidate_ids(eng)
    if not cand_ids:
        return []
    reconciled = _reconciled_candidate_ids(eng, findings)
    unreconciled = [cid for cid in cand_ids if cid not in reconciled]
    if not unreconciled:
        return []
    shown = ", ".join(unreconciled[:12]) + ("…" if len(unreconciled) > 12 else "")
    return [f"candidate-reconciliation gate (scope.source → every source_context candidate must become a "
            f"finding or be accounted for): {len(unreconciled)}/{len(cand_ids)} candidate(s) unreconciled "
            f"({shown}) — cite each in a finding's candidate_refs, or mark its source-lead surface "
            f"tested/skipped (with a reason) in the surface ledger."]


def _try_import_notebook():
    try:
        import importlib.util
        p = _repo_root() / "scripts" / "notebook.py"
        if not p.is_file():
            return None
        spec = importlib.util.spec_from_file_location("rs_notebook", p)
        mod = importlib.util.module_from_spec(spec)
        sys.modules["rs_notebook"] = mod
        spec.loader.exec_module(mod)
        return mod
    except Exception:
        return None


def _notebook_warnings(eng: Path) -> list:
    """SOFT, always (never a hard gate). The engagement notebook (leads + recon intel + evidence + RoE +
    test accounts) makes a zero-finding hunt legible — it is encouraged, not mandatory, so this only ever
    warns, even once a report exists. Validates the notebook when present; nudges to emit it when absent."""
    nb_path = eng / "notebook.json"
    if not nb_path.is_file():
        return ["no notebook.json — recon intel + leads aren't captured, so a zero-finding hunt looks "
                "empty in the console (run scripts/notebook.py --plan --engagement <dir>). Soft — never fails."]
    mod = _try_import_notebook()
    if not mod:
        return []
    try:
        nb = mod.load(eng)
        ok, msgs = mod.validate(nb, mod._finding_ids(eng))
        return [] if ok else [f"notebook.json: {m}" for m in msgs]
    except Exception:
        return []


def _try_import_reconverge():
    try:
        import importlib.util
        p = _repo_root() / "scripts" / "reconverge.py"
        if not p.is_file():
            return None
        spec = importlib.util.spec_from_file_location("rs_reconverge", p)
        mod = importlib.util.module_from_spec(spec)
        sys.modules["rs_reconverge"] = mod  # dataclass-free, but keep the import self-consistent
        spec.loader.exec_module(mod)
        return mod
    except Exception:
        return None


def _reconverge_hard_errors(eng: Path) -> list:
    """HARD re-convergence gate (fix #6) — active only when a report AND a non-empty re-convergence
    inbox both exist. A report must not ship while mid-hunt discoveries (new signals/surface recorded
    in reconvergence/inbox.jsonl) remain un-routed — the single-pass leak. No inbox => no gate."""
    if not _gates_armed(eng):
        return []
    rc = _try_import_reconverge()
    if not rc:
        return []
    try:
        return rc.reconverge_hard_errors(eng)
    except Exception:  # noqa: BLE001
        return []


def _routing_signal_vocab() -> set:
    """The CLOSED signal vocabulary (routing-map.json `signals` keys). Empty => unreadable (gate skips)."""
    rm = _repo_root() / "skills" / "_contract" / "routing-map.json"
    try:
        return set((json.loads(rm.read_text(encoding="utf-8")).get("signals") or {}).keys())
    except Exception:  # noqa: BLE001
        return set()


def _surface_kind_enum() -> set:
    """The CLOSED surface-kind enum (surface_ledger.schema.json). Empty => unreadable (gate skips)."""
    sp = _repo_root() / "skills" / "_contract" / "surface_ledger.schema.json"
    try:
        s = json.loads(sp.read_text(encoding="utf-8"))
        kind = (((s.get("$defs") or {}).get("surface") or {}).get("properties") or {}).get("kind") or {}
        return set(kind.get("enum") or [])
    except Exception:  # noqa: BLE001
        return set()


def _followup_surface_kinds() -> set:
    """Recognized NON-testable 'follow-up' surface kinds (surface.FOLLOWUP_ROUTES; e.g. `content`). These are
    legitimate in the re-convergence inbox — a content sitemap/robots/API-schema discovery routed BACK to
    content-discovery for URL/object-ref extraction (fix #5) — so the inbox-integrity gate does NOT treat
    them as corruption. They are still NOT valid surface-LEDGER elements (the ledger stays strict)."""
    sf = _try_import_surface()
    try:
        return set(sf.FOLLOWUP_ROUTES) if sf else set()
    except Exception:  # noqa: BLE001
        return set()


def _coordination_integrity_errors(eng: Path) -> list:
    """HARD coordination-artifact integrity gate — active only once a report exists.

    The re-convergence inbox, the surface ledger and the coverage ledger are produced by the pipeline
    ITSELF, yet nothing validated their own vocabulary, so an out-of-vocab signal (`sink:dom-backlink`)
    and an out-of-enum surface kind (`content`) were silently folded in — where they route to nothing and
    mask a recall gap (the real false-negative this gate exists to stop). Once a report claims DONE this is
    a FAIL: inbox signals ⊄ the routing vocab, inbox/surface-ledger kinds ⊄ the enum, or
    coverage_ledger.signals_used ⊄ the vocab. Reads the RAW artifacts (so a fold-in cannot hide it).

    Returns [] until the gates arm, or when the vocab/enum can't be read (surfaced elsewhere)."""
    if not _gates_armed(eng):
        return []
    vocab = _routing_signal_vocab()
    kinds = _surface_kind_enum()
    followups = _followup_surface_kinds()  # content & co. are legitimate inbox reroutes, not corruption (fix #5)
    errs = []

    inbox = eng / "reconvergence" / "inbox.jsonl"
    if inbox.is_file() and (vocab or kinds):
        bad_sig, bad_kind = set(), set()
        for ln in inbox.read_text(encoding="utf-8", errors="replace").splitlines():
            ln = ln.strip()
            if not ln:
                continue
            try:
                rec = json.loads(ln)
            except json.JSONDecodeError:
                continue
            if not isinstance(rec, dict):
                continue
            if vocab:
                bad_sig |= {str(s) for s in (rec.get("signals") or []) if str(s) not in vocab}
            if kinds:
                bad_kind |= {str((it or {}).get("kind")) for it in (rec.get("surface") or [])
                             if (it or {}).get("kind") and (it or {}).get("kind") not in kinds
                             and (it or {}).get("kind") not in followups}
        if bad_sig:
            errs.append("coordination-integrity gate (report present): reconvergence/inbox.jsonl carries "
                        f"out-of-vocab signal(s) {sorted(bad_sig)} not in routing-map.json — quarantine them "
                        "(scripts/reconverge.py --apply writes reconvergence/inbox.rejected.jsonl), never fold them in")
        if bad_kind:
            errs.append("coordination-integrity gate (report present): reconvergence/inbox.jsonl carries "
                        f"out-of-enum surface kind(s) {sorted(bad_kind)} not in the surface-ledger kind enum")

    sl = eng / "surface_ledger.json"
    if sl.is_file() and kinds:
        try:
            led = json.loads(sl.read_text(encoding="utf-8"))
            bad = sorted({str(s.get("kind")) for s in (led.get("surfaces") or []) if s.get("kind") not in kinds})
        except Exception:  # noqa: BLE001
            bad = []
        if bad:
            errs.append("coordination-integrity gate (report present): surface_ledger.json has out-of-enum "
                        f"kind(s) {bad} — only {sorted(kinds)} are valid surface-ledger kinds")

    cl = eng / "coverage_ledger.json"
    if cl.is_file() and vocab:
        try:
            cov = json.loads(cl.read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001
            cov = {}
        bad = sorted({str(s) for s in (cov.get("signals_used") or []) if str(s) not in vocab})
        if bad:
            errs.append("coordination-integrity gate (report present): coverage_ledger.json signals_used has "
                        f"out-of-vocab signal(s) {bad} not in routing-map.json (a folded-in invalid signal)")
        # triggers_matched is the OTHER place a coverage entry holds signals; a hand-edit / fold-in could slip
        # an out-of-vocab token in here too (routes to nothing, masks the real reason the category ran).
        bad_tm = sorted({str(s) for c in (cov.get("categories") or []) if isinstance(c, dict)
                         for s in (c.get("triggers_matched") or []) if str(s) not in vocab})
        if bad_tm:
            errs.append("coordination-integrity gate (report present): coverage_ledger.json triggers_matched has "
                        f"out-of-vocab signal(s) {bad_tm} not in routing-map.json (a folded-in invalid signal)")
    return errs


def _try_import_recall_audit():
    try:
        import importlib.util
        p = _repo_root() / "scripts" / "recall_audit.py"
        if not p.is_file():
            return None
        spec = importlib.util.spec_from_file_location("rs_recall_audit", p)
        mod = importlib.util.module_from_spec(spec)
        sys.modules["rs_recall_audit"] = mod
        # recall_audit imports `escalation`; make sure scripts/ is importable for it
        sys.path.insert(0, str(_repo_root() / "scripts"))
        spec.loader.exec_module(mod)
        return mod
    except Exception:  # noqa: BLE001
        return None


# recall-audit gap types that make a clean-looking report untrustworthy (false-negative altitude). These
# are the HIGH gaps a report must not ship over: a class that ran-and-found-nothing on a signalled surface
# with the escalation ladder unexhausted (shallow-clear), a class skipped although a signal matched it
# (skipped-but-signalled), a routed class that never ran (pending-at-close / never-run), or a class the model
# REFUSED / a safeguard terminated so it never ran (refused-not-run — recoverable by re-dispatch on a backup
# provider profile; see refusal-recovery.md). `untested-surface` is already a hard gate (surface) and
# `weak-skip-reason`/`no-ledger` are covered elsewhere, so they stay advisory here to avoid double-failing.
_RECALL_GATED_TYPES = {"shallow-clear", "skipped-but-signalled", "pending-at-close", "never-run",
                       "blocked-unverified", "refused-not-run"}


def _recall_accepts(eng: Path) -> dict:
    """Operator acknowledgments that a recall gap may remain at report time because the clear is in fact
    trustworthy (or the class is out of scope for a stated reason). File:
    `<eng>/reviews/recall_audit_accepts.json`, either `{"<type>:<category>": "reason"}` (or a bare
    `"<category>"` to accept all its gated gaps), or `[{"id":"<type>:<cat>"|"<cat>", "reason":...}]`.
    Mirrors reviews/self_verified_accepts.json. Returns key→reason for every entry with a non-empty reason."""
    p = eng / "reviews" / "recall_audit_accepts.json"
    if not p.is_file():
        return {}
    try:
        d = json.loads(p.read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001
        return {}
    out = {}
    if isinstance(d, dict):
        for k, v in d.items():
            reason = v if isinstance(v, str) else (v.get("reason") if isinstance(v, dict) else "")
            if isinstance(reason, str) and reason.strip():
                out[str(k)] = reason.strip()
    elif isinstance(d, list):
        for e in d:
            if isinstance(e, dict) and e.get("id") and str(e.get("reason", "")).strip():
                out[str(e["id"])] = str(e["reason"]).strip()
    return out


def _recall_check(eng: Path) -> tuple:
    """(hard_errors, warnings) for the recall-audit gate. HARD only once a report exists: a gated recall
    gap (shallow-clear / skipped-but-signalled / never-run) must be closed (escalate + re-run the class) or
    explicitly accepted. An accepted gap is surfaced as a warning so the exception is never silent."""
    if not _gates_armed(eng):
        return [], []
    ra = _try_import_recall_audit()
    if not ra:
        return [], []
    try:
        res = ra.load_and_audit(eng)
    except Exception:  # noqa: BLE001
        return [], []
    accepts = _recall_accepts(eng)
    hard, warns = [], []
    for g in res.get("gaps", []):
        if g.get("type") not in _RECALL_GATED_TYPES:
            continue
        cat = g.get("category") or "?"
        gtype = g.get("type")
        keys = (f"{gtype}:{cat}", str(cat))
        reason = next((accepts[k] for k in keys if k in accepts), None)
        detail = g.get("detail") or ""
        if reason:
            warns.append(f"recall-audit gap operator-accepted: {cat} [{gtype}] — {reason} "
                         f"(backfill: escalate/run the class to remove this exception)")
        else:
            hard.append("recall-audit gate (report present → a shallow-clear/skipped-but-signalled/"
                        f"never-run gap must be closed or accepted): {cat} [{gtype}] — {detail}. "
                        f"Escalate + re-run the class, or record an accept in "
                        f"reviews/recall_audit_accepts.json (\"{gtype}:{cat}\": \"why this clear is trustworthy\")")
    return hard, warns


def _recall_hard_errors(eng: Path) -> list:
    """HARD recall-audit gate (named entry point; mirrors _coverage_hard_errors/_surface_hard_errors):
    the gated recall gaps a report must not ship over. [] when no report is present."""
    return _recall_check(eng)[0]


def _try_import_chain_validate():
    try:
        import importlib.util
        p = _repo_root() / "scripts" / "chain_validate.py"
        if not p.is_file():
            return None
        spec = importlib.util.spec_from_file_location("rs_chain_validate", p)
        mod = importlib.util.module_from_spec(spec)
        sys.modules["rs_chain_validate"] = mod
        spec.loader.exec_module(mod)
        return mod
    except Exception:  # noqa: BLE001
        return None


def _chain_hard_errors(eng: Path) -> list:
    """HARD attack-chain gate (fix: no attack-chain validator) — active only once a report exists. Every
    chain step must resolve to an accepted/blocked finding, and every chain finding must be composite."""
    if not _gates_armed(eng):
        return []
    cv = _try_import_chain_validate()
    if not cv:
        return []
    try:
        return cv.chain_hard_errors(eng)
    except Exception:  # noqa: BLE001
        return []


def _duplicate_id_errors(eng: Path, findings: list) -> list:
    """HARD duplicate finding-id gate — active only once a consolidated report exists.

    Finding ids must be engagement-unique (RS-YYYY-NNN). While the hunt is in progress an id can
    legitimately be in flux, so this stays silent. But once `report/findings_consolidated.json` exists
    the engagement is claiming DONE, and a report cannot honestly ship with two findings sharing an id —
    aggregated across the per-skill */findings.json files, a collision silently collapses/confuses the
    consolidated report. Mirrors the coverage hard-gate: no report → no gate.

    Returns one error per duplicated id (with its occurrence count); [] until the gates arm."""
    if not _gates_armed(eng, findings):
        return []
    counts = Counter(f.get("id") for f in findings
                     if isinstance(f, dict) and f.get("id"))
    return [f"duplicate finding id '{fid}' appears {n}x across the engagement's findings "
            f"(ids must be engagement-unique)"
            for fid, n in sorted(counts.items()) if n > 1]


def _asset_host(asset: str) -> str:
    """Best-effort registrable host from an asset URL/endpoint (for a soft scope check)."""
    s = re.sub(r"^[a-z]+://", "", str(asset)).strip()
    s = s.split("/", 1)[0]          # drop path
    s = s.split("@")[-1]            # drop any userinfo
    s = s.split(":", 1)[0]          # drop port
    return s.lower()


def check_finding(f: dict, eng: Path, scope_text: str, cvss_mod, verdict_ids: set):
    """Return (hard_ok: bool, detail: str, warnings: list[str]) for one finding."""
    warns = []
    fid = f.get("id", "<no-id>")

    missing = [k for k in _REQUIRED_FINDING_FIELDS if k not in f or f.get(k) in (None, "", [], {})]
    if missing:
        return False, f"missing required field(s): {', '.join(missing)}", warns

    if not _RS_ID_RE.match(str(fid)):
        warns.append(f"{fid}: id does not match RS-YYYY-NNN")

    # schema conformance (enums + review-block additionalProperties/enums) — HARD.
    # This is the altitude that catches reviewer-written `review{}` defects
    # (stray keys, bad confidence/verdict/rubric enums) the per-skill gate can't see.
    fdef, froot = _finding_schema_def()
    if fdef:
        # Validate a copy without the transient `_rs_*` discovery tags (the schema is additionalProperties:false).
        f_schema = {k: v for k, v in f.items() if not k.startswith("_rs_")}
        try:
            import jsonschema  # type: ignore
            try:
                jsonschema.validate(f_schema, {**froot, **fdef})  # validate as a finding object
                serrs = []
            except jsonschema.ValidationError as e:  # type: ignore
                serrs = [f"{'/'.join(str(x) for x in e.absolute_path) or '<finding>'}: {e.message}"]
        except ImportError:
            serrs = _stdlib_schema_errors(f_schema, fdef, froot, path=fid)
        if serrs:
            return False, "schema violation: " + "; ".join(serrs[:4]) + (" …" if len(serrs) > 4 else ""), warns

    ev = f.get("evidence") or []
    if not isinstance(ev, list) or not ev:
        return False, "no evidence items", warns
    for i, item in enumerate(ev, 1):
        item = item or {}
        # code_citation = inline VERBATIM source bytes (white-box evidence); its vault `ref` is OPTIONAL —
        # the proof is file/line/snippet. A vault `ref`, when present, is still validated as a real file.
        if item.get("type") == "code_citation":
            miss = [k for k in ("file", "line", "snippet")
                    if item.get(k) in (None, "") or str(item.get(k)).strip() == ""]
            if miss:
                return False, f"evidence #{i} code_citation missing verbatim source bytes ({', '.join(miss)})", warns
            ref = item.get("ref")
            if ref:
                p = eng / ref
                if not p.is_file():
                    return False, f"evidence #{i} code_citation ref not found: {ref}", warns
                if p.stat().st_size == 0:
                    return False, f"evidence #{i} code_citation ref is 0 bytes: {ref}", warns
            continue
        ref = item.get("ref")
        if not ref:
            return False, f"evidence #{i} has no ref", warns
        p = eng / ref
        if not p.is_file():
            return False, f"evidence #{i} ref not found: {ref}", warns
        if p.stat().st_size == 0:
            return False, f"evidence #{i} is 0 bytes (hygiene): {ref}", warns

    repro = f.get("reproduction") or []
    if not isinstance(repro, list) or not repro:
        return False, "reproduction steps missing", warns

    # Cleanup/reversion gate (post-ex/persistence): a class that plants or modifies state must PROVE benign
    # reversion with a verified `cleanup` object, not prose. HARD for the conservative post-ex set.
    if _requires_cleanup(f):
        cu = f.get("cleanup")
        if not isinstance(cu, dict) or not cu:
            return False, (f"post-ex/persistence finding (source: {f.get('_rs_source_skill')}) lacks a verified "
                           "`cleanup` object (mechanism/removed/verified_by/ref) proving reversion"), warns
        miss = [k for k in ("mechanism", "removed", "verified_by", "ref") if k not in cu]
        empty = [k for k in ("mechanism", "verified_by", "ref") if k in cu and str(cu.get(k)).strip() == ""]
        if miss or empty:
            return False, f"cleanup object incomplete (missing: {miss or '—'}, empty: {empty or '—'})", warns
        if cu.get("removed") is not True:
            return False, "cleanup.removed is not true — reversion not verified (post-ex/persistence)", warns
        cp = eng / cu["ref"]
        if not cp.is_file():
            return False, f"cleanup ref not found: {cu['ref']}", warns
        if cp.stat().st_size == 0:
            return False, f"cleanup ref is 0 bytes: {cu['ref']}", warns

    # --- soft checks (warnings only) ---
    # CVSS DRIFT (declared severity != recomputed rating, no potential_severity) is gated at engagement
    # altitude by _cvss_drift_check (R7): a soft warning while hunting, a HARD fail once a report exists
    # (same escalation shape as the self-attestation gate). Here we only surface an UNSCORABLE vector as a
    # per-finding hygiene warning.
    if cvss_mod and f.get("cvss_vector"):
        try:
            cvss_mod.score_vector(f["cvss_vector"])
        except Exception as e:
            warns.append(f"{fid}: cvss_vector not scorable ({e})")

    if scope_text:
        host = _asset_host(f.get("asset", ""))
        root = ".".join(host.split(".")[-2:]) if host.count(".") >= 1 else host
        if host and host not in scope_text and root not in scope_text:
            warns.append(f"{fid}: asset host '{host}' not found in scope.yaml (verify scope)")

    status = f.get("status")
    has_review = isinstance(f.get("review"), dict) and f["review"].get("verdict")
    if status in _REVIEWED_STATUSES and not has_review and fid not in verdict_ids:
        warns.append(f"{fid}: status '{status}' but no review block and no reviews/{fid}.verdict.json")

    return True, f"{len(ev)} evidence artifact(s) ok", warns


def _load_findings_array(path: Path):
    """Load a findings file as a flat list. Accepts a bare array, or a reporting
    object {findings:[...], attack_chains:[...]}. Returns None on parse failure."""
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except json.JSONDecodeError:
        return None
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        return list(data.get("findings") or []) + list(data.get("attack_chains") or [])
    return None


def _discover_engagement_findings(eng: Path):
    """Find the engagement's findings across the layouts the framework actually
    produces, in priority order:
      1. <eng>/findings.json                     (single shared-vault layout)
      2. union of <eng>/*/findings.json          (per-skill executor layout — the common case)
      3. <eng>/report/findings_consolidated.json (reporting output; may be {findings, attack_chains})
    Returns (findings_list, source_description) or (None, reason)."""
    root_fj = eng / "findings.json"
    if root_fj.is_file():
        arr = _load_findings_array(root_fj)
        return (arr, "findings.json") if arr is not None else (None, f"{root_fj} is not a findings array")

    per = sorted(p for p in eng.glob("*/findings.json"))
    if per:
        findings = []
        bad = []
        for p in per:
            arr = _load_findings_array(p)
            if arr is None:
                bad.append(str(p.relative_to(eng)))
            else:
                # Tag each finding with its producing skill (the dir name) so the cleanup/reversion gate can
                # tell a post-ex/persistence finding from a web finding. Transient (`_rs_*`): stripped before
                # schema validation. Only present in the per-skill layout; a consolidated report loses it.
                for f in arr:
                    if isinstance(f, dict):
                        f.setdefault("_rs_source_skill", p.parent.name)
                findings.extend(arr)
        if bad:
            return None, "invalid JSON in: " + ", ".join(bad)
        return findings, f"{len(per)} per-skill findings.json file(s)"

    cons = eng / "report" / "findings_consolidated.json"
    if cons.is_file():
        arr = _load_findings_array(cons)
        return (arr, "report/findings_consolidated.json") if arr is not None else (None, f"{cons} unparseable")

    return None, "no findings.json (root, per-skill, or report/findings_consolidated.json)"


def _collect_verdict_ids(eng: Path) -> set:
    """Reviewer verdict ids from the root vault AND every per-skill reviews/ dir."""
    ids = set()
    for rd in [eng / "reviews"] + list(eng.glob("*/reviews")):
        if rd.is_dir():
            ids |= {p.stem.replace(".verdict", "") for p in rd.glob("*.verdict.json")}
    return ids


# --- independent-review gate (#1 — no report over self-attested findings) ----------------------- #
# Redstrike's core guarantee is that a reportable finding is gated by an INDEPENDENT `<class>-verify`
# reviewer (a candidate ≠ a finding; the reviewer, in its own fresh context, proves it). A finding that
# reaches reporting but was "reviewed" only by the orchestrator/executor itself (reviewer
# 'orchestrator-self-verify', a human, blank, or any name that is not a real *-verify agent) is
# self-attestation — the exact failure the architecture exists to prevent. These helpers make that
# impossible to ship SILENTLY: once a report exists it is a HARD gate, cleared only by routing the
# finding to its real reviewer or by an EXPLICIT, recorded operator-accept (mirrors the recall-audit
# REAL-MISS accept flow). Either way the message names which reviewer class is missing, so a roster
# hole gets backfilled rather than quietly repeated.
_SELF_REVIEW_MARKERS = ("orchestrator", "self", "operator", "executor", "author", "human", "none", "n/a")


def _verify_roster() -> set:
    """The set of REAL independent reviewer agents (`<executor>-verify`). Sourced from the actual
    agent definitions (`.claude/agents/*-verify.md`) UNIONed with the routing-map's executor agents
    (+ '-verify'), so neither a missing agent file nor a routing-only class under-counts and wrongly
    flags a legitimate reviewer. Lower-cased for case-insensitive matching."""
    roster = set()
    root = _repo_root()
    adir = root / ".claude" / "agents"
    if adir.is_dir():
        for p in adir.glob("*-verify.md"):
            roster.add(p.stem.lower())
    rm = root / "skills" / "_contract" / "routing-map.json"
    if rm.is_file():
        try:
            d = json.loads(rm.read_text(encoding="utf-8"))
            for c in d.get("categories", []):
                for a in (c.get("agents") or []):
                    roster.add(f"{str(a).lower()}-verify")
        except Exception:  # noqa: BLE001
            pass
    return roster


def _is_independent_reviewer(name: str, roster: set) -> bool:
    """True iff `name` is a real, independent `*-verify` reviewer — not the orchestrator/executor
    self-reviewing. A self/orchestrator marker disqualifies it regardless of roster; otherwise it
    must be a known roster member. With no resolvable roster (a stripped deployment) we fall back to
    the structural signal: a '<x>-verify' name carrying no self marker."""
    n = (name or "").strip().lower()
    if not n or any(m in n for m in _SELF_REVIEW_MARKERS):
        return False
    if roster:
        return n in roster
    return n.endswith("-verify")


def _verdict_file_review(eng: Path, fid) -> tuple:
    """(verdict, reviewer) from the id-keyed reviewer verdict FILE `reviews/<id>.verdict.json` (root vault,
    else per-skill `<eng>/*/reviews/`), or (None, None) when no such file exists / it is unparseable / it
    carries no verdict. This is the AUTHORITATIVE reviewer record (verify-base.md: the finding id lives in
    the FILENAME, and the verdict file is the tiebreaker on any discrepancy)."""
    if not fid:
        return None, None
    for vp in [eng / "reviews" / f"{fid}.verdict.json"] + sorted(eng.glob(f"*/reviews/{fid}.verdict.json")):
        if vp.is_file():
            try:
                vd = json.loads(vp.read_text(encoding="utf-8")) or {}
            except Exception:  # noqa: BLE001
                continue
            if vd.get("verdict"):
                return vd.get("verdict"), (vd.get("reviewer") or "")
    return None, None


def _review_of(f: dict, eng: Path) -> tuple:
    """(verdict, reviewer) for a finding. The reviewer-written verdict FILE is AUTHORITATIVE: when an
    id-keyed `reviews/<id>.verdict.json` exists it WINS over the inline `review{}` block (the contract
    tiebreaker — an inline block is self-declarable). Only when no verdict file exists is the inline block
    used; `status` derives a verdict when neither carries one (verified→accepted, rejected→rejected)."""
    inline = f.get("review") or {}
    file_verdict, file_reviewer = _verdict_file_review(eng, f.get("id"))
    if file_verdict:
        verdict, reviewer = file_verdict, (file_reviewer or inline.get("reviewer") or "")
    else:
        verdict, reviewer = inline.get("verdict"), inline.get("reviewer")
    if not verdict:
        st = f.get("status")
        verdict = "accepted" if st == "verified" else "rejected" if st == "rejected" else ""
    return verdict, (reviewer or "")


def _self_verified_accepts(eng: Path) -> dict:
    """Operator acknowledgments that a reportable finding may ship self-/orchestrator-verified because
    no independent `*-verify` reviewer class covers it. File: `<eng>/reviews/self_verified_accepts.json`,
    either `{"RS-...": "reason"}` or `[{"id":..., "reason":..., "by":...}]`. Returns id→reason for every
    entry with a non-empty reason (a blank reason is not an accept)."""
    p = eng / "reviews" / "self_verified_accepts.json"
    if not p.is_file():
        return {}
    try:
        d = json.loads(p.read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001
        return {}
    out = {}
    if isinstance(d, dict):
        for k, v in d.items():
            reason = v if isinstance(v, str) else (v.get("reason") if isinstance(v, dict) else "")
            if isinstance(reason, str) and reason.strip():
                out[str(k)] = reason.strip()
    elif isinstance(d, list):
        for e in d:
            if isinstance(e, dict) and e.get("id") and str(e.get("reason", "")).strip():
                out[str(e["id"])] = str(e["reason"]).strip()
    return out


def _independent_review_check(eng: Path, findings: list) -> tuple:
    """(hard_errors, warnings) for the independent-review gate. Only findings that actually reach
    reporting (effective verdict accepted/blocked) are in scope. A report present makes a defective
    finding a HARD error; before a report it is a soft warning.

    A reportable finding clears the gate ONLY when its acceptance rests on a REAL independent reviewer
    record, not a self-declarable inline block:
      * its effective reviewer is a roster `*-verify` agent (never self/orchestrator-attested), AND
      * if the finding carries an inline-ACCEPTED `review{}` block, it clears ONLY when a matching id-keyed
        `reviews/<id>.verdict.json` exists (fid ∈ `_collect_verdict_ids(eng)`) AND the inline reviewer does
        not contradict the authoritative verdict file's reviewer (no inline reviewer, or they match).
    A finding whose verdict comes from the verdict FILE alone (no inline block) already passes — the file is
    the authoritative record. This promotes the former soft hygiene warning to a hard close-gate: an inline
    `review{accepted}` with no verdict file is self-attestation, the exact forge Option A closes."""
    roster = _verify_roster()
    roster_unresolved = not roster  # W0.4: empty agent-files ∪ routing-map → the fail-open path
    accepts = _self_verified_accepts(eng)
    report = _gates_armed(eng, findings)
    verdict_ids = _collect_verdict_ids(eng)
    flagged, accepted, fallback_only = [], [], []
    for f in findings:
        if not isinstance(f, dict):
            continue
        verdict, reviewer = _review_of(f, eng)  # verdict FILE is authoritative over the inline block
        if verdict not in ("accepted", "blocked"):
            continue  # not reportable → the gate doesn't apply
        fid = f.get("id", "<no-id>")
        cat = f.get("category") or {}
        hint = cat.get("owasp") or cat.get("cwe") or cat.get("wstg") or "uncategorized"
        who = reviewer or "(none)"
        inline = f.get("review") if isinstance(f.get("review"), dict) else {}
        inline_verdict = inline.get("verdict")
        inline_reviewer = str(inline.get("reviewer") or "").strip()
        _, file_reviewer = _verdict_file_review(eng, f.get("id"))

        # W0.4: when the roster can't be resolved, `_is_independent_reviewer` falls back to the structural
        # '<x>-verify' suffix — so any made-up `*-verify` name passes the independence check. Record each
        # reportable finding that clears ONLY on that fallback (no resolvable roster to confirm the reviewer
        # is a REAL agent). Below, a resolved roster stays authoritative; an unresolved roster at close makes
        # this a LOUD warning (independence unverifiable) instead of a silent accept of the bare suffix.
        if roster_unresolved and str(reviewer or "").strip().lower().endswith("-verify") \
                and _is_independent_reviewer(reviewer, roster):
            fallback_only.append((fid, hint, who))

        msg = None
        if not _is_independent_reviewer(reviewer, roster):
            # self/orchestrator-attested, a human, blank, or a non-roster name (the original gate).
            msg = (f"{fid} [{hint}] reviewed by '{who}', not an independent *-verify agent — "
                   f"self/orchestrator-attested. Route it to the matching <class>-verify reviewer, or record "
                   f"an operator-accept in reviews/self_verified_accepts.json "
                   f"(\"{fid}\": \"why no reviewer covers this class\")")
        elif inline_verdict in ("accepted", "blocked"):
            # An inline-accepted finding is self-declarable: it clears the gate ONLY with a matching id-keyed
            # verdict FILE (the authoritative record), whose reviewer the inline block must not contradict.
            if fid not in verdict_ids:
                msg = (f"{fid} [{hint}] is accepted ONLY in its inline review{{}} block (reviewer '{who}') "
                       f"with NO matching reviews/{fid}.verdict.json — an inline block is self-declarable, so "
                       f"the independent reviewer's verdict FILE (keyed to the finding id) is required. Route "
                       f"it to the matching <class>-verify reviewer, or record an operator-accept in "
                       f"reviews/self_verified_accepts.json")
            elif inline_reviewer and inline_reviewer.lower() != str(file_reviewer or "").lower():
                msg = (f"{fid} [{hint}] inline review.reviewer '{inline_reviewer}' disagrees with the "
                       f"authoritative verdict file reviews/{fid}.verdict.json reviewer "
                       f"'{file_reviewer or '(none)'}' — the verdict file is the tiebreaker; make the inline "
                       f"block match it (or drop the inline reviewer)")
        if msg is None:
            continue
        (accepted if fid in accepts else flagged).append((fid, hint, who, msg))
    hard, warns = [], []
    for fid, hint, who, msg in flagged:
        if report:
            hard.append("independent-review gate (report present → every reportable finding needs an "
                        f"independent *-verify reviewer with a matching verdict file): {msg}")
        else:
            warns.append(msg + " [becomes a hard gate once a report exists]")
    for fid, hint, who, msg in accepted:
        warns.append(f"self-verification operator-accepted: {fid} [{hint}] by '{who}' — "
                     f"{accepts[fid]} (backfill a {hint} *-verify reviewer to remove this exception)")
    # W0.4: fail-open guard. At CLOSE with an UNRESOLVED roster (no agent files ∪ routing-map), a reportable
    # finding clears the independence check on the bare '<x>-verify' suffix alone — a made-up reviewer name
    # would pass unnoticed. Rather than SILENTLY accept that (the old fail-open), surface it LOUDLY: one
    # warning naming the findings whose reviewer independence could NOT be verified. It is a warning, not a
    # hard error — an unresolvable roster is an environment gap (a stripped deployment), not proof of a forged
    # reviewer — but it is never again silent. Pre-close the structural suffix fallback stays silent (legacy-
    # safe: a mid-hunt engagement is not a close claim). A resolved roster never reaches here.
    if report and fallback_only:
        shown = ", ".join(f"{fid} [{hint}] by '{who}'" for fid, hint, who in fallback_only[:5])
        warns.append(
            "independent-review: reviewer roster UNRESOLVABLE (no .claude/agents/*-verify.md and no "
            f"routing-map) — {len(fallback_only)} reportable finding(s) cleared the independence check on the "
            f"'*-verify' suffix ALONE, which cannot be confirmed against a real reviewer agent ({shown}). "
            "Independence is UNVERIFIABLE for this engagement; restore the agent roster / routing-map so the "
            "reviewer names can be checked, or record operator-accepts — do not treat these as independently "
            "reviewed on the bare suffix.")
    return hard, warns


# --- Three-axis severity reconciliation + CVSS-drift HARD gate (R7 / L-C) ------------------------ #
# Redstrike rates a finding on THREE axes (see severity-model.md): (1) the CVSS vector — arithmetic,
# computed deterministically by scripts/cvss.py, never hand-overridden; (2) the business `severity` —
# what the evidence DEMONSTRATED; (3) the VRT headline (vrt{}, governed by _vrt_governance_check) on a
# bug-bounty program. This gate reconciles axis (2) against axis (1): it recomputes each finding's vector
# and compares the DECLARED severity's rank to the computed rating's rank (critical=5 .. info=1; a CVSS
# "none"/0.0 rating compares as info). A clean match is never drift. A divergence is DRIFT unless it is
# EXPLAINED by `severity_basis`, and the two directions are NOT symmetric:
#   * DEFLATION (declared < computed — the report under-states, the conservative/safe direction): the
#     vector expresses the potential best-case while `severity` reflects what was demonstrated, so a set
#     `potential_severity` EXPLAINS it (demonstrated-vs-potential). A missing potential_severity is drift.
#   * INFLATION (declared > computed — the report over-states vs the arithmetic, the DANGEROUS direction
#     the L-C narrowing closes): only `severity_basis == "argued-elevation"` WITH a non-empty
#     `severity_rationale` explains it. `potential_severity` ALONE no longer excuses inflation — that was
#     the overload the gate used to blanket-skip, letting an inflated severity ship unchecked.
# Escalation shape is unchanged (self-attestation style): a soft warning while hunting, a HARD fail once
# the gates are armed. An unmappable rating / severity is skipped (preserves the prior except->continue).
_SEVERITY_RANK = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}


def _severity_label_rank(label):
    """Rank a severity label (critical=5 .. info=1); None when it is not a known label."""
    return _SEVERITY_RANK.get(str(label or "").strip().lower())


def _cvss_rating_rank(rating):
    """Rank a computed CVSS rating. A 'None' (score 0.0) rating compares as 'info' (rank 1). None when
    the rating is otherwise unmappable (the caller then skips the finding)."""
    r = str(rating or "").strip().lower()
    if r == "none":
        return 1
    return _SEVERITY_RANK.get(r)


def _cvss_drift_check(eng: Path, findings: list, cvss_mod) -> tuple:
    """(hard_errors, warnings) for the CVSS-drift gate (R7 / L-C). [] / [] when cvss.py is unavailable."""
    if not cvss_mod:
        return [], []
    armed = _gates_armed(eng, findings)
    hard, warns = [], []
    for f in findings:
        if not isinstance(f, dict) or not f.get("cvss_vector"):
            continue
        try:
            score, rating, _ = cvss_mod.score_vector(f["cvss_vector"])
        except Exception:  # noqa: BLE001 — the per-finding 'not scorable' warning already surfaces this
            continue
        computed_rank = _cvss_rating_rank(rating)
        if computed_rank is None:
            continue  # an unmappable rating -> skip (preserve the prior except->continue behaviour)
        declared = str(f.get("severity", "")).lower()
        declared_rank = _severity_label_rank(declared)
        if declared_rank is None or declared_rank == computed_rank:
            continue  # unrankable severity, or a clean match (incl. info-vs-"none") -> no drift
        fid = f.get("id", "<no-id>")
        if declared_rank < computed_rank:
            # DEFLATION — the report prints a LOWER, more conservative severity than the vector computes.
            # A set `potential_severity` flags the legitimate demonstrated-vs-potential gap (the vector
            # expresses the best case); the clean shape has rank(potential) >= the computed rank, but a
            # lower potential_severity merely under-states and deflation is the safe direction, so any
            # potential-flagged finding is explained — preserving the prior skip for it.
            if f.get("potential_severity") is not None:
                continue
            msg = (f"{fid}: declared severity '{declared}' != recomputed CVSS rating '{rating.lower()}' "
                   f"({score}) with no potential_severity set — fix the vector/severity (do not hand-override "
                   f"the score), or set potential_severity (demonstrated-vs-potential)")
        else:
            # INFLATION — the report prints a HIGHER severity than the vector computes (the dangerous
            # direction). ONLY an argued elevation (severity_basis=argued-elevation + a non-empty
            # severity_rationale) explains it; potential_severity alone does NOT (the L-C narrowing).
            basis = str(f.get("severity_basis", "")).strip().lower()
            rationale = str(f.get("severity_rationale", "") or "").strip()
            if basis == "argued-elevation" and rationale:
                continue
            msg = (f"{fid}: declared severity '{declared}' is MORE severe than the recomputed CVSS rating "
                   f"'{rating.lower()}' ({score}) — fix the vector/severity (do not hand-override the score), "
                   f"or set severity_basis=argued-elevation + a severity_rationale (demonstrated business "
                   f"impact exceeds the CVSS arithmetic)")
        if armed:
            hard.append("cvss-drift gate (report present → a finding's severity must match its recomputed "
                        f"CVSS rating or be flagged demonstrated-vs-potential): {msg}")
        else:
            warns.append(msg + " [becomes a hard gate once a report exists]")
    return hard, warns


# --- P2 FINDING CONTRACT gate: positive PoC + equivalent negative control + expected-vs-observed + CVSS --- #
# A finding that reaches reporting must be a CONTROLLED proof, not a one-armed assertion:
#   * `positive_poc` - the proof that the claimed effect occurred (description + evidence refs that resolve);
#   * `negative_control` - an EQUIVALENT control (benign variant differing only in the tested factor) that
#     did NOT produce the effect, with its own evidence refs and expected/observed outcome;
#   * `expected_vs_observed` - the observable named BEFORE firing vs what was observed;
#   * `cvss_vector` - a COMPLETE CVSS 3.1 base vector (all 8 base metrics, CVSS:3.1 prefix).
# The schema keeps the fields OPTIONAL for backward compatibility (legacy fixtures/persisted findings
# still validate), while this gate enforces them on every accepted/blocked (reportable) finding:
# warn mid-hunt, HARD once the gates arm (same escalation shape as the sibling gates).
_CVSS31_BASE_VALUES = {
    "AV": {"N", "A", "L", "P"},
    "AC": {"L", "H"},
    "PR": {"N", "L", "H"},
    "UI": {"N", "R"},
    "S": {"U", "C"},
    "C": {"H", "L", "N"},
    "I": {"H", "L", "N"},
    "A": {"H", "L", "N"},
}
_CVSS31_BASE_KEYS = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")


def _cvss31_base_problem(vector) -> str:
    """Return why `vector` is NOT a complete CVSS 3.1 base vector, or '' when it is complete."""
    if not isinstance(vector, str) or not vector.strip():
        return "cvss_vector is missing (a complete CVSS:3.1 base vector is required)"
    v = vector.strip()
    if not v.startswith("CVSS:3.1/"):
        return f"cvss_vector must start with 'CVSS:3.1/' (got {v[:24]!r})"
    parts = [p for p in v.split("/") if p]
    metrics: dict[str, str] = {}
    for part in parts[1:]:
        if ":" not in part:
            return f"cvss_vector has a malformed component {part!r}"
        k, val = part.split(":", 1)
        if k in metrics:
            return f"cvss_vector repeats base metric '{k}'"
        metrics[k] = val
    missing = [k for k in _CVSS31_BASE_KEYS if k not in metrics]
    if missing:
        return f"cvss_vector is incomplete - missing base metric(s): {', '.join(missing)}"
    for k in _CVSS31_BASE_KEYS:
        allowed = _CVSS31_BASE_VALUES[k]
        if metrics[k] not in allowed:
            return f"cvss_vector base metric {k}={metrics[k]!r} not in {sorted(allowed)}"
    # Temporal/environmental metrics are tolerated; only the base vector completeness is enforced.
    return ""


def _safe_contract_ref(eng: Path, ref) -> str | None:
    """Resolve an engagement-relative evidence ref for the finding contract; error string or None."""
    s = str(ref or "").strip()
    if not s:
        return "empty evidence ref"
    if os.path.isabs(s) or re.match(r"^[A-Za-z]:[\\/]", s):
        return f"evidence ref must be engagement-relative, not absolute: {s!r}"
    norm = s.replace("\\", "/")
    if ".." in norm.split("/"):
        return f"evidence ref escapes the engagement (path traversal): {s!r}"
    p = (eng / norm).resolve()
    try:
        p.relative_to(eng.resolve())
    except Exception:
        return f"evidence ref resolves outside the engagement: {s!r}"
    if not p.is_file():
        return f"evidence ref does not exist: {s!r}"
    try:
        if p.stat().st_size == 0:
            return f"evidence ref is an empty file: {s!r}"
    except OSError:
        return f"evidence ref unreadable: {s!r}"
    return None


def _finding_contract_check(eng: Path, findings: list) -> tuple:
    """(hard_errors, warnings) for the P2 finding contract (positive PoC + equivalent negative control +
    expected-vs-observed + complete CVSS 3.1 base vector). Scope: every reportable (accepted/blocked)
    finding. Warn mid-hunt, HARD once the gates arm. Never touches recall: it routes to needs-evidence /
    open-proof-gap, never reject-FP."""
    armed = _gates_armed(eng, findings)
    hard, warns = [], []
    for f in findings:
        if not isinstance(f, dict):
            continue
        verdict, _ = _review_of(f, eng)
        if verdict not in ("accepted", "blocked"):
            continue
        fid = f.get("id", "<no-id>")
        problems: list[str] = []
        # 1. positive_poc
        pp = f.get("positive_poc")
        if not isinstance(pp, dict) or not pp:
            problems.append("missing positive_poc (the proof that the claimed effect occurred, with evidence refs)")
        else:
            if not str(pp.get("description") or "").strip():
                problems.append("positive_poc.description is empty")
            refs = pp.get("evidence_refs")
            if not isinstance(refs, list) or not refs:
                problems.append("positive_poc.evidence_refs is missing/empty")
            else:
                for ref in refs:
                    bad = _safe_contract_ref(eng, ref)
                    if bad:
                        problems.append(f"positive_poc.{bad}")
        # 2. equivalent negative_control
        nc = f.get("negative_control")
        if not isinstance(nc, dict) or not nc:
            problems.append("missing negative_control (an equivalent benign variant with expected/observed + "
                            "evidence refs)")
        else:
            if not str(nc.get("description") or "").strip():
                problems.append("negative_control.description is empty")
            if nc.get("equivalent") is not True:
                problems.append("negative_control.equivalent must be true (the control must differ only in the "
                                "tested factor)")
            for key in ("expected", "observed"):
                if not str(nc.get(key) or "").strip():
                    problems.append(f"negative_control.{key} is empty")
            nrefs = nc.get("evidence_refs")
            if not isinstance(nrefs, list) or not nrefs:
                problems.append("negative_control.evidence_refs is missing/empty")
            else:
                for ref in nrefs:
                    bad = _safe_contract_ref(eng, ref)
                    if bad:
                        problems.append(f"negative_control.{bad}")
        # 3. expected_vs_observed
        evo = f.get("expected_vs_observed")
        if not isinstance(evo, dict) or not evo:
            problems.append("missing expected_vs_observed (expected observable vs observed result)")
        else:
            for key in ("expected", "observed"):
                if not str(evo.get(key) or "").strip():
                    problems.append(f"expected_vs_observed.{key} is empty")
        # 4. complete CVSS 3.1 base vector
        cvss_problem = _cvss31_base_problem(f.get("cvss_vector"))
        if cvss_problem:
            problems.append(cvss_problem)
        if not problems:
            continue
        msg = (f"{fid} accepted/reportable finding violates the finding contract: " + "; ".join(problems) +
               ". Add the positive PoC + equivalent negative control + expected-vs-observed and a complete "
               "CVSS:3.1 base vector, or route the finding to needs-evidence / open-proof-gap (never reject-FP).")
        if armed:
            hard.append("finding-contract gate (report/close present -> every accepted/reportable finding must "
                        "carry positive_poc, equivalent negative_control, expected_vs_observed and a complete "
                        f"CVSS:3.1 base vector): {msg}")
        else:
            warns.append(msg + " [becomes a hard gate once a report exists]")
    return hard, warns


# --- VRT-governance HARD gate (L-B) ------------------------------------------------------------- #
# A FABRICATED VRT category once shipped in a bug-bounty submission (an operator caught it). On a
# program-flagged bug-bounty engagement — scope.yaml program.platform != none AND program.taxonomy ==
# vrt — every ACCEPTED, in-scope, reportable finding MUST carry a structured `vrt{}` block whose `path`
# RESOLVES in the pinned taxonomy (scripts/vrt.py path_exists) and whose priority passes
# elevation_errors (anti-fabrication + anti-inflation). Same escalation shape as the cvss-drift gate: a
# soft warning while hunting, a HARD fail once a report exists / the run is terminal. A NON-program
# engagement (program.platform none / absent, or taxonomy != vrt) is COMPLETELY unaffected — the gate
# no-ops, so an ordinary pentest is byte-identical to before. Composite/kill-chain findings are skipped
# (they re-state component findings, which each carry their own VRT).
def _vrt_governance_check(eng: Path, findings: list, vrt_mod) -> tuple:
    """(hard_errors, warnings) for the VRT-governance gate. ([],[]) when the engagement is not a
    VRT-governed bug-bounty program."""
    prog = _scope_program(eng)
    platform = (prog.get("platform") or "none").strip().lower()
    taxonomy = (prog.get("taxonomy") or "none").strip().lower()
    if platform in ("", "none") or taxonomy != "vrt":
        return [], []  # not a VRT-governed bug-bounty engagement -> no-op (ordinary pentest)
    if not vrt_mod:
        return [], ["VRT governance: scripts/vrt.py not importable — a bug-bounty finding's VRT "
                    "path/priority could not be validated (restore scripts/vrt.py)"]
    armed = _gates_armed(eng, findings)
    scope_text = _scope_text(eng)
    hard, warns = [], []
    for f in findings:
        if not isinstance(f, dict):
            continue
        verdict, _ = _review_of(f, eng)
        if verdict not in ("accepted", "blocked"):
            continue  # only reportable findings are in scope for the gate
        if f.get("composite"):
            continue  # a composite re-states component findings; those carry the VRT
        # in-scope filter: an out-of-scope asset would be dropped by verify check #6 anyway
        if scope_text:
            host = _asset_host(f.get("asset", ""))
            root = ".".join(host.split(".")[-2:]) if host.count(".") >= 1 else host
            if host and host not in scope_text and root not in scope_text:
                continue
        fid = f.get("id", "<no-id>")
        vrt = f.get("vrt")
        if not isinstance(vrt, dict) or not vrt:
            msg = (f"{fid}: bug-bounty finding (program.taxonomy=vrt) carries NO `vrt{{}}` block — stamp "
                   f"its Vulnerability Rating Taxonomy path + priority (resolve it with "
                   f"`python scripts/vrt.py --resolve --cwe <CWE> / --category <class>`); a submission "
                   f"must not go out without a VRT")
        else:
            path = vrt.get("path")
            problems = []
            if not (isinstance(path, str) and vrt_mod.path_exists(path)):
                problems.append(f"vrt.path {path!r} does NOT resolve in the pinned taxonomy "
                                f"(fabricated VRT category)")
            else:
                problems += vrt_mod.elevation_errors(path, vrt.get("priority"),
                                                     vrt.get("priority_basis"),
                                                     vrt.get("priority_rationale"))
            if not problems:
                continue
            msg = f"{fid}: " + "; ".join(problems)
        if armed:
            hard.append("VRT-governance gate (report present → every accepted in-scope bug-bounty "
                        f"finding needs a valid, non-inflated VRT): {msg}")
        else:
            warns.append(msg + " [becomes a hard gate once a report exists]")
    return hard, warns


# --- Independent-reproducible-evidence HARD gate (R1) -------------------------------------------- #
# Today the per-finding gate only checks an evidence ref exists + is non-zero, so a confirmed/Medium+
# finding passes with its ONLY evidence being the executor's own analysis/log/tool_output (circular
# evidence — the thing that produced the finding is not proof of the finding; the shopware run did this
# 48/48). This gate adds a severity×confidence rule: a `confirmed` OR Medium+ REPORTABLE finding must
# carry >=1 INDEPENDENT artifact. Independent = a reproducible artifact a reviewer can re-check:
# request_response | poc_script | screenshot | dom_capture, or the white-box code_citation (verbatim
# source bytes at file:line). Evidence that is ONLY log/tool_output inside the producing skill's own dir
# is circular and caps confidence at `probable` (cannot read `confirmed`). Same escalation shape as the
# self-attestation gate: warn while hunting, HARD once a report exists. Only reportable findings
# (verdict accepted/blocked) are in scope — a rejected/needs-evidence finding never reaches a report.
_INDEPENDENT_EVIDENCE_TYPES = {"request_response", "poc_script", "screenshot", "dom_capture", "code_citation"}
_WEAK_EVIDENCE_TYPES = {"log", "tool_output"}
_MEDIUM_PLUS_SEVERITIES = {"critical", "high", "medium"}


def _independent_evidence_check(eng: Path, findings: list) -> tuple:
    """(hard_errors, warnings) for the independent-reproducible-evidence gate (R1)."""
    armed = _gates_armed(eng, findings)
    hard, warns = [], []
    for f in findings:
        if not isinstance(f, dict):
            continue
        verdict, _ = _review_of(f, eng)
        if verdict not in ("accepted", "blocked"):
            continue  # not reportable → the gate doesn't apply
        conf = str(f.get("confidence", "")).lower()
        sev = str(f.get("severity", "")).lower()
        if conf != "confirmed" and sev not in _MEDIUM_PLUS_SEVERITIES:
            continue
        ev = [it for it in (f.get("evidence") or []) if isinstance(it, dict)]
        if any(it.get("type") in _INDEPENDENT_EVIDENCE_TYPES for it in ev):
            continue  # has at least one independent artifact → ok
        fid = f.get("id", "<no-id>")
        # circular-evidence detail: ALL evidence is log/tool_output inside the producing skill's own dir
        src = f.get("_rs_source_skill")
        weak_only = bool(ev) and all(it.get("type") in _WEAK_EVIDENCE_TYPES for it in ev)
        own_dir = bool(src) and all(
            str(it.get("ref", "")).replace("\\", "/").startswith(f"{src}/") for it in ev)
        if conf == "confirmed" and weak_only and own_dir:
            msg = (f"{fid} [{sev}/confirmed] cites ONLY log/tool_output inside its own producing dir "
                   f"'{src}/' (circular evidence) — that caps confidence at 'probable'. A 'confirmed' "
                   f"reading needs an INDEPENDENT artifact: request_response / poc_script / screenshot / "
                   f"dom_capture / code_citation")
        else:
            why = "confirmed" if conf == "confirmed" else f"{sev}-severity"
            msg = (f"{fid} [{sev}/{conf or 'n/a'}] is {why} but cites no INDEPENDENT artifact "
                   f"(request_response / poc_script / screenshot / dom_capture / code_citation) — its "
                   f"evidence is only log/tool_output/analysis (circular). Add a reproducible artifact, "
                   f"or lower severity/confidence to match what the evidence proves")
        if armed:
            hard.append("independent-evidence gate (report present → a confirmed/Medium+ finding needs a "
                        f"reproducible independent artifact): {msg}")
        else:
            warns.append(msg + " [becomes a hard gate once a report exists]")
    return hard, warns


# --- Execution-PROVENANCE binding HARD gate (T1.1 — close the fabrication hole) ------------------ #
# The framework seals evidence (sha256, scripts/evidence_seal.py), de-dangles refs (evidence_ref_gate.py)
# and kills CIRCULAR evidence (the independent-evidence gate above). But NOTHING proved a DYNAMIC artifact
# (request_response / oob_callback / dom_capture) corresponds to a REAL wire execution: a fork/subagent can
# `Write` a plausible-looking request_response file — it seals clean, resolves clean, reads non-circular — yet
# was never sent. That is the fabrication the TRUST brand exists to stop. scripts/evidence_capture.py now
# stamps an execution RECEIPT (receipt_id + outcome + request fingerprint) into runtime/audit.jsonl whenever
# it mints a dynamic artifact, and the finding's evidence item carries the receipt_id. This gate binds the
# two: a confirmed OR Medium+ REPORTABLE finding resting on a dynamic artifact must carry >=1 evidence item
# whose receipt_id resolves to a real audit receipt with outcome:success. EXEMPT (explicit): white-box
# `code_citation` (never a wire artifact — such a finding has NO dynamic item, so the gate no-ops) and an
# operator-captured artifact (receipt_id == the sentinel — a human attests, no automated execution to log).
# SACRED: it routes a failing finding to NEEDS-EVIDENCE / open-proof-gap, NEVER reject-FP; warn-only until a
# report exists (legacy engagements that predate receipts are never falsely denied).
_DYNAMIC_EVIDENCE_TYPES = {"request_response", "oob_callback", "dom_capture"}
# B3a: hand-`Write`-able proof artifacts that are NOT a wire-captured dynamic type but are still the KIND of
# artifact a fabricated High/Critical accept can forge (a plausible screenshot / poc_script file seals + de-
# dangles + reads non-circular, yet the capture may never have happened). The dynamic-only T1.1 gate exempts
# them (dyn == []). For an accepted High/Critical finding they must therefore be receipt-backed OR carry the
# operator-captured sentinel, exactly like a dynamic artifact — closing the screenshot/poc_script hole.
_ATTESTABLE_EVIDENCE_TYPES = {"screenshot", "poc_script"}
_OPERATOR_RECEIPT_SENTINELS = {"operator-captured", "operator"}
_RECEIPT_SUCCESS = "success"


def _load_audit_receipts(eng: Path) -> dict:
    """{receipt_id: outcome} from runtime/audit.jsonl receipt records (any line carrying a `receipt_id`).
    Best-effort + stdlib-only: a `#`-prefixed marker / garbled line is skipped, the whole file is never
    fatal, last write wins (a re-capture updates the outcome). {} when the log is absent/unreadable."""
    out = {}
    p = eng / "runtime" / "audit.jsonl"
    if not p.is_file():
        return out
    try:
        text = p.read_text(encoding="utf-8", errors="replace")
    except Exception:  # noqa: BLE001 — a half-written custody log must never crash the gate
        return out
    for ln in text.splitlines():
        ln = ln.strip()
        if not ln or ln.startswith("#"):
            continue
        try:
            rec = json.loads(ln)
        except json.JSONDecodeError:
            continue
        if isinstance(rec, dict) and rec.get("receipt_id"):
            out[str(rec["receipt_id"])] = str(rec.get("outcome") or "unknown").strip().lower()
    return out


def _dynamic_item_backed(item: dict, receipts: dict) -> bool:
    """True iff this dynamic evidence item is backed: an explicit operator-captured sentinel (human
    attestation — no automated execution to log), or a receipt_id resolving to an outcome:success receipt."""
    rid = str(item.get("receipt_id") or "").strip()
    if not rid:
        return False
    if rid.lower() in _OPERATOR_RECEIPT_SENTINELS:
        return True
    return receipts.get(rid) == _RECEIPT_SUCCESS


def _execution_provenance_check(eng: Path, findings: list) -> tuple:
    """(hard_errors, warnings) for the execution-provenance gate (T1.1). HARD at CLOSE; a soft warning
    before (legacy-safe). Only findings that actually reach reporting (verdict accepted/blocked) and read
    confirmed OR Medium+ are in scope; a finding with no dynamic artifact is exempt by construction.

    W0.1: this gate now arms on the SAME broad `_gates_armed` signal as every sibling evidence/review gate,
    NOT the narrow `_report_present`. `_gates_armed` exists precisely because reports get skipped/crashed —
    a hunt that writes findings.json directly but never produces report/findings_consolidated.json (the
    documented close-without-report fabrication case). Arming on `_report_present` alone meant the ONE gate
    built to stop fabricated DYNAMIC artifacts was the only completeness gate that did NOT fire in that case.
    For a zero-finding engagement `_gates_armed` collapses to exactly `_report_present` (no findings → the
    findings-trigger can't fire), so the only NEW behaviour is the with-findings-but-no-report-yet, concluded-
    run case — exactly where a fabricated dynamic artifact must be caught before it is narrated as proven."""
    armed = _gates_armed(eng, findings)
    receipts = _load_audit_receipts(eng)
    hard, warns = [], []
    for f in findings:
        if not isinstance(f, dict):
            continue
        verdict, _ = _review_of(f, eng)
        if verdict not in ("accepted", "blocked"):
            continue  # not reportable → the gate doesn't apply
        conf = str(f.get("confidence", "")).lower()
        sev = str(f.get("severity", "")).lower()
        if conf != "confirmed" and sev not in _MEDIUM_PLUS_SEVERITIES:
            continue
        ev = [it for it in (f.get("evidence") or []) if isinstance(it, dict)]
        dyn = [it for it in ev if it.get("type") in _DYNAMIC_EVIDENCE_TYPES]
        if not dyn:
            # No wire-captured dynamic artifact. T1.1 exempts this (white-box code_citation / static evidence).
            # B3a: but an accepted High/Critical finding resting on a hand-`Write`-able screenshot/poc_script
            # must STILL prove the capture is real — a receipt OR the operator-captured sentinel — else a
            # fabricated High/Crit accept backed by a plausible screenshot/poc_script would pass the
            # dynamic-only gate. A finding with no such attestable item (code_citation / log / tool_output
            # only) stays EXEMPT, and Medium/Low non-dynamic findings are out of this bounded high-cost scope.
            if sev not in ("critical", "high"):
                continue
            attest = [it for it in ev if it.get("type") in _ATTESTABLE_EVIDENCE_TYPES]
            if not attest or any(_dynamic_item_backed(it, receipts) for it in attest):
                continue  # no screenshot/poc_script to attest, OR >=1 is receipt-backed/operator-captured → ok
            fid = f.get("id", "<no-id>")
            types = ", ".join(sorted({str(it.get("type")) for it in attest}))
            msg = (f"{fid} [{sev}/{conf or 'n/a'}] is an accepted High/Critical finding resting on a hand-"
                   f"writable {types} artifact with NO execution receipt and no operator-captured attestation "
                   f"— a plausible {types} file can be `Write`-n without the capture ever happening. Re-capture "
                   f"the proof through scripts/evidence_capture.py (it stamps a receipt into "
                   f"runtime/audit.jsonl), or — if a human captured it by hand — mark the item operator-"
                   f"captured (receipt_id='operator-captured'). Route the finding to NEEDS-EVIDENCE / "
                   f"open-proof-gap (never reject-FP).")
            if armed:
                hard.append("execution-provenance gate (at close → an accepted High/Critical finding resting "
                            "on a screenshot/poc_script must be receipt-backed or operator-captured): " + msg)
            else:
                warns.append(msg + " [becomes a hard gate once a report exists]")
            continue
        if any(_dynamic_item_backed(it, receipts) for it in dyn):
            continue  # >=1 dynamic item is receipt-backed (or operator-captured) → ok
        fid = f.get("id", "<no-id>")
        types = ", ".join(sorted({str(it.get("type")) for it in dyn}))
        rids = [str(it.get("receipt_id") or "").strip() for it in dyn]
        named = [r for r in rids if r and r.lower() not in _OPERATOR_RECEIPT_SENTINELS]
        if not any(rids):
            why = ("no dynamic evidence item carries a receipt_id — the artifact was not minted through "
                   "scripts/evidence_capture.py, so nothing proves it was really sent (a hand-written file "
                   "seals + resolves clean yet never hit the wire)")
        else:
            outs = sorted({receipts.get(r, "missing") for r in named}) or ["missing"]
            why = (f"its receipt_id(s) resolve to outcome {outs} in runtime/audit.jsonl, not 'success' — the "
                   "recorded wire execution did not succeed (or no receipt was stamped for it)")
        msg = (f"{fid} [{sev}/{conf or 'n/a'}] rests on a DYNAMIC artifact ({types}) with no execution "
               f"receipt proving a REAL wire send: {why}. Re-capture the proof through "
               f"scripts/evidence_capture.py (it stamps the receipt into runtime/audit.jsonl), or — if a "
               f"human captured it by hand with no automated execution — mark the item operator-captured "
               f"(receipt_id='operator-captured'). Route the finding to NEEDS-EVIDENCE / open-proof-gap "
               f"(never reject-FP).")
        # STRICT enforcement (T1.1 rollout complete). The standard tooling now MINTS dynamic proof through the
        # stamping path — scripts/rs_http.py's capture_evidence and scripts/evidence_capture.py stamp an
        # execution receipt (receipt_id + outcome:success + request fingerprint) whenever they produce a
        # request_response / oob_callback / dom_capture — so a dynamic artifact with NO resolvable success
        # receipt genuinely means the sanctioned proof path was not used: it is a CONTRADICTION (a claimed
        # receipt_id that does not resolve to success, a tampering signal) OR mere ABSENCE (no receipt_id — a
        # hand-`Write`n file, which seals + resolves clean yet never hit the wire). At CLOSE (report present,
        # OR findings + a terminal run) BOTH HARD-fail, routing the finding to NEEDS-EVIDENCE / open-proof-gap
        # (never reject-FP; never touches the recall floor; the code_citation + operator-captured exemptions
        # above still apply). Before close it stays a loud WARNING so a mid-hunt engagement is never falsely
        # denied. (Legacy on-disk engagements that predate receipts hard-fail at close — intended: the gate
        # only bites findings that reach reporting, and a new engagement captured through the sanctioned path
        # stamps the receipt.)
        if armed:
            hard.append("execution-provenance gate (at close → a confirmed/Medium+ dynamic-evidence "
                        "finding must resolve to a REAL successful wire execution; a missing receipt means "
                        f"the sanctioned proof path was not used): {msg}")
        else:
            warns.append(msg + " [becomes a hard gate once a report exists]")
    return hard, warns


# --- Evidence-score FLOOR gate (W0.2) ------------------------------------------------------------ #
# scripts/evidence_score.py computes a 0-100 evidence-sufficiency score + a mechanical band DECISION:
#   score < 55  -> KILL      ("the evidence is too thin — the finding cannot be accepted"),
#   55 <= s < 75 -> downgrade (real but under-proven),
#   score >= 75  -> pass.
# The reviewer contract (verify-base.md) treats a KILL score as a HARD FLOOR that FORBIDS an accept — the
# semantic reviewer may not accept above it. The score is computed + stored in each finding's
# `evidence_score` block, but the CLOSE gate never READ it: an `accepted` finding whose OWN recorded
# `evidence_score.decision == "kill"` (or score below the kill band) sailed straight through. This gate
# ENFORCES the recorded decision (it does NOT re-score — the reviewer stays the scoring authority; we only
# hold the floor the reviewer already recorded).
def _evidence_score_floor_check(eng: Path, findings: list) -> tuple:
    """(hard_errors, warnings) for the evidence-score FLOOR gate (W0.2 + B2). For each reportable `accepted`
    finding:
      * a recorded KILL decision / sub-kill score => HARD at close (report present OR findings + a terminal
        run), a WARNING before — the finding contradicts its own measured accept floor; AND
      * (B2) a finding that RESTS ON DYNAMIC evidence (mirror _execution_provenance_check's
        _DYNAMIC_EVIDENCE_TYPES scope) OR is Medium+ carrying NO evidence_score block at all => the measured
        accept floor was never recorded, so a sub-kill evidence level cannot be ruled out: route it to
        OPEN-PROOF-GAP (recall-safe — held as an open proof gap, never silently accepted, never dropped).
        HARD once the gates arm, a loud WARNING before. A purely-static / low finding (no dynamic artifact,
        below Medium) is NOT forced to carry a score — so a legitimately-static/low accept stays clean.
    Band constants come from scripts/evidence_score.py (single source of truth), falling back to mirrored
    constants when it cannot be imported. Stdlib-only; no network; re-implements no scoring (it only ENFORCES
    the recorded decision — the reviewer stays the scoring authority)."""
    es = _try_import_evidence_score()
    kill_band = getattr(es, "BAND_KILL", _EVIDENCE_BAND_KILL)
    kill_decision = str(getattr(es, "DECISION_KILL", _EVIDENCE_DECISION_KILL)).lower()
    armed = _gates_armed(eng, findings)
    hard, warns = [], []
    for f in findings:
        if not isinstance(f, dict):
            continue
        verdict, _ = _review_of(f, eng)
        if verdict != "accepted":
            continue  # the KILL floor forbids an ACCEPT; a blocked/rejected finding was not accepted
        fid = f.get("id", "<no-id>")
        sev = str(f.get("severity", "")).lower()
        blk = f.get("evidence_score") if isinstance(f.get("evidence_score"), dict) else None
        if not blk:
            # B2: REQUIRE a recorded evidence_score for an accepted finding in scope — one that rests on
            # dynamic evidence OR is Medium+. A missing required block => route to OPEN-PROOF-GAP (surfaced,
            # recall-safe). A purely-static / below-Medium accept is NOT forced to carry one.
            ev = [it for it in (f.get("evidence") or []) if isinstance(it, dict)]
            rests_dynamic = any(it.get("type") in _DYNAMIC_EVIDENCE_TYPES for it in ev)
            if not (rests_dynamic or sev in _MEDIUM_PLUS_SEVERITIES):
                continue  # purely-static / low accept — the measured floor is not required here
            why = ("rests on dynamic evidence" if rests_dynamic and sev not in _MEDIUM_PLUS_SEVERITIES
                   else f"is {sev or 'Medium+'} severity")
            msg = (f"{fid} [{sev or 'n/a'}] is ACCEPTED and {why} but carries NO evidence_score block — the "
                   f"measured accept/downgrade FLOOR (scripts/evidence_score.py) was never recorded, so a "
                   f"sub-kill evidence level cannot be ruled out. Record the reviewer's evidence_score "
                   f"(python scripts/evidence_score.py --file <findings> --id {fid}), or route the finding to "
                   f"open-proof-gap (recall-safe — held as an open proof gap, never silently accepted or "
                   f"dropped).")
            if armed:
                hard.append("evidence-score floor gate (at close → an accepted dynamic/Medium+ finding must "
                            f"carry a measured evidence_score, else it routes to open-proof-gap): {msg}")
            else:
                warns.append(msg + " [becomes a hard gate at close]")
            continue
        decision = str(blk.get("decision") or "").strip().lower()
        raw = blk.get("score")
        sub_kill = isinstance(raw, (int, float)) and not isinstance(raw, bool) and float(raw) < kill_band
        if decision == kill_decision or sub_kill:
            why = (f"its recorded evidence_score.decision == '{kill_decision}'"
                   if decision == kill_decision
                   else f"its recorded evidence_score.score {raw} is below the kill band (<{kill_band})")
            msg = (f"{fid} [{sev or 'n/a'}] is ACCEPTED yet {why} — a KILL score is a HARD FLOOR: the "
                   f"evidence is too thin to accept (scripts/evidence_score.py). Re-capture decisive proof to "
                   f"clear the floor, or DOWNGRADE / route the finding to open-proof-gap (recall-safe) — it "
                   f"cannot ship as an accepted finding.")
            if armed:
                hard.append(msg)
            else:
                warns.append(msg + " [becomes a hard gate at close]")
    return hard, warns


# --- Cross-model second-verification HARD gate (R3) --------------------------------------------- #
# Every `*-verify` agent runs `model: inherit` (the executor's model), so a shared-model hallucination
# can pass BOTH the executor and its reviewer. The model-pinned `adversarial-verify` agent re-runs the
# base checks on a DIFFERENT model and records a `secondary_review`. This gate requires that second
# verdict for the high-cost-to-be-wrong findings — an `accepted` finding with severity high/critical, or
# ANY composite/chain finding — and no others (bounded so cost stays controlled). Such a finding carrying
# only ONE model's verdict ⇒ WARN pre-report, HARD once a report exists (same escalation shape).
_SECONDARY_REQUIRED_SEVERITIES = {"critical", "high"}


def _secondary_verdict_present(eng: Path, f: dict) -> bool:
    """True iff a cross-model second verdict exists for this finding — inline `secondary_review{}` with a
    verdict+reviewer, or a sidecar `reviews/<id>.secondary.verdict.json` (root or per-skill)."""
    sr = f.get("secondary_review")
    if isinstance(sr, dict) and sr.get("verdict") and sr.get("reviewer"):
        return True
    fid = f.get("id")
    if not fid:
        return False
    cands = [eng / "reviews" / f"{fid}.secondary.verdict.json"] + \
        sorted(eng.glob(f"*/reviews/{fid}.secondary.verdict.json"))
    for vp in cands:
        if vp.is_file():
            try:
                vd = json.loads(vp.read_text(encoding="utf-8")) or {}
            except Exception:  # noqa: BLE001
                continue
            if vd.get("verdict") and vd.get("reviewer"):
                return True
    return False


def _secondary_review_check(eng: Path, findings: list) -> tuple:
    """(hard_errors, warnings) for the cross-model second-verification gate (R3)."""
    armed = _gates_armed(eng, findings)
    hard, warns = [], []
    for f in findings:
        if not isinstance(f, dict):
            continue
        is_chain = bool(f.get("composite") or f.get("_composite"))
        verdict, _ = _review_of(f, eng)
        sev = str(f.get("severity", "")).lower()
        in_scope = is_chain or (verdict == "accepted" and sev in _SECONDARY_REQUIRED_SEVERITIES)
        if not in_scope or _secondary_verdict_present(eng, f):
            continue
        fid = f.get("id", "<no-id>")
        what = "composite/chain finding" if is_chain else f"accepted {sev}-severity finding"
        msg = (f"{fid} ({what}) carries only one model's verdict — no cross-model secondary_review. Run "
               f"the model-pinned adversarial-verify reviewer and record its verdict in secondary_review "
               f"(or reviews/{fid}.secondary.verdict.json)")
        if armed:
            hard.append("secondary-review gate (report present → a High/Critical accepted finding or any "
                        f"chain needs a cross-model second verdict): {msg}")
        else:
            warns.append(msg + " [becomes a hard gate once a report exists]")
    return hard, warns


# --- Cross-model EXHAUSTION-ADVERSARY HARD gate (disprove "engagement complete") ----------------- #
# The mechanical gate proves only "no failure the gate knows how to detect"; the per-class `*-verify`
# reviewers and the recall audit face PRECISION + the recall rules they HAVE. NONE of them disproves the
# top-level claim that the engagement is COMPLETE / the class is EXHAUSTED — and a same-model "are we done?"
# check is worthless (the model that decided it was done will agree with itself). The model-pinned,
# cross-model `exhaustion-adversary` agent (a DIFFERENT model than the executor + its same-model `*-verify`
# reviewer, fresh context, default stance "there IS a gap") hunts the gaps the deterministic gates can't
# see — a category attempted/done with no depth substance, a surface marked tested with no evidence
# artifact, a `blocked` mark never re-driven, a signalled surface shallow-cleared, a feeder finding never
# chained — and writes runtime/exhaustion_review.json with a no_gaps_found / found_gaps verdict. Once the
# gates arm this REQUIRES that artifact, a no_gaps_found verdict, AND every gap it ever raised closed — else
# the engagement is NOT report-ready. Un-routable, exactly like the secondary-review gate: there is NO
# operator-accept hatch — only the cross-model adversary's OWN no_gaps_found concession passes it.
_EXHAUSTION_GAP_CLOSED = {"closed", "resolved", "redriven", "re-driven"}


def _load_exhaustion_review(eng: Path):
    """Parse runtime/exhaustion_review.json (the cross-model adversary's verdict), or None when
    absent/invalid. Fail-safe: a half-written verdict returns None (→ the gate treats it as missing, which
    HARD-fails once armed — a report must never ship over an unreadable exhaustion review)."""
    p = eng / "runtime" / "exhaustion_review.json"
    if not p.is_file():
        return None
    try:
        d = json.loads(p.read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001 — a half-written verdict must never crash the gate
        return None
    return d if isinstance(d, dict) else None


def _exhaustion_open_gaps(review: dict) -> list:
    """Human-readable descriptions of the exhaustion gaps still OPEN — status not in the closed set (a bare
    gap with no status is OPEN; only a named-blocker close/resolve/redrive accounts for one). [] when every
    raised gap is accounted for."""
    out = []
    for g in (review.get("gaps") or []):
        if not isinstance(g, dict):
            continue
        status = str(g.get("status") or "open").strip().lower()
        if status in _EXHAUSTION_GAP_CLOSED:
            continue
        where = g.get("category") or g.get("host") or "?"
        what = str(g.get("gap") or g.get("type") or "unspecified gap").strip()
        rem = str(g.get("remediation") or "").strip()
        out.append(f"{where}: {what}" + (f" -> {rem}" if rem else ""))
    return out


def _exhaustion_review_check(eng: Path, findings: list) -> tuple:
    """(hard_errors, warnings) for the cross-model exhaustion-adversary gate. HARD once the gates arm: a
    report must not ship unless runtime/exhaustion_review.json is present with verdict=no_gaps_found AND no
    still-open gap (the cross-model adversary could not disprove 'engagement complete'). A missing/unreadable
    artifact, a found_gaps verdict, or any open gap FAILS; before the gates arm it is a warning only.
    Un-routable — there is NO operator-accept hatch (mirrors _secondary_review_check): only the adversary's
    own no_gaps_found verdict passes it."""
    armed = _gates_armed(eng, findings)
    review = _load_exhaustion_review(eng)
    hint = ("run the model-pinned cross-model `exhaustion-adversary` agent (it writes "
            "runtime/exhaustion_review.json); only a no_gaps_found verdict with every gap closed is "
            "report-ready")

    def _wrap(msg):
        if armed:
            return (["exhaustion-adversary gate (report present → the cross-model adversary must be unable "
                     f"to disprove 'engagement complete'): {msg}"], [])
        return ([], [msg + " [becomes a hard gate once a report exists]"])

    if review is None:
        return _wrap("no cross-model exhaustion review — the 'engagement complete / class exhausted' claim "
                     f"was never independently disproved on a different model. {hint}")
    verdict = str(review.get("verdict") or "").strip().lower()
    open_gaps = _exhaustion_open_gaps(review)
    if verdict == "no_gaps_found" and not open_gaps:
        return ([], [])
    if verdict != "no_gaps_found":
        shown = ("; ".join(open_gaps[:6]) + (" …" if len(open_gaps) > 6 else "")) if open_gaps \
            else "no open gaps listed"
        return _wrap(f"exhaustion review verdict is {verdict or 'missing'!r} (not 'no_gaps_found') — the "
                     f"adversary found the engagement NOT exhausted ({shown}). Re-drive those gaps, then "
                     "re-run the adversary until it returns no_gaps_found.")
    # verdict says no_gaps_found but gaps remain open — an inconsistent verdict (a prior found_gap not closed)
    shown = "; ".join(open_gaps[:6]) + (" …" if len(open_gaps) > 6 else "")
    return _wrap(f"exhaustion review claims 'no_gaps_found' but {len(open_gaps)} gap(s) are still OPEN "
                 f"({shown}) — re-drive each gap (or record a named blocker) before report.")


def _exhaustion_review_hard_errors(eng: Path, findings: list) -> list:
    """HARD exhaustion-adversary gate (named entry point; mirrors _secondary_review_check's hard half):
    the open-exhaustion-gap / missing-verdict conditions a report must not ship over. [] until the gates
    arm."""
    return _exhaustion_review_check(eng, findings)[0]


# --- Cross-model DIVERSITY-VISIBILITY check (roadmap L-H): MEASURE what the `model:` pin ASSERTS ----- #
# The exhaustion-adversary gate above REQUIRES the cross-model verdict artifact, but it can only check the
# artifact EXISTS with verdict=no_gaps_found — never which model actually PRODUCED it. The framework ASSERTS
# cross-model diversity via a frontmatter `model:` pin (the adversary is pinned to a DIFFERENT model than the
# executors + their `*-verify` reviewers), but the ACTUALLY DISPATCHED model is otherwise recorded nowhere, so
# when a safeguard terminates every subagent of one model and they all silently fall back to the SAME model,
# cross-model collapses to same-model and this gate still passes. runtime/model_ledger.json records the model
# each agent ACTUALLY ran on; this check MEASURES whether the adversary/reviewers genuinely ran on a different
# model family than the executors, and surfaces "diversity unavailable" as a VISIBLE WARNING + a recorded
# deliverable fact. It is a WARNING, NOT a hard fail: a safeguard-blocked alternate model is a documented
# limitation, not a defect — the point is to surface it, never a silent same-model pass. It does NOT touch the
# exhaustion hard-gate (no_gaps_found stays the pass condition).
def _model_diversity_check(eng: Path, findings: list) -> tuple:
    """(warnings, summary) for the cross-model diversity-visibility check. NEVER returns a hard error.

    Once the gates arm (a report exists / the run is terminal) it WARNS — never fails — when:
      * runtime/model_ledger.json is ABSENT while a report exists (the actual dispatched model was never
        recorded, so diversity could not be MEASURED — it may have silently collapsed to same-model); or
      * the model ledger shows the exhaustion-adversary ran on the SAME model family as the executors (the
        same-model collapse) — a documented limitation, surfaced, not a silent pass; AND
      * (a stronger warning, independent of the above) the exhaustion_review's self-reported `model` field
        DISAGREES with the adversary's family in the model ledger — the asserted cross-model claim ≠ what ran.

    Before the gates arm the check is silent (a non-report engagement is unaffected). `summary` is the recorded
    deliverable fact (the diversity assessment + whether a warning fired), surfaced in the JSON + a summary
    line regardless of arming."""
    ml = _try_import_model_ledger()
    if not ml:
        return [], {"available": None, "warned": False,
                    "reason": "scripts/model_ledger.py not importable — cross-model diversity not measured"}
    try:
        assessment = ml.diversity_assessment(eng)
    except Exception:  # noqa: BLE001 — a diversity read must never crash the completion gate
        return [], {"available": None, "warned": False,
                    "reason": "model ledger unreadable — cross-model diversity not measured"}

    summary = dict(assessment)
    summary["available"] = assessment.get("cross_model_available")
    summary["warned"] = False
    summary["self_report_mismatch"] = False

    armed = _gates_armed(eng, findings)
    if not armed:
        # Mid-hunt: diversity is legitimately not yet decided — stay silent (a non-report engagement is
        # unaffected). Still surface the assessment as a recorded fact.
        return [], summary

    warnings = []
    ledger_present = (eng / "runtime" / "model_ledger.json").is_file()
    if not ledger_present:
        warnings.append(
            "cross-model diversity (model-ledger): no runtime/model_ledger.json while a report exists — the "
            "ACTUAL dispatched model per agent was never recorded, so the `model:` pin's cross-model diversity "
            "could NOT be MEASURED (it may have silently collapsed to same-model, e.g. a safeguard terminating "
            "one model's subagents). Record each dispatch with scripts/model_ledger.py so this is a measured "
            "fact, not an assertion. [warning — a documented limitation, never a hard fail]")
        summary["warned"] = True
    elif not assessment.get("cross_model_available"):
        warnings.append(
            "cross-model diversity (model-ledger): UNAVAILABLE — " + str(assessment.get("reason"))
            + ". Surfaced as a recorded deliverable fact, NOT a silent same-model pass. [warning — a documented "
            "limitation, never a hard fail: the exhaustion gate's no_gaps_found pass condition is unchanged]")
        summary["warned"] = True

    # Stronger cross-check: the exhaustion_review SELF-REPORTS a `model` free-text field. If it disagrees with
    # what the ledger recorded the adversary actually ran on, the asserted cross-model claim ≠ measured reality.
    review = _load_exhaustion_review(eng)
    if review is not None and ledger_present:
        self_fam = ml.model_family(review.get("model"))
        adv_fam = assessment.get("adversary_model")
        if self_fam and adv_fam and self_fam != adv_fam:
            warnings.append(
                f"cross-model diversity (model-ledger): exhaustion_review.json SELF-REPORTS model family "
                f"'{self_fam}' but runtime/model_ledger.json recorded the adversary actually dispatched on "
                f"'{adv_fam}' — the self-reported cross-model claim DISAGREES with what ran (asserted ≠ "
                f"measured). Trust the ledger (the measured fact) and record the real adversary model. "
                f"[warning — never a hard fail]")
            summary["self_report_mismatch"] = True
            summary["warned"] = True

    # Routing-$ observability (Wave-2 measurement activation): MEASURE the realized reviewer-model split vs the
    # `reviewers -> sonnet` tiering. That findings-per-$ saving only LANDS if the reviewers ACTUALLY ran on the
    # cheaper pinned family — the one captured ledger showed all-opus, so the saving never materialized. Record
    # the split as a deliverable fact and WARN when a reviewer ran on the executor-convention family (opus)
    # despite the pin (the saving lost), or when no reviewer dispatch was recorded at all (can't be measured).
    try:
        split = ml.reviewer_split(eng)
    except Exception:  # noqa: BLE001 — a routing-$ read must never crash the completion gate
        split = None
    if isinstance(split, dict):
        summary["reviewer_split"] = split
        # The "couldn't measure the reviewer split" case (ledger present, no reviewer dispatch recorded) is
        # surfaced as a recorded fact + the routing-$ summary line ("not measured") — NOT a top-level warning,
        # so a genuine cross-model engagement that simply hasn't recorded reviewers stays un-warned. The
        # LEDGER-ABSENT case is already a hard warning above. Only the real cost REGRESSION warns here.
        if split.get("measured") and split.get("ran_opus_despite_pin"):
            warnings.append(
                f"routing-$ observability (model-ledger): {split.get('off_pin')} of {split.get('total')} "
                f"reviewer dispatch(es) ran OFF the '{split.get('pin')}' pin (realized split "
                f"{split.get('by_family')}) — a reviewer ran on the executor-convention family "
                f"'{getattr(ml, 'EXECUTOR_CONVENTION_FAMILY', 'opus')}' despite the `reviewers -> "
                f"{split.get('pin')}` tiering, so the findings-per-$ saving did NOT materialize (the "
                f"all-opus-fallback regression). Surfaced as a measured fact. [warning — never a hard fail]")
            summary["warned"] = True
    return warnings, summary


# --- B1: cross-model REVIEWER-diversity HARD block for accepted High/Critical/composite --------------- #
# _model_diversity_check (above) MEASURES + WARNS about cross-model diversity as a deliverable FACT, but it
# NEVER blocks — so a High/Critical/composite finding could ship even when its verification silently collapsed
# to the SAME model family as the executor (a safeguard fallback forced the sonnet-pinned primary reviewer onto
# opus too), or when the reviewer axis was never recorded so the collapse CANNOT be ruled out.
#
# The designed cross-model guarantee for a high-cost finding (reviewer-model-tiering.md) is that the PRIMARY
# `*-verify` reviewer (sonnet) ran a DIFFERENT family than the executor (opus) — NOT that the second reviewer
# did: `adversarial-verify` is pinned opus = the SAME family as the executor, BY DESIGN, and the two REVIEW
# layers (sonnet primary vs opus adversarial) are cross-model to EACH OTHER. So this block keys on the REVIEWER
# axis (model_ledger.reviewer_cross_model — the `reviewer` + `secondary-review` populations vs the executors),
# NOT diversity_assessment's broader cross_model_available (which also passes on an adversary-only diverse
# case). It must therefore stay GREEN in the normal sonnet-primary-vs-opus-executor state (>=1 reviewer family
# != the executor family), and bite only a genuine collapse OR an unmeasurable (absent/unpopulated) reviewer
# axis. SACRED / recall-first: on block it routes the finding to NEEDS-EVIDENCE (bounce for a cross-model
# re-review / flag to open-proof-gap), NEVER a drop, NEVER reject-FP, and NEVER touches the recall floor;
# Medium/Low stay warn-only (surfaced by _model_diversity_check's engagement-level warning). WARN before close,
# HARD once the gates arm. Bounded to the high-cost-to-be-wrong set (mirrors _secondary_review_check): an
# accepted High/Critical finding, or ANY composite/chain finding.
def _reviewer_cross_model_check(eng: Path, findings: list) -> tuple:
    """(hard_errors, warnings) for the B1 cross-model reviewer-diversity block. In scope: an accepted
    High/Critical finding, or ANY composite/chain finding. Such a finding BLOCKS when model_ledger shows no
    reviewer family different from the executor family (a genuine collapse), OR the reviewer axis is
    absent/unpopulated so cross-model-vs-executor cannot be ruled out (not measurable). GREEN when a reviewer
    ran on a family != the executor family (the designed state). No-op ([],[]) when nothing is in scope, or
    when model_ledger.py isn't importable (fail-open — the diversity deliverable fact already reports 'not
    measured', and this must never crash the completion gate)."""
    ml = _try_import_model_ledger()
    if not ml or not hasattr(ml, "reviewer_cross_model"):
        return [], []
    in_scope = []
    for f in findings:
        if not isinstance(f, dict):
            continue
        is_chain = bool(f.get("composite") or f.get("_composite"))
        verdict, _ = _review_of(f, eng)
        sev = str(f.get("severity", "")).lower()
        if is_chain or (verdict == "accepted" and sev in _SECONDARY_REQUIRED_SEVERITIES):
            in_scope.append(f)
    if not in_scope:
        return [], []  # no High/Crit accept, no composite → the block has nothing to guard
    try:
        info = ml.reviewer_cross_model(eng)
    except Exception:  # noqa: BLE001 — a diversity read must never crash the completion gate
        return [], []
    if info.get("reviewer_diverse"):
        return [], []  # a cross-model reviewer vs the executor is proven → the designed-correct state, GREEN
    armed = _gates_armed(eng, findings)
    reason = str(info.get("reason") or "")
    hard, warns = [], []
    for f in in_scope:
        fid = f.get("id", "<no-id>")
        is_chain = bool(f.get("composite") or f.get("_composite"))
        what = ("composite/chain finding" if is_chain
                else f"accepted {str(f.get('severity', '')).lower()}-severity finding")
        msg = (f"{fid} ({what}) cannot be shown to have a CROSS-MODEL reviewer vs the executor: {reason}. The "
               f"High/Critical guarantee is that the PRIMARY *-verify reviewer ran a DIFFERENT family than the "
               f"executor (sonnet-primary vs opus-executor) — re-review this finding on a reviewer of a "
               f"different family and record the dispatch (scripts/model_ledger.py record --role reviewer "
               f"--model <family>), and hold the finding at NEEDS-EVIDENCE / open-proof-gap until that "
               f"cross-model re-review lands (recall-safe — the finding is bounced for re-review, never "
               f"dropped).")
        if armed:
            hard.append("cross-model reviewer-diversity gate (report present → an accepted High/Critical or any "
                        f"composite finding needs a reviewer of a different family than the executor): {msg}")
        else:
            warns.append(msg + " [becomes a hard gate once a report exists]")
    return hard, warns


# --- B1v: NON-ANCHOR vendor cross-VENDOR verification block (multi-provider P3) --------------------- #
# ADDITIVE sibling to _reviewer_cross_model_check above. That block enforces the DEFAULT family-based
# guarantee (sonnet-primary vs opus-executor — a different FAMILY, SAME vendor "anthropic"). This block adds
# an ORTHOGONAL axis, the VENDOR axis, which fires ONLY when a NON-ANCHOR vendor is in play. Family-diversity
# (opus vs sonnet) is the default guarantee; vendor-diversity (anthropic vs deepseek) is the NEW axis used only
# for non-anchor cases. The two blocks never overlap: the default all-Claude engagement has a non-anchor-empty
# executor set, so THIS block is a pure no-op there and the family block alone governs it.
#
# WHY. A third-party executor (deepseek / openrouter / another non-anchor vendor) is LESS aligned with the
# framework's safeguards than the anchor (anthropic). When such an executor produced a High/Critical/composite
# finding, verifying it with a second reviewer of the SAME vendor re-confirms that vendor's own blind spots —
# a less-aligned executor checked only by itself. The multi-provider trust layer requires the second review /
# adversary for a non-anchor executor to be a DIFFERENT vendor (ideally the anchor).
#
# THE INVARIANT (multiprovider spec §1 — the single most important property). When the executor vendor IS the
# anchor "anthropic" (the DEFAULT all-Claude engagement: opus executor, sonnet reviewer, opus adversary — all
# vendor "anthropic") this check is a PURE NO-OP: no non-anchor vendor is in play, so it returns no errors and
# no warnings and behaves byte-identically to before this block existed. A ledger that is absent, unreadable,
# records only anthropic executors, or a model_ledger without vendor_diversity_assessment is likewise a NO-OP.
# Only a genuinely RECORDED non-anchor executor vendor arms this block — so the full existing test suite (which
# encodes the default path) stays green, proving the no-op.
#
# ESCALATION mirrors the siblings (_secondary_review_check / _reviewer_cross_model_check) and is bounded to the
# same high-cost-to-be-wrong set (an accepted High/Critical finding, or ANY composite/chain): a same-vendor
# verification for a non-anchor executor WARNS before the gates arm and is HARD once armed; routing (recall-
# safe) to NEEDS-EVIDENCE / open-proof-gap, never a drop. An UN-MEASURABLE reviewer/adversary vendor while a
# non-anchor executor IS recorded is a WARNING only (never a hard fail — a documented limitation). Guarded
# exactly like its sibling: path-import model_ledger, tolerate absence / a missing vendor_diversity_assessment
# (-> no-op), never crash.
def _vendor_cross_check(eng: Path, findings: list) -> tuple:
    """(hard_errors, warnings) for the non-anchor-vendor cross-vendor verification block (multi-provider P3).

    NO-OP ([],[]) — byte-identical to pre-existing behaviour — in every anthropic-executor (DEFAULT) case: an
    anthropic executor, an absent/unreadable ledger, a ledger with no non-anchor executor, or a model_ledger
    without vendor_diversity_assessment. Fires ONLY when a NON-ANCHOR executor vendor is RECORDED in the ledger
    AND a High/Critical/composite finding is in scope:
      * a reviewer/adversary ran on a DIFFERENT vendor than the (non-anchor) executor -> GREEN ([],[]);
      * every recorded reviewer/adversary vendor equals the non-anchor executor vendor -> same-vendor
        verification -> HARD once armed / WARN before (cross-vendor verification is required);
      * no reviewer/adversary vendor recorded (un-measurable) while the non-anchor executor IS recorded ->
        WARN only (never hard)."""
    ml = _try_import_model_ledger()
    if not ml or not hasattr(ml, "vendor_diversity_assessment"):
        return [], []  # vendor axis unavailable -> no-op (the anthropic default path is never affected)
    # In scope: an accepted High/Critical finding, or ANY composite/chain (mirrors the siblings).
    in_scope = []
    for f in findings:
        if not isinstance(f, dict):
            continue
        is_chain = bool(f.get("composite") or f.get("_composite"))
        verdict, _ = _review_of(f, eng)
        sev = str(f.get("severity", "")).lower()
        if is_chain or (verdict == "accepted" and sev in _SECONDARY_REQUIRED_SEVERITIES):
            in_scope.append(f)
    if not in_scope:
        return [], []  # nothing high-cost to guard
    try:
        va = ml.vendor_diversity_assessment(eng)
    except Exception:  # noqa: BLE001 — a vendor read must never crash the completion gate
        return [], []
    if not isinstance(va, dict):
        return [], []
    anchor = getattr(ml, "ANCHOR_VENDOR", "anthropic")
    exec_vendors = {v for v in (va.get("executor_vendors") or []) if v}
    non_anchor_execs = sorted(v for v in exec_vendors if v != anchor)
    if not non_anchor_execs:
        # THE INVARIANT: an anchor-only (default) executor set, or an empty/unmeasured ledger -> PURE NO-OP.
        return [], []
    # A non-anchor executor IS in play — the vendor block is armed.
    verif_vendors = {v for v in (va.get("reviewer_vendors") or []) if v}
    adv = va.get("adversary_vendor")
    if adv:
        verif_vendors.add(adv)
    if verif_vendors - exec_vendors:
        # A reviewer/adversary ran on a DIFFERENT vendor than the non-anchor executor (ideally the anchor) ->
        # cross-vendor verification is satisfied at engagement altitude -> GREEN, EXCEPT (P2) a per-finding
        # audit can still show THIS High/Critical finding's own reviewer ran on the same non-anchor vendor
        # (another finding's cross-vendor reviewer must not launder it). A model_ledger without the new helper
        # keeps the legacy engagement-level behaviour unchanged.
        audit_fn = getattr(ml, "finding_reviewer_vendor_audit", None)
        if not callable(audit_fn):
            return [], []
        armed = _gates_armed(eng, findings)
        hard, warns = [], []
        for f in in_scope:
            fid = f.get("id", "<no-id>")
            f_verdict, f_reviewer = _review_of(f, eng)
            sr = f.get("secondary_review") if isinstance(f.get("secondary_review"), dict) else {}
            sec_reviewer = str(sr.get("reviewer") or "")
            if not sec_reviewer:
                for vp in [eng / "reviews" / f"{fid}.secondary.verdict.json"] + \
                        sorted(eng.glob(f"*/reviews/{fid}.secondary.verdict.json")):
                    if vp.is_file():
                        try:
                            sec_reviewer = str((json.loads(vp.read_text(encoding="utf-8")) or {})
                                               .get("reviewer") or "")
                        except Exception:  # noqa: BLE001
                            sec_reviewer = ""
                        break
            cat = str(f.get("_rs_source_skill") or "")
            if not cat and f_reviewer.endswith("-verify"):
                cat = f_reviewer[:-len("-verify")]
            try:
                audit = audit_fn(eng, reviewer=str(f_reviewer or ""), secondary_reviewer=sec_reviewer,
                                 category=cat or None, finding_id=fid)
            except Exception:  # noqa: BLE001
                audit = {}
            if not isinstance(audit, dict) or not audit.get("applicable"):
                continue
            if not (audit.get("same_vendor") or audit.get("unmeasured")):
                continue
            is_chain = bool(f.get("composite") or f.get("_composite"))
            what = ("composite/chain finding" if is_chain
                    else f"accepted {str(f.get('severity', '')).lower()}-severity finding")
            if audit.get("same_vendor"):
                msg = (f"{fid} ({what}): PER-FINDING same-vendor verification - {audit.get('reason')}. "
                       f"Another finding's cross-vendor reviewer does not verify THIS finding; re-review it on "
                       f"a reviewer of a different vendor (ideally the anchor '{anchor}') and record the "
                       f"dispatch (scripts/model_ledger.py record --role reviewer --category {cat or '<class>'} "
                       f"--model <anchor-model> --agent-id {f_reviewer or '<class>-verify'}); hold the finding "
                       f"at NEEDS-EVIDENCE / open-proof-gap until that cross-vendor re-review lands (recall-"
                       f"safe - bounced for re-review, never dropped).")
                if armed:
                    hard.append("per-finding cross-vendor gate (report present -> a High/Critical or composite "
                                "finding's OWN reviewer must be of a different vendor than its non-anchor "
                                f"executor): {msg}")
                else:
                    warns.append(msg + " [becomes a hard gate once a report exists]")
            else:
                warn = (f"{fid} ({what}): {audit.get('reason')}. Record the reviewer model identity "
                        f"(scripts/model_ledger.py record --role reviewer --model <model> "
                        f"--agent-id {f_reviewer or '<class>-verify'}) so cross-vendor verification for this "
                        f"finding is a measured fact. [warning - recall-safe, never a hard fail]")
                warns.append(warn)
        return hard, warns
    armed = _gates_armed(eng, findings)
    exec_desc = ", ".join(non_anchor_execs)
    hard, warns = [], []
    if not verif_vendors:
        # Un-measurable: a non-anchor executor is recorded but NO reviewer/adversary vendor is. WARN only —
        # recall-safe, never a hard fail (and the anchor default never reaches here: non_anchor_execs is empty).
        for f in in_scope:
            fid = f.get("id", "<no-id>")
            warns.append(
                f"{fid}: executor ran on a NON-ANCHOR vendor ({exec_desc}) but no reviewer/adversary vendor is "
                f"recorded in runtime/model_ledger.json — cross-vendor verification (a reviewer of a DIFFERENT "
                f"vendor, ideally the anchor '{anchor}') could NOT be measured. Record the reviewer/adversary "
                f"dispatch (scripts/model_ledger.py record --role secondary-review --model <anchor-model>) so a "
                f"non-anchor executor's verification vendor is a measured fact. [warning — recall-safe, never a "
                f"hard fail]")
        return hard, warns
    # Same-vendor verification: every recorded reviewer/adversary ran on the SAME (non-anchor) vendor as the
    # executor — a less-aligned third-party executor verified only by its own vendor.
    for f in in_scope:
        fid = f.get("id", "<no-id>")
        is_chain = bool(f.get("composite") or f.get("_composite"))
        what = ("composite/chain finding" if is_chain
                else f"accepted {str(f.get('severity', '')).lower()}-severity finding")
        msg = (f"{fid} ({what}): a less-aligned third-party executor was verified by a same-vendor second "
               f"reviewer — cross-vendor verification is required for a non-anchor executor. The executor ran "
               f"on a NON-ANCHOR vendor ({exec_desc}) and every recorded reviewer/adversary ran on the SAME "
               f"vendor ({sorted(verif_vendors)}). Re-review this finding on a reviewer/adversary of a "
               f"DIFFERENT vendor (ideally the anchor '{anchor}') and record the dispatch "
               f"(scripts/model_ledger.py record --role secondary-review --model <anchor-model>); hold the "
               f"finding at NEEDS-EVIDENCE / open-proof-gap until that cross-vendor re-review lands (recall-"
               f"safe — bounced for re-review, never dropped).")
        if armed:
            hard.append("cross-vendor verification gate (report present → a High/Critical or composite finding "
                        f"from a NON-ANCHOR executor needs a reviewer of a different vendor): {msg}")
        else:
            warns.append(msg + " [becomes a hard gate once a report exists]")
    return hard, warns


# --- Deliverable-consistency HARD gate (R4): attestation bound to measured recall ---------------- #
# A report/attestation must not NARRATE a clean/hardened posture while the measured signals contradict it:
# the recall reviewer flagged unadjudicated gaps (reviews/recall_audit.verdict.json), or the run itself was
# degraded/failed (runtime/diagnostics.json outcome ∈ {degraded-empty, failed}). This is the shopware-style
# failure — "held the line / hardened" narrated over an incomplete/degraded audit. HARD once a report
# exists; silent before. The machine-filled "Assurance & Coverage" clause (skills/engagement-docs) is the
# fix that keeps the deliverable honest; this gate is its enforcement.
_CLEAN_POSTURE_RE = re.compile(
    r"(hardened|held the line|clean bill of health"
    r"|no\s+(?:confirmed\s+|exploitable\s+|material\s+|significant\s+|critical\s+|high[-\s]severity\s+)*"
    r"(?:vulnerabilit(?:y|ies)|findings?|issues?|weakness(?:es)?)\b"
    r"|(?:strong|robust|solid|good|secure)\s+(?:security\s+)?posture)",
    re.IGNORECASE)
# A recall-gap verdict that means the gap is ACCOUNTED FOR (a clean/adjudicated close or a carried caveat).
# Anything else (missing verdict, a real-miss marker, escalate/open/pending) is UNADJUDICATED.
_RECALL_ADJUDICATED = {"justified-clear", "justified", "justified-clean", "clean", "blocked",
                       "open-proof-gap", "accepted", "resolved", "closed", "re-hunted", "rehunted"}


def _recall_verdict_unadjudicated(eng: Path) -> list:
    """Human-readable descriptions of recall gaps in reviews/recall_audit.verdict.json that remain
    UNADJUDICATED (no verdict, or a real-miss/open marker not in the adjudicated set). [] when the file is
    absent/unreadable or every gap is accounted for."""
    p = eng / "reviews" / "recall_audit.verdict.json"
    if not p.is_file():
        return []
    try:
        d = json.loads(p.read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001
        return []
    if not isinstance(d, dict):
        return []
    out = []
    for g in (d.get("gaps") or []):
        if not isinstance(g, dict):
            continue
        v = str(g.get("verdict") or "").strip().lower()
        if v in _RECALL_ADJUDICATED:
            continue
        cat = g.get("category") or "?"
        typ = g.get("type") or "?"
        out.append(f"{cat} [{typ}]: verdict={v or 'none'}")
    # a gaps-less verdict file that still records real_misses is itself an unadjudicated signal
    if not d.get("gaps"):
        rm = d.get("real_misses")
        n = len(rm) if isinstance(rm, list) else (rm if isinstance(rm, int) else 0)
        if n:
            out.append(f"{n} recorded real_miss(es) with no per-gap adjudication")
    return out


def _deliverable_doc_paths(eng: Path) -> list:
    """The engagement's human deliverables that could assert a posture — report.md / attestation.md /
    summary.md at the engagement root and one level down (the reporting + engagement-docs OUT dirs)."""
    paths = []
    for name in ("report.md", "attestation.md", "summary.md"):
        paths.append(eng / name)
        paths.extend(sorted(eng.glob(f"*/{name}")))
    seen, out = set(), []
    for p in paths:
        key = str(p.resolve())
        if key not in seen:
            seen.add(key)
            out.append(p)
    return out


def _deliverable_consistency_errors(eng: Path, findings: list) -> list:
    """HARD deliverable-consistency gate (R4) — active once the gates arm. [] until then."""
    if not _gates_armed(eng, findings):
        return []
    contradictions = []
    run = _latest_run(_load_diagnostics(eng))
    if isinstance(run, dict) and run.get("outcome") in ("degraded-empty", "failed"):
        reason = str(run.get("degraded_reason") or "").strip()
        contradictions.append(f"runtime/diagnostics.json latest run outcome is '{run['outcome']}'"
                              + (f" ({reason})" if reason else ""))
    unadj = _recall_verdict_unadjudicated(eng)
    if unadj:
        shown = "; ".join(unadj[:4]) + (" …" if len(unadj) > 4 else "")
        contradictions.append(f"{len(unadj)} unadjudicated recall gap(s) in "
                              f"reviews/recall_audit.verdict.json ({shown})")
    if not contradictions:
        return []
    errs = []
    for p in _deliverable_doc_paths(eng):
        if not p.is_file():
            continue
        try:
            txt = p.read_text(encoding="utf-8", errors="replace")
        except Exception:  # noqa: BLE001
            continue
        m = _CLEAN_POSTURE_RE.search(txt)
        if not m:
            continue
        rel = p.relative_to(eng)
        errs.append("deliverable-consistency gate (report present → a clean/hardened posture claim must "
                    f"match measured recall + run health): {rel} asserts a clean/hardened posture "
                    f"(\"{m.group(0).strip()}\") while {'; '.join(contradictions)} — correct the "
                    "machine-filled 'Assurance & Coverage' clause (coverage_ledger + recall_audit verdict "
                    "+ diagnostics) so the deliverable states the real coverage, or close/adjudicate the "
                    "gaps (reviews/recall_audit.verdict.json) / record the run outcome first")
    return errs


# --- OBJECTIVES / acceptance-criteria AXIS HARD gate (T2.1) — orthogonal to class-coverage ------------- #
# redstrike gates vuln-CLASS coverage (coverage_ledger) + hunts false negatives (recall-audit), but scope.yaml
# can also declare the client's STATED questions ("is customer PII reachable?", "can an unauth user take over
# an account?") as `objectives:`. An engagement can run every class, clear coverage, and still never answer
# one — the gap no class-coverage gate can see. This gate asserts each declared objective is ANSWERED: EITHER
# a mapped ACCEPTED (reportable) finding (a finding `objective_ref`, or the objective's `maps_to` matching an
# accepted finding's id/class/category) OR a reviewer-recorded RECEIPT-BACKED answer in
# reviews/objective_answers.json (the honest NEGATIVE close, "proved NOT reachable"). An unanswered objective
# is an OPEN-PROOF-GAP: warn while hunting, HARD once the gates arm (the recall-audit / independent-evidence
# escalation shape). Reuses the recall_audit engine (objective_resolved_by_findings / objective_gaps), exactly
# as _recon_depth_errors reuses recall_audit.recon_depth_gaps, so the HARD gate and the recall altitude stay
# ONE implementation.
#
# SACRED: objectives are ADDITIVE ASSERTS ONLY — this gate can only ADD an open-proof-gap; it NEVER narrows
# the hunt, skips a class, or lowers the deterministic recall floor. No `objectives` block => ([], []),
# byte-identical to before (an engagement with no objectives is completely unaffected).
def _scope_objectives(eng: Path) -> list:
    """The engagement's declared objectives [{id, question?, maps_to?}, ...] — the client's stated questions.
    Prefers the generated runtime/scope.json `objectives` (scope.build_projection), and falls back to a stdlib
    parse of the `objectives:` list in scope.yaml so a hand-authored engagement with no runtime projection is
    still covered (mirrors _scope_is_source). [] when none are declared — the gate then no-ops."""
    sj = eng / "runtime" / "scope.json"
    if sj.is_file():
        try:
            d = json.loads(sj.read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001 — a half-written projection must never crash the gate
            d = None
        if isinstance(d, dict) and isinstance(d.get("objectives"), list):
            out = [o for o in d["objectives"] if isinstance(o, dict) and str(o.get("id") or "").strip()]
            if out:
                return out
    return _parse_scope_objectives_yaml(_scope_text(eng))


def _parse_inline_yaml_list(v: str) -> list:
    """Parse an inline YAML flow list `[a, b, c]` (or a bare comma list) to [str, ...]. [] when empty."""
    v = v.strip()
    if v.startswith("[") and v.endswith("]"):
        v = v[1:-1]
    return [t.strip().strip('"').strip("'") for t in v.split(",") if t.strip()]


def _parse_scope_objectives_yaml(text: str) -> list:
    """Best-effort stdlib parse of a top-level `objectives:` YAML list (verify_completion is PyYAML-free, like
    _scope_program). Each item is a `- id: ...` mapping with optional `question:` and inline `maps_to: [a,b]`.
    Tolerant: an item with no id is dropped; a block-list `maps_to` (rare in a hand-authored scope that has no
    runtime projection) degrades to no maps_to. Returns [{id, question?, maps_to?}, ...]."""
    out, cur = [], None
    in_block = False
    for raw in text.splitlines():
        if re.match(r"^objectives\s*:\s*(#.*)?$", raw):
            in_block = True
            continue
        if not in_block:
            continue
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        if not raw.startswith((" ", "\t")):
            break  # a column-0 line ends the block
        stripped = raw.strip()
        if stripped.startswith("-"):
            if isinstance(cur, dict) and cur.get("id"):
                out.append(cur)
            cur = {}
            stripped = stripped[1:].strip()
            if not stripped:
                continue
        if cur is None:
            continue
        m = re.match(r"^([A-Za-z0-9_]+)\s*:\s*(.*)$", stripped)
        if not m:
            continue
        k, v = m.group(1), m.group(2).split("#", 1)[0].strip()
        if k == "maps_to":
            cur[k] = _parse_inline_yaml_list(v)
        elif k in ("id", "question"):
            cur[k] = v.strip().strip('"').strip("'")
    if isinstance(cur, dict) and cur.get("id"):
        out.append(cur)
    return out


def _objectives_check(eng: Path, findings: list) -> tuple:
    """(hard_errors, warnings) for the objectives / acceptance-criteria gate (T2.1). ADDITIVE ASSERT ONLY:
    no `objectives` block => ([], []). Warn while hunting, HARD once the gates arm."""
    objectives = _scope_objectives(eng)
    if not objectives:
        return [], []
    ra = _try_import_recall_audit()
    if not ra or not hasattr(ra, "objective_gaps"):
        return [], []  # engine unavailable → no-op (additive gate, safe to skip; mirrors _recon_depth_errors)
    armed = _gates_armed(eng, findings)
    # ACCEPTED (reportable) findings — the authoritative verdict-FILE resolution (_review_of), stronger than
    # the recall engine's best-effort read; the recall-engine helper does the objective_ref/maps_to matching.
    accepted = [f for f in findings
                if isinstance(f, dict) and _review_of(f, eng)[0] in ("accepted", "blocked")]
    try:
        resolved = set(ra._objective_answered_ids(eng)) if hasattr(ra, "_objective_answered_ids") else set()
        for o in objectives:
            oid = str(o.get("id") or "").strip()
            if oid and oid not in resolved and ra.objective_resolved_by_findings(o, accepted):
                resolved.add(oid)
        gaps = ra.objective_gaps(objectives, resolved)
    except Exception:  # noqa: BLE001 — an objectives read must never crash the completion gate
        return [], []
    hard, warns = [], []
    for g in gaps:
        detail = str(g.get("detail", "")).strip()
        action = str(g.get("suggested_action", "")).strip()
        msg = detail + (f" — {action}" if action else "")
        if armed:
            hard.append("objectives gate (report present → every declared engagement objective must be "
                        f"answered by a mapped accepted finding or a receipt-backed negative): {msg}")
        else:
            warns.append(msg + " [becomes a hard gate once a report exists]")
    return hard, warns


# --- FP-REJECTION must cite a NEGATIVE CONTROL HARD gate (T2.2) ---------------------------------- #
# counterevidence.md already says "ruled out = disproven WITH evidence (a negative control, or a verified
# in-path control)" and biases to open-proof-gap when unsure — but NOTHING mechanically required a cited
# control for a `false-positive` rejection, so a reviewer could stamp `rejection_class: false-positive` with
# NO negative control at all: a false NEGATIVE hiding a real bug (the recall failure the TRUST brand exists to
# stop). This gate makes the rule mechanical. A finding whose EFFECTIVE verdict is `rejected` AND whose
# `rejection_class` is `false-positive` must carry BOTH a non-empty `false_positive_checks[]` AND >=1 CITED
# CONTROL — a negative-control artifact ref, or a `decisive`/control note. Absent either, the false-positive
# does NOT stand: it is DOWNGRADED to `open-proof-gap` (recall-safe — surfaced, never a silent reject).
# SACRED / recall-first: it NEVER forces a reject and NEVER touches the recall floor; it only turns an
# UNSUPPORTED false-positive into a surfaced gap. Same escalation shape as the sibling gates: a WARNING while
# hunting, a HARD fail once the gates arm. A non-false-positive rejection (duplicate / out-of-scope /
# open-proof-gap) and an accepted finding are untouched. This is a CITATION check (a negative-control / in-path
# control must be referenced), NOT an arbitrary fixed-dimension count.
_FP_CONTROL_KEYWORDS = (
    "control", "baseline", "in-path", "in path", "inpath", "differential", "negative control",
    "benign variant", "benign-variant", "well-formed", "well formed", "layer ordering", "sanitiz",
    "counterevidence",
)
_FP_CONTROL_REF_MARKERS = ("control", "negative", "baseline", "differential")


def _rejection_review(f: dict, eng: Path) -> dict:
    """The effective reviewer record for a rejected finding's `rejection_class` + control citation, merging
    the inline `review{}` block with the authoritative id-keyed verdict FILE (reviews/<id>.verdict.json —
    root vault, else per-skill). File scalar fields WIN (the canonical reviewer record), inline fills gaps,
    and `false_positive_checks[]` is UNIONed so a control recorded in EITHER place still supports the
    rejection — recall-safe: a legitimately-controlled rejection is never falsely downgraded because the
    detail lived in only one of the two records."""
    inline = f.get("review") if isinstance(f.get("review"), dict) else {}
    merged = dict(inline)
    fid = f.get("id")
    if fid:
        for vp in [eng / "reviews" / f"{fid}.verdict.json"] + sorted(eng.glob(f"*/reviews/{fid}.verdict.json")):
            if not vp.is_file():
                continue
            try:
                vd = json.loads(vp.read_text(encoding="utf-8")) or {}
            except Exception:  # noqa: BLE001 — a half-written verdict must never crash the gate
                continue
            if not isinstance(vd, dict):
                continue
            for k, v in vd.items():
                if k == "false_positive_checks":
                    if isinstance(v, list):
                        merged[k] = list(inline.get(k) or []) + list(v)
                elif v not in (None, ""):
                    merged[k] = v
            break  # the first matching verdict file wins (root vault before per-skill)
    return merged


def _fp_rejection_cites_control(f: dict, review: dict) -> bool:
    """True iff a false-positive rejection cites a CONTROL — the mechanical proxy for counterevidence.md's
    'disproven WITH evidence (a negative control, or a verified in-path control)':
      (a) a non-empty `decisive` note (the single reason the candidate was ruled out), OR
      (b) a control keyword in `method` / `notes` / the `false_positive_checks[]` entries, OR
      (c) a negative-control artifact ref in the finding's evidence vault."""
    if str(review.get("decisive") or "").strip():
        return True  # (a) a decisive/control note
    blob = " ".join(str(review.get(k) or "") for k in ("method", "notes")).lower()
    blob += " " + " ".join(str(c) for c in (review.get("false_positive_checks") or [])).lower()
    if any(kw in blob for kw in _FP_CONTROL_KEYWORDS):  # (b) a control note
        return True
    for it in (f.get("evidence") or []):  # (c) a negative-control artifact ref
        if isinstance(it, dict) and any(m in str(it.get("ref") or "").lower() for m in _FP_CONTROL_REF_MARKERS):
            return True
    return False


def _fp_rejection_control_check(eng: Path, findings: list) -> tuple:
    """(hard_errors, warnings) for the FP-rejection-control gate (T2.2). A finding whose effective verdict is
    `rejected` AND `rejection_class` is `false-positive` must carry a non-empty `false_positive_checks[]` AND a
    cited control; otherwise the unsupported false-positive is DOWNGRADED to `open-proof-gap` (surfaced — WARN
    while hunting, HARD once the gates arm). Non-false-positive rejections and accepts are untouched. SACRED:
    it never forces a reject and never touches the recall floor — it only surfaces an UNSUPPORTED reject."""
    armed = _gates_armed(eng, findings)
    hard, warns = [], []
    for f in findings:
        if not isinstance(f, dict):
            continue
        verdict, _ = _review_of(f, eng)  # the verdict FILE is authoritative over the inline block
        if verdict != "rejected":
            continue  # only a rejection is in scope
        review = _rejection_review(f, eng)
        if str(review.get("rejection_class") or "").strip().lower() != "false-positive":
            continue  # duplicate / out-of-scope / open-proof-gap are untouched
        checks = review.get("false_positive_checks")
        has_checks = isinstance(checks, list) and any(str(c).strip() for c in checks)
        has_control = _fp_rejection_cites_control(f, review)
        if has_checks and has_control:
            continue  # a supported false-positive — it stands
        fid = f.get("id", "<no-id>")
        missing = []
        if not has_checks:
            missing.append("non-empty false_positive_checks[]")
        if not has_control:
            missing.append("cited control (a negative-control artifact ref or a decisive/control note)")
        msg = (f"{fid} is rejected as `false-positive` but carries no {' and no '.join(missing)} — an "
               "unsupported false-positive is a false NEGATIVE that can hide a real bug. DOWNGRADE it to "
               "rejection_class `open-proof-gap` (recall-safe — surfaced, never a silent reject), or cite the "
               "negative / in-path control that disproves it (counterevidence.md).")
        if armed:
            hard.append("fp-rejection-control gate (report present → a false-positive rejection must cite a "
                        f"negative control, else it DOWNGRADES to open-proof-gap): {msg}")
        else:
            warns.append(msg + " [becomes a hard gate once a report exists]")
    return hard, warns


def validate_engagement(eng: Path, as_json: bool) -> bool:
    cvss_mod = _try_import_cvss()
    vrt_mod = _try_import_vrt()
    scope_text = _scope_text(eng)
    top_warnings = []
    if not scope_text:
        top_warnings.append("scope.yaml absent — scope compliance cannot be auto-checked (flagged, not failed)")
    # Transport-blocked AUTO-POPULATE (reliability): BEFORE the coverage checks read the ledger, flip any
    # web category still pending / attempted-empty to `blocked` when the latest diagnostics run shows a
    # WAF-blocked host — so a clean clear on a blocked host is attributed to the transport block, not read
    # as a silent gap or a trustworthy clear. Sourced from transport health, not from the model noticing.
    flipped_cov = _auto_populate_blocked_coverage(eng)
    if flipped_cov:
        shown = ", ".join(str(x) for x in flipped_cov[:6]) + ("…" if len(flipped_cov) > 6 else "")
        top_warnings.append(f"transport-blocked: auto-marked {len(flipped_cov)} web coverage categor"
                            f"{'y' if len(flipped_cov) == 1 else 'ies'} 'blocked' from diagnostics transport "
                            f"health ({shown}) — a clear on a WAF-blocked host, attributed to the block (not clean)")
    # Coverage: soft while hunting, HARD once a report exists (fix #2 — no report over silent gaps).
    coverage_errors = _coverage_hard_errors(eng)
    if not coverage_errors:
        top_warnings.extend(_coverage_warnings(eng))
    # Surface coverage (fix #5): HARD once a report + a surface ledger both exist; else a soft nudge.
    coverage_errors += _surface_hard_errors(eng)
    top_warnings.extend(_surface_warnings(eng))
    # Re-convergence (fix #6): HARD once a report + a non-empty inbox exist — no report over un-routed
    # mid-hunt discoveries (the single-pass leak).
    coverage_errors += _reconverge_hard_errors(eng)
    # Observed-surface reconciliation (wire backstop): HARD once the gates arm — an endpoint touched on
    # the wire but never tracked as surface was discovered mid-hunt and never routed (the narrated-only
    # leak the voluntary inbox can't catch). No-ops without http_log / the ledger / the reconciler.
    coverage_errors += _observed_surface_hard_errors(eng)
    # Coordination-artifact integrity: HARD once a report exists — the inbox / surface ledger / coverage
    # ledger must obey their OWN vocabularies (no folded-in out-of-vocab signal or out-of-enum kind).
    integrity_errors = _coordination_integrity_errors(eng)
    # Recall audit (false-negative altitude): HARD once a report exists — a shallow-clear /
    # skipped-but-signalled / never-run gap must be closed or explicitly accepted (fix: the recall audit
    # was advisory only, so a report shipped over ~10 HIGH shallow-clear gaps).
    recall_errors, recall_warns = _recall_check(eng)
    top_warnings.extend(recall_warns)
    # Attack-chain integrity: HARD once a report exists — every chain step resolves to an accepted/blocked
    # finding and every chain finding is composite (fix: there was no attack-chain validator).
    chain_errors = _chain_hard_errors(eng)
    if not any(eng.rglob("host_discovery.json")):
        top_warnings.append("no host_discovery.json — recon's structured host/port map wasn't persisted; "
                            "the console's Ports view will be empty (Assets falls back to scope+findings). "
                            "Run host-discovery / emit <eng>/host-discovery/host_discovery.json.")
    # Notebook (leads + recon intel + evidence + RoE + accounts): SOFT always — makes a zero-finding hunt
    # legible; encouraged, never a hard gate (keeps engagements predating the notebook passing).
    top_warnings.extend(_notebook_warnings(eng))

    findings, source = _discover_engagement_findings(eng)
    if findings is None:
        print(json.dumps({"engagement": str(eng), "pass": False, "error": source}) if as_json else f"[!] {source}")
        return False
    if not as_json:
        top_warnings.append(f"findings source: {source} ({len(findings)} finding(s))")

    verdict_ids = _collect_verdict_ids(eng)

    # Independent-review gate (#1): no report over self-/orchestrator-attested findings. HARD once a
    # report exists; a soft warning while hunting. Cleared by a real *-verify reviewer or a recorded
    # operator-accept (reviews/self_verified_accepts.json).
    review_errors, review_warns = _independent_review_check(eng, findings)
    top_warnings.extend(review_warns)

    # Duplicate finding-id gate: HARD once a report exists (ids must be engagement-unique); silent before.
    dup_errors = _duplicate_id_errors(eng, findings)

    # Diagnostics gate (reliability): HARD once a report exists AND it has zero reportable findings — the
    # empty report must carry an EXPLAINED diagnostics outcome (clean-tested, or degraded-empty/failed with
    # a reason). An unexplained empty is a silent "we produced nothing", not a clean result (empty ≠ clean).
    diagnostics_errors = _diagnostics_hard_errors(eng, findings)

    # White-box-shape gate (fix #3): a `scope.source` engagement MUST carry the app model + a populated
    # code-audit surface slice — a source grant with only black-box recon surface is a recall gap, not a
    # pass. Candidate→finding reconciliation (fix #6): every source_context candidate must become a finding
    # (candidate_refs) or be accounted for as a tested/skipped source-lead. Both no-op for black-box.
    whitebox_errors = _whitebox_shape_errors(eng)
    candidate_errors = _candidate_reconciliation_errors(eng, findings)

    # Coverage-floor assertion (close → drive every category off `pending`; gate clean-tested on the
    # attempted-ratio floor): LOUDLY flags any pending+attempted:false category as INCOMPLETE/degraded.
    # Dependency-free backstop to the coverage.py gate above. No-op until the gates arm.
    coverage_floor_errors = _coverage_floor_errors(eng, findings)
    # Black-box recon-depth gate (close → every live host MAPPED, not shallow-crawled): symmetric to the
    # white-box shape gate; a crawl-only pass with no/shallow content-discovery recon_depth declaration is
    # INCOMPLETE recon, not a mapped host. No-op when there is no live host / before the gates arm.
    recon_depth_errors = _recon_depth_errors(eng)
    # Per-source recon-provenance gate (G1 — the false-green PARTIAL-failure fix): an OSINT / host-discovery
    # source that partially failed (subdomain enum found 1 of 40 / CT empty on a registered apex / degraded
    # tool with no fallback) read 100% green. Symmetric to the recon-depth gate; no-op when no source was
    # declared and no host is live, or before the gates arm.
    recon_source_errors = _recon_source_errors(eng)
    # Cross-feeder subdomain-reconciliation gate (G2 — the ledger leak): every enumerated subdomain (OSINT ∪
    # host-discovery) must land in exactly one bucket (live / out_of_scope / non-live-with-reason) instead of
    # silently vanishing. No-op when no subdomain was enumerated or before the gates arm.
    subdomain_errors = _subdomain_reconciliation_errors(eng)
    # Intra-recon cross-pollination fixpoint gate (T2.2 — feeder->feeder seeding): a feeder output discovered
    # but never propagated to the next feeder (js endpoints/params content-discovery never mined / a live host
    # it never mapped / a script js-analysis never analyzed / an OSINT sub host-discovery never probed) means
    # recon ran ONCE, not to a fixpoint. Self-computing — derives the gap from the existing feeder artifacts +
    # ledgers and fires only on a demonstrable unpropagated seed, never on a missing artifact. No-op before the
    # gates arm or once recon has converged.
    recon_converge_errors = _recon_converge_errors(eng)

    # CVSS-drift gate (R7): a finding whose declared severity != recomputed CVSS rating (no
    # potential_severity) is drift — a warning while hunting, HARD once a report exists.
    cvss_errors, cvss_warns = _cvss_drift_check(eng, findings, cvss_mod)
    top_warnings.extend(cvss_warns)
    # Finding-contract gate (P2): every accepted/reportable finding must carry a positive_poc, an
    # equivalent negative_control, expected_vs_observed and a complete CVSS 3.1 base vector. Warn while
    # hunting, HARD once the gates arm. Schema keeps the fields optional for backward compatibility.
    contract_errors, contract_warns = _finding_contract_check(eng, findings)
    top_warnings.extend(contract_warns)
    # VRT-governance gate (L-B): on a bug-bounty engagement (scope program.platform != none AND
    # program.taxonomy == vrt), every accepted in-scope reportable finding must carry a valid,
    # non-inflated VRT whose path resolves in the pinned taxonomy. No-op for an ordinary pentest. Warn
    # while hunting, HARD once a report exists — the gate that keeps a fabricated VRT from shipping.
    vrt_errors, vrt_warns = _vrt_governance_check(eng, findings, vrt_mod)
    top_warnings.extend(vrt_warns)
    # Independent-reproducible-evidence gate (R1): a confirmed/Medium+ reportable finding needs >=1
    # independent artifact (request_response/poc_script/screenshot/dom_capture/code_citation), never only
    # its own log/tool_output/analysis (circular). Warn while hunting, HARD once a report exists.
    evidence_errors, evidence_warns = _independent_evidence_check(eng, findings)
    top_warnings.extend(evidence_warns)
    # Execution-provenance gate (T1.1): a confirmed/Medium+ reportable finding resting on a DYNAMIC artifact
    # (request_response/oob_callback/dom_capture) needs >=1 evidence item whose receipt_id resolves to a real
    # runtime/audit.jsonl execution receipt with outcome:success — proof the artifact backs a REAL wire send,
    # not a hand-written file that merely seals + resolves clean. White-box code_citation + operator-captured
    # artifacts are exempt. Warn before close, HARD at close — report present OR findings + a terminal run
    # (W0.1: arms on `_gates_armed` like its siblings, so a hunt that skips reporting can't route around it).
    exec_prov_errors, exec_prov_warns = _execution_provenance_check(eng, findings)
    top_warnings.extend(exec_prov_warns)
    # Evidence-score FLOOR gate (W0.2): scripts/evidence_score.py computes a measured accept floor (score<55 =
    # KILL "cannot be accepted"). An `accepted` finding whose OWN recorded evidence_score.decision == 'kill'
    # (or score below the kill band) contradicts its measured floor => HARD at close, warn before. A
    # High/Critical accept with NO evidence_score block => a warning (the floor was never measured). This
    # only ENFORCES the recorded decision — it never re-scores; the reviewer stays the scoring authority.
    evscore_errors, evscore_warns = _evidence_score_floor_check(eng, findings)
    top_warnings.extend(evscore_warns)
    # Cross-model second-verification gate (R3): a High/Critical accepted finding or any chain needs a
    # second, model-pinned (adversarial-verify) verdict. Warn while hunting, HARD once a report exists.
    secondary_errors, secondary_warns = _secondary_review_check(eng, findings)
    top_warnings.extend(secondary_warns)
    # Cross-model exhaustion-adversary gate (disprove "done"): once a report exists, the model-pinned
    # cross-model adversary must have been UNABLE to disprove "engagement complete" — a no_gaps_found verdict
    # (runtime/exhaustion_review.json) with every gap it raised closed. Warn while hunting, HARD at close.
    exhaustion_errors, exhaustion_warns = _exhaustion_review_check(eng, findings)
    top_warnings.extend(exhaustion_warns)
    # Cross-model DIVERSITY-VISIBILITY (roadmap L-H): MEASURE what the `model:` pin asserts. The exhaustion
    # gate above only checks the verdict artifact EXISTS, never which model produced it — so record the ACTUAL
    # dispatched model per agent (runtime/model_ledger.json) and WARN (never fail) when cross-model collapsed to
    # same-model, or the ledger is absent while a report exists. A WARNING + a recorded deliverable fact, never
    # a silent same-model pass; the exhaustion hard-gate's no_gaps_found pass condition is untouched.
    diversity_warns, diversity_summary = _model_diversity_check(eng, findings)
    top_warnings.extend(diversity_warns)
    # Cross-model REVIEWER-diversity BLOCK (B1): the diversity check above only WARNS. This BLOCKS an accepted
    # High/Critical finding or any composite when model_ledger cannot show the PRIMARY reviewer ran a different
    # family than the executor (a genuine same-model collapse, or an absent/unpopulated reviewer axis). Keys on
    # the reviewer axis (reviewer-model-tiering.md: sonnet-primary vs opus-executor), NOT the adversary. Routes
    # to NEEDS-EVIDENCE / open-proof-gap (recall-safe). Warn while hunting, HARD once a report exists. Medium/Low
    # stay warn-only (the diversity visibility warning above). Green in the normal cross-model reviewer state.
    reviewer_xmodel_errors, reviewer_xmodel_warns = _reviewer_cross_model_check(eng, findings)
    top_warnings.extend(reviewer_xmodel_warns)
    # Cross-VENDOR verification BLOCK (multi-provider P3, ADDITIVE sibling of the reviewer-diversity block):
    # the family block above enforces the DEFAULT sonnet-vs-opus guarantee (same vendor "anthropic"). This block
    # adds the VENDOR axis and fires ONLY when a NON-ANCHOR executor vendor (e.g. a third-party deepseek/
    # openrouter leg) produced a High/Critical/composite finding — then the second reviewer/adversary must be a
    # DIFFERENT vendor (ideally the anchor). Same-vendor verification of a non-anchor executor => HARD once a
    # report exists (route to needs-evidence); un-measurable vendor while a non-anchor leg is recorded => warn.
    # THE INVARIANT: an anthropic-executor (default all-Claude) engagement is a PURE NO-OP here — byte-identical
    # to before this block existed — so the whole default path + test suite stays green.
    vendor_xvendor_errors, vendor_xvendor_warns = _vendor_cross_check(eng, findings)
    top_warnings.extend(vendor_xvendor_warns)
    # P0 PROVENANCE gate: when launcher-signed Ed25519 receipts exist, they must verify (receipts,
    # signed manifest, verdict-file coverage/immutability, dispatcher-attested model ledger). Warn
    # before close, HARD once armed; a legacy engagement with no receipts gets a visible warning only.
    provenance_errors, provenance_warns, provenance_summary = _provenance_check(eng, findings)
    top_warnings.extend(provenance_warns)
    # P2 WORKFLOW-PIN gate: when the engagement-start runtime/workflow_pin.json exists, the current
    # skills / agents / policy scripts must still match its SHA snapshot. Warn mid-hunt, HARD once armed;
    # a legacy engagement with no pin gets a visible warning only.
    workflow_pin_errors, workflow_pin_warns, workflow_pin_summary = _workflow_pin_check(eng, findings)
    top_warnings.extend(workflow_pin_warns)
    # P3 MCP-PIN gate: governed MCP server configs + tool descriptors must match the approved pin.
    mcp_pin_errors, mcp_pin_warns, mcp_pin_summary = _mcp_pin_check(eng, findings)
    top_warnings.extend(mcp_pin_warns)
    # P2 OBJECTIVE-DAG gate: opt-in runtime/objective_dag.json integrity + transitive blocking after a
    # revoked fact. No file -> no-op. Warn mid-hunt, HARD once armed.
    objective_dag_errors, objective_dag_warns, objective_dag_summary = _objective_dag_check(eng, findings)
    top_warnings.extend(objective_dag_warns)
    # Deliverable-consistency gate (R4): a report/attestation must not assert a clean/hardened posture
    # while recall gaps are unadjudicated or the run was degraded/failed. HARD once a report exists.
    deliverable_errors = _deliverable_consistency_errors(eng, findings)
    # Objectives / acceptance-criteria gate (T2.1): a completion axis ORTHOGONAL to vuln-class coverage — a
    # declared engagement objective (the client's stated question) with no mapped accepted finding and no
    # receipt-backed reviewer answer is an OPEN-PROOF-GAP. Warn while hunting, HARD once a report exists.
    # Additive-assert only: no `objectives` block => no-op, byte-identical to before.
    objective_errors, objective_warns = _objectives_check(eng, findings)
    top_warnings.extend(objective_warns)

    # FP-rejection-control gate (T2.2): a `rejected` + rejection_class `false-positive` finding must carry a
    # non-empty false_positive_checks[] AND a cited control (a negative-control artifact ref / decisive note)
    # — else the UNSUPPORTED false-positive is DOWNGRADED to open-proof-gap (recall-safe; surfaced, never a
    # silent reject). Warn while hunting, HARD once a report exists. Non-FP rejections + accepts untouched.
    fp_control_errors, fp_control_warns = _fp_rejection_control_check(eng, findings)
    top_warnings.extend(fp_control_warns)
    # Close-readiness nudge (B3b): a findings-present engagement with no report, no human deliverable doc, and
    # no runtime/diagnostics.json has produced findings but nothing marks it CONCLUDED — surfaced as a loud
    # warning so it can never silently read clean/complete (the gates arm on any positive close signal instead).
    top_warnings.extend(_close_readiness_warnings(eng, findings))

    results = []
    for f in findings:
        ok, detail, warns = check_finding(f, eng, scope_text, cvss_mod, verdict_ids)
        results.append({"id": f.get("id"), "severity": f.get("severity"),
                        "status": f.get("status"), "passed": ok, "detail": detail, "warnings": warns})

    # evidence-vault hygiene: non-empty files nothing references
    referenced = {str((eng / (item or {}).get("ref", "")).resolve())
                  for f in findings for item in (f.get("evidence") or []) if (item or {}).get("ref")}
    orphans = []
    for sub in ("findings/evidence", "findings/poc"):
        d = eng / sub
        if d.is_dir():
            for p in d.rglob("*"):
                if p.is_file() and p.stat().st_size > 0 and str(p.resolve()) not in referenced:
                    orphans.append(str(p.relative_to(eng)))

    # recall audit: open-proof-gaps are real-looking findings dropped ONLY for lack of proof — keep visible
    opgaps = []
    reviews_dir2 = eng / "reviews"
    for f in findings:
        rc = (f.get("review") or {}).get("rejection_class")
        if rc is None and reviews_dir2.is_dir():
            vp = reviews_dir2 / f"{f.get('id')}.verdict.json"
            if vp.is_file():
                try:
                    rc = (json.loads(vp.read_text(encoding="utf-8")) or {}).get("rejection_class")
                except json.JSONDecodeError:
                    rc = None
        if rc == "open-proof-gap":
            opgaps.append(f.get("id"))
    if opgaps:
        shown = ", ".join(str(x) for x in opgaps[:5]) + ("…" if len(opgaps) > 5 else "")
        top_warnings.append(f"recall audit: {len(opgaps)} open-proof-gap finding(s) ({shown}) — "
                            "real-looking but unproven here; report as caveats / recall re-run candidates, "
                            "not silent drops")

    failed = [r for r in results if not r["passed"]]
    all_warnings = top_warnings + [w for r in results for w in r["warnings"]]
    # The verdict is BOUND to every hard gate (fix #9): a "complete/clean" PASS cannot be emitted while
    # any hard-error list is non-empty — so a human/subagent swarm cannot narrate "hardened" past an open
    # ledger, an untested source surface, or an unreconciled candidate.
    gate_ok = ((not failed) and (not coverage_errors) and (not review_errors)
               and (not dup_errors) and (not integrity_errors) and (not recall_errors)
               and (not chain_errors) and (not diagnostics_errors)
               and (not whitebox_errors) and (not candidate_errors)
               and (not cvss_errors) and (not contract_errors)
               and (not vrt_errors) and (not evidence_errors)
               and (not exec_prov_errors) and (not evscore_errors)
               and (not secondary_errors) and (not exhaustion_errors)
               and (not deliverable_errors) and (not coverage_floor_errors)
               and (not recon_depth_errors) and (not objective_errors)
               and (not fp_control_errors) and (not reviewer_xmodel_errors)
               and (not vendor_xvendor_errors) and (not provenance_errors)
               and (not workflow_pin_errors) and (not mcp_pin_errors)
               and (not objective_dag_errors)
               and (not recon_source_errors)
               and (not subdomain_errors) and (not recon_converge_errors))

    if as_json:
        print(json.dumps({"engagement": str(eng), "pass": gate_ok,
                          "findings_checked": len(results), "failed": len(failed),
                          "coverage_errors": coverage_errors,
                          "review_errors": review_errors,
                          "duplicate_id_errors": dup_errors,
                          "integrity_errors": integrity_errors,
                          "recall_errors": recall_errors,
                          "chain_errors": chain_errors,
                          "diagnostics_errors": diagnostics_errors,
                          "whitebox_errors": whitebox_errors,
                          "candidate_reconciliation_errors": candidate_errors,
                          "cvss_drift_errors": cvss_errors,
                          "finding_contract_errors": contract_errors,
                          "vrt_governance_errors": vrt_errors,
                          "independent_evidence_errors": evidence_errors,
                          "execution_provenance_errors": exec_prov_errors,
                          "evidence_score_floor_errors": evscore_errors,
                          "secondary_review_errors": secondary_errors,
                          "exhaustion_review_errors": exhaustion_errors,
                          "deliverable_consistency_errors": deliverable_errors,
                          "coverage_floor_errors": coverage_floor_errors,
                          "recon_depth_errors": recon_depth_errors,
                          "recon_source_errors": recon_source_errors,
                          "subdomain_reconciliation_errors": subdomain_errors,
                          "recon_converge_errors": recon_converge_errors,
                          "objective_errors": objective_errors,
                          "fp_rejection_control_errors": fp_control_errors,
                          "reviewer_cross_model_errors": reviewer_xmodel_errors,
                          "vendor_cross_errors": vendor_xvendor_errors,
                          "provenance_errors": provenance_errors,
                          "provenance": provenance_summary,
                          "workflow_pin_errors": workflow_pin_errors,
                          "workflow_pin": workflow_pin_summary,
                          "mcp_pin_errors": mcp_pin_errors,
                          "mcp_pin": mcp_pin_summary,
                          "objective_dag_errors": objective_dag_errors,
                          "objective_dag": objective_dag_summary,
                          "diversity": diversity_summary,
                          "results": results, "warnings": all_warnings,
                          "unreferenced_evidence": orphans, "cvss_available": bool(cvss_mod)}, indent=2))
    else:
        print(f"# Engagement review -- {eng}")
        for r in results:
            box = "x" if r["passed"] else " "
            print(f"- [{box}] {r['id']}  [{r['severity']}/{r['status']}]  -- {r['detail']}")
        if coverage_errors:
            print("\n✗ coverage gate FAILED (a report is present, so the ledger must be complete):")
            for ce in coverage_errors:
                print(f"  - {ce}")
        if review_errors:
            print("\n✗ independent-review gate FAILED (a finding reached reporting without an independent reviewer):")
            for re_ in review_errors:
                print(f"  - {re_}")
        if dup_errors:
            print("\n✗ duplicate finding-id gate FAILED (a report is present, so ids must be engagement-unique):")
            for de in dup_errors:
                print(f"  - {de}")
        if integrity_errors:
            print("\n✗ coordination-integrity gate FAILED (a coordination artifact broke its own vocabulary):")
            for ie in integrity_errors:
                print(f"  - {ie}")
        if recall_errors:
            print("\n✗ recall-audit gate FAILED (a report is present, so no un-closed shallow-clear/"
                  "skipped-but-signalled/never-run gap):")
            for rce in recall_errors:
                print(f"  - {rce}")
        if chain_errors:
            print("\n✗ attack-chain gate FAILED (a chain step is unresolved/non-reportable, or a chain "
                  "finding is not composite):")
            for che in chain_errors:
                print(f"  - {che}")
        if diagnostics_errors:
            print("\n✗ diagnostics gate FAILED (a zero-finding report must carry an explained diagnostics "
                  "outcome — empty ≠ clean):")
            for dge in diagnostics_errors:
                print(f"  - {dge}")
        if whitebox_errors:
            print("\n✗ white-box-shape gate FAILED (scope.source → an app model + a populated code-audit "
                  "surface slice are required):")
            for we in whitebox_errors:
                print(f"  - {we}")
        if candidate_errors:
            print("\n✗ candidate-reconciliation gate FAILED (scope.source → every source_context candidate "
                  "must become a finding or be accounted for):")
            for ce2 in candidate_errors:
                print(f"  - {ce2}")
        if cvss_errors:
            print("\n✗ cvss-drift gate FAILED (a report is present, so a finding's severity must match its "
                  "recomputed CVSS rating or be flagged demonstrated-vs-potential):")
            for cde in cvss_errors:
                print(f"  - {cde}")
        if contract_errors:
            print("\n- finding-contract gate FAILED (an accepted/reportable finding lacks its positive PoC / "
                  "equivalent negative control / expected-vs-observed / complete CVSS 3.1 base vector):")
            for fce in contract_errors:
                print(f"  - {fce}")
        if vrt_errors:
            print("\n✗ VRT-governance gate FAILED (a bug-bounty finding carries no VRT, a fabricated VRT "
                  "path, or an inflated priority):")
            for vge in vrt_errors:
                print(f"  - {vge}")
        if evidence_errors:
            print("\n✗ independent-evidence gate FAILED (a confirmed/Medium+ finding cites no reproducible "
                  "independent artifact — circular evidence):")
            for eve in evidence_errors:
                print(f"  - {eve}")
        if exec_prov_errors:
            print("\n✗ execution-provenance gate FAILED (a confirmed/Medium+ dynamic-evidence finding has no "
                  "wire-execution receipt — the artifact was never proven sent):")
            for epe in exec_prov_errors:
                print(f"  - {epe}")
        if evscore_errors:
            print("\n✗ evidence-score floor FAILED (an accepted finding contradicts its OWN recorded "
                  "evidence_score KILL decision — too thin to accept):")
            for ese in evscore_errors:
                print(f"  - {ese}")
        if secondary_errors:
            print("\n✗ secondary-review gate FAILED (a High/Critical accepted finding or a chain lacks a "
                  "cross-model second verdict):")
            for sre in secondary_errors:
                print(f"  - {sre}")
        if exhaustion_errors:
            print("\n✗ exhaustion-adversary gate FAILED (the cross-model adversary was not run, or it could "
                  "not confirm the engagement is complete / the class exhausted):")
            for exe in exhaustion_errors:
                print(f"  - {exe}")
        if deliverable_errors:
            print("\n✗ deliverable-consistency gate FAILED (a deliverable asserts a clean/hardened posture "
                  "the measured recall / run health contradicts):")
            for dle in deliverable_errors:
                print(f"  - {dle}")
        if coverage_floor_errors:
            print("\n✗ coverage-floor assertion FAILED (a routed category is still pending/unattempted, or a "
                  "'clean-tested' outcome misses the attempted-ratio floor — INCOMPLETE, not clean):")
            for cfe in coverage_floor_errors:
                print(f"  - {cfe}")
        if recon_depth_errors:
            print("\n✗ recon-depth gate FAILED (a live host was shallow-crawled, not MAPPED — a discovery "
                  "rung neither ran nor recorded a blocker):")
            for rde in recon_depth_errors:
                print(f"  - {rde}")
        if recon_source_errors:
            print("\n✗ recon-source gate FAILED (an OSINT / host-discovery source partially failed green — a "
                  "suspicious-empty / un-fingerprinted / degraded-tool source is not a mapped source):")
            for rse in recon_source_errors:
                print(f"  - {rse}")
        if subdomain_errors:
            print("\n✗ subdomain-reconciliation gate FAILED (an enumerated subdomain is neither live, nor "
                  "out_of_scope, nor non-live-with-reason — it vanished from the surface ledger):")
            for sbe in subdomain_errors:
                print(f"  - {sbe}")
        if recon_converge_errors:
            print("\n✗ recon-converge gate FAILED (a recon feeder's output was never propagated to the next "
                  "feeder — recon ran once, not iterated to a cross-feeder fixpoint):")
            for rce2 in recon_converge_errors:
                print(f"  - {rce2}")
        if objective_errors:
            print("\n✗ objectives gate FAILED (a declared engagement objective — the client's stated question "
                  "— was never answered by a mapped accepted finding or a receipt-backed negative):")
            for oe in objective_errors:
                print(f"  - {oe}")
        if fp_control_errors:
            print("\n✗ fp-rejection-control gate FAILED (a false-positive rejection cites no negative "
                  "control — an unsupported reject that can hide a real bug; downgrade it to open-proof-gap):")
            for fpe in fp_control_errors:
                print(f"  - {fpe}")
        if reviewer_xmodel_errors:
            print("\n✗ cross-model reviewer-diversity gate FAILED (an accepted High/Critical or composite "
                  "finding cannot be shown to have a reviewer of a different family than the executor — a "
                  "same-model collapse or an unmeasured reviewer axis; route to needs-evidence):")
            for rxe in reviewer_xmodel_errors:
                print(f"  - {rxe}")
        if vendor_xvendor_errors:
            print("\n✗ cross-vendor verification gate FAILED (a High/Critical or composite finding from a "
                  "NON-ANCHOR vendor executor was verified only by a same-vendor second reviewer — cross-vendor "
                  "verification is required; route to needs-evidence):")
            for vxe in vendor_xvendor_errors:
                print(f"  - {vxe}")
        if provenance_errors:
            print("\n- provenance gate FAILED (launcher-signed Ed25519 receipts / manifest / verdict coverage / "
                  "dispatcher-attested model ledger must verify when provenance is present):")
            for pve in provenance_errors:
                print(f"  - {pve}")
        if workflow_pin_errors:
            print("\n- workflow-pin gate FAILED (the skills/agents/policy workflow drifted from the "
                  "engagement-start SHA snapshot):")
            for wpe in workflow_pin_errors:
                print(f"  - {wpe}")
        if mcp_pin_errors:
            print("\n- MCP-pin gate FAILED (a governed MCP server config or approved tool descriptor "
                  "changed without explicit re-approval):")
            for mpe in mcp_pin_errors:
                print(f"  - {mpe}")
        if objective_dag_errors:
            print("\n- objective-dag gate FAILED (the versioned objective/evidence DAG is inconsistent or an "
                  "objective is blocked by a revoked prerequisite):")
            for ode in objective_dag_errors:
                print(f"  - {ode}")
        # Cross-model diversity (roadmap L-H) — a recorded, VISIBLE deliverable fact (never a hard gate):
        # was the `model:` pin's cross-model diversity actually achieved, or did it collapse to same-model?
        _div_mark = "✓" if diversity_summary.get("available") else ("⚠" if diversity_summary.get("warned") else "ℹ")
        print(f"\n{_div_mark} cross-model diversity: {diversity_summary.get('reason', '(not measured)')}")
        # Routing-$ observability (Wave-2) — the realized reviewer-model split vs the `reviewers -> sonnet`
        # pin, a VISIBLE measured fact (the findings-per-$ saving only lands if reviewers actually ran sonnet).
        _rs = diversity_summary.get("reviewer_split")
        if isinstance(_rs, dict):
            if not _rs.get("measured"):
                print("ℹ routing-$: no reviewer dispatch recorded — reviewer-model split not measured")
            else:
                _rs_mark = "⚠" if _rs.get("ran_opus_despite_pin") else "✓"
                print(f"{_rs_mark} routing-$: reviewer split {_rs.get('by_family')} vs pin "
                      f"'{_rs.get('pin')}' — {_rs.get('off_pin')}/{_rs.get('total')} off-pin"
                      + ("  (opus-despite-pin: saving NOT realized)" if _rs.get("ran_opus_despite_pin") else ""))
        if all_warnings:
            print("\n⚠ warnings (non-failing):")
            for w in all_warnings:
                print(f"  - {w}")
        if orphans:
            print(f"\nℹ {len(orphans)} non-empty evidence file(s) not referenced by any finding "
                  f"(e.g. {orphans[0]})")
        if not cvss_mod:
            print("\nℹ scripts/cvss.py not importable — CVSS/severity drift check skipped")
        verdict = "PASS" if gate_ok else "FAIL"
        print(f"\n{verdict}: {len(results) - len(failed)}/{len(results)} finding(s) pass hard checks; "
              f"{len(failed)} failure(s), {len(coverage_errors)} coverage-gate error(s), "
              f"{len(review_errors)} independent-review error(s), {len(dup_errors)} duplicate-id error(s), "
              f"{len(integrity_errors)} coordination-integrity error(s), {len(recall_errors)} recall-audit "
              f"error(s), {len(chain_errors)} attack-chain error(s), {len(diagnostics_errors)} diagnostics "
              f"error(s), {len(whitebox_errors)} white-box-shape error(s), {len(candidate_errors)} "
              f"candidate-reconciliation error(s), {len(cvss_errors)} cvss-drift error(s), "
              f"{len(vrt_errors)} VRT-governance error(s), "
              f"{len(evidence_errors)} independent-evidence error(s), "
              f"{len(exec_prov_errors)} execution-provenance error(s), "
              f"{len(evscore_errors)} evidence-score-floor error(s), {len(secondary_errors)} "
              f"secondary-review error(s), {len(exhaustion_errors)} exhaustion-adversary error(s), "
              f"{len(deliverable_errors)} deliverable-consistency error(s), "
              f"{len(coverage_floor_errors)} coverage-floor error(s), "
              f"{len(recon_depth_errors)} recon-depth error(s), "
              f"{len(recon_source_errors)} recon-source error(s), "
              f"{len(subdomain_errors)} subdomain-reconciliation error(s), "
              f"{len(recon_converge_errors)} recon-converge error(s), "
              f"{len(objective_errors)} objectives error(s), "
              f"{len(fp_control_errors)} fp-rejection-control error(s), "
              f"{len(reviewer_xmodel_errors)} cross-model-reviewer error(s), "
              f"{len(vendor_xvendor_errors)} cross-vendor error(s), "
              f"{len(provenance_errors)} provenance error(s), "
              f"{len(all_warnings)} warning(s).")
        if failed:
            print("A failed finding is missing a required field or cites missing/empty evidence => fix before reporting.")
        if coverage_errors:
            print("A report is present but routed categories are unaccounted for => run every pending category, "
                  "or record an explicit skip reason, before reporting.")
        if review_errors:
            print("A reportable finding was self-/orchestrator-verified => route it to its independent <class>-verify "
                  "reviewer, or record an explicit operator-accept in reviews/self_verified_accepts.json before reporting.")
        if dup_errors:
            print("Two findings share an id => give each a unique RS-YYYY-NNN before reporting.")
        if integrity_errors:
            print("A coordination artifact (inbox / surface ledger / coverage ledger) holds an out-of-vocab "
                  "signal or out-of-enum surface kind => quarantine it (reconverge --apply) and re-plan, "
                  "don't fold an invalid token into the ledgers.")
        if recall_errors:
            print("A clean-looking class ran shallow (signalled surface, ladder unexhausted) or a routed "
                  "class never ran => escalate + re-run it, or record an explicit, reasoned accept in "
                  "reviews/recall_audit_accepts.json before reporting.")
        if chain_errors:
            print("An attack chain references a non-accepted/unknown finding, or a chain finding isn't "
                  "composite:true => fix the chain's step ids / set composite:true before reporting.")
        if diagnostics_errors:
            print("A zero-finding report can't prove it was a real clean test => emit runtime/diagnostics.json "
                  "whose latest run outcome is 'clean-tested', or 'degraded-empty'/'failed' with a "
                  "degraded_reason, before reporting (empty ≠ clean).")
        if whitebox_errors:
            print("A source-granted (scope.source) engagement lacks its white-box model / source surface => "
                  "write code-audit/app_model.json and run scripts/surface.py --plan so the code-audit surface "
                  "slice is enumerated + tested, before reporting.")
        if candidate_errors:
            print("A source_context candidate was never confirmed/refuted as a finding nor accounted for => "
                  "cite it in a finding's candidate_refs, or mark its source-lead surface tested/skipped, "
                  "before reporting.")
        if cvss_errors:
            print("A finding's declared severity contradicts its recomputed CVSS vector => fix the "
                  "vector/severity (don't hand-override the score); for a conservative under-statement set "
                  "potential_severity (demonstrated-vs-potential), for an argued over-statement set "
                  "severity_basis=argued-elevation + a severity_rationale, before reporting.")
        if contract_errors:
            print("An accepted/reportable finding violates the finding contract => add positive_poc, an "
                  "equivalent negative_control (with evidence refs), expected_vs_observed and a complete "
                  "CVSS:3.1 base vector, or route it to needs-evidence / open-proof-gap, before reporting.")
        if vrt_errors:
            print("A bug-bounty (program.taxonomy=vrt) finding is missing its VRT, points at a "
                  "fabricated VRT path, or claims an inflated priority => stamp/repair finding.vrt with a "
                  "real path (python scripts/vrt.py --resolve ...) and justify any elevation with "
                  "priority_basis=argued-elevation + a priority_rationale, before reporting.")
        if evidence_errors:
            print("A confirmed/Medium+ finding rests on circular evidence (its own log/tool_output/analysis) "
                  "=> add a reproducible INDEPENDENT artifact (request_response/poc_script/screenshot/"
                  "dom_capture/code_citation), or lower severity/confidence, before reporting.")
        if exec_prov_errors:
            print("A confirmed/Medium+ finding rests on a DYNAMIC artifact (request_response/oob_callback/"
                  "dom_capture) with no execution receipt proving it was really sent => re-capture the proof "
                  "through scripts/evidence_capture.py (it stamps the receipt into runtime/audit.jsonl), or "
                  "mark a hand-captured artifact operator-captured, and route the finding to needs-evidence "
                  "(never reject-FP), before reporting.")
        if evscore_errors:
            print("An accepted finding's OWN recorded evidence_score is a KILL (score<55 / decision=kill) — "
                  "a HARD FLOOR forbidding accept => re-capture decisive evidence to clear the floor, or "
                  "DOWNGRADE / route the finding to open-proof-gap (recall-safe), before reporting — it "
                  "cannot ship as an accepted finding.")
        if secondary_errors:
            print("A High/Critical accepted finding or a chain has only one model's verdict => run the "
                  "model-pinned adversarial-verify reviewer and record its secondary_review before reporting.")
        if exhaustion_errors:
            print("The 'engagement complete / class exhausted' claim was never independently disproved on a "
                  "different model => run the model-pinned cross-model exhaustion-adversary (it writes "
                  "runtime/exhaustion_review.json); re-drive every found_gap until it returns no_gaps_found.")
        if deliverable_errors:
            print("A deliverable narrates a clean/hardened posture the measured recall/run health "
                  "contradicts => correct the 'Assurance & Coverage' clause, or adjudicate the recall gaps / "
                  "record the real run outcome, before shipping the report/attestation.")
        if coverage_floor_errors:
            print("A routed category is still pending/unattempted, or a 'clean-tested' outcome misses the "
                  "attempted-ratio floor => DRIVE every category off pending (run it, or WAIVE it with "
                  "scripts/coverage.py --mark <class> --status skipped --reason …) and re-run "
                  "scripts/close.py, before concluding — empty is not clean.")
        if recon_depth_errors:
            print("A live host was shallow-crawled, not mapped => run the missing content-discovery discovery "
                  "rung(s) (dir/file brute-force · build-artifact probe · historical URLs · param-mining · "
                  "recursive mount) and declare each in content-discovery/recon_depth.json (ran+evidence, or "
                  "an explicit blocker/skip reason), before concluding.")
        if recon_source_errors:
            print("An OSINT / host-discovery source partially failed green (a subdomain enumerator that found "
                  "a fraction of the surface, a CT/passive-DNS pull empty on a registered apex, a degraded-tool "
                  "source with no fallback) => re-run the source (fix its config / a silent rate-limit), record "
                  "its result_count + args_fingerprint in osint.json / host_discovery.json source_provenance, or "
                  "record an explicit blocker — empty is not clean.")
        if subdomain_errors:
            print("An enumerated subdomain silently vanished from the surface ledger => resolve/probe it (a "
                  "live host enters the ledger), mark it out_of_scope with a reason, or record an explicit "
                  "non-live disposition (route it back to host-discovery for a follow-up probe), before "
                  "concluding.")
        if recon_converge_errors:
            print("A recon feeder's output (js-analysis endpoints/params, a live host, a content-discovery "
                  "script, an OSINT subdomain) was never propagated to the next feeder => re-run that feeder "
                  "seeded with the unpropagated items (python scripts/recon_converge.py --engagement <dir> "
                  "lists them) so recon reaches a cross-feeder fixpoint before concluding — recon ran once, "
                  "not to a fixpoint.")
        if objective_errors:
            print("A declared engagement objective (the client's stated question) was never answered => map an "
                  "accepted finding to it (finding.objective_ref / objective.maps_to), or record a "
                  "receipt-backed answer in reviews/objective_answers.json (the honest negative close), before "
                  "reporting — objectives only ADD a proof-gap, they never narrow the hunt.")
        if fp_control_errors:
            print("A false-positive rejection cites no negative/in-path control => DOWNGRADE it to "
                  "rejection_class open-proof-gap (recall-safe, surfaced), or cite the negative-control "
                  "artifact / decisive control note that disproves it, before reporting.")
        if reviewer_xmodel_errors:
            print("An accepted High/Critical or composite finding cannot be shown to have a CROSS-MODEL "
                  "reviewer vs the executor (a same-model collapse, or the reviewer axis was never recorded) "
                  "=> re-review it on a reviewer of a different family than the executor and record the "
                  "dispatch (scripts/model_ledger.py record --role reviewer), and hold it at needs-evidence / "
                  "open-proof-gap until that cross-model re-review lands — never drop it.")
        if provenance_errors:
            print("Provenance verification failed => re-run attestation at close (redstrike close / launcher "
                  "teardown runs scripts/provenance.py --attest) after the verdicts and model ledger are final; "
                  "do not edit attested verdict/ledger files post-close. Run `python scripts/provenance.py "
                  "--verify --engagement <dir>` for the exact mismatches.")
        if workflow_pin_errors:
            print("Workflow pin drift => the skills/agents/policy changed after the engagement started. "
                  "Review the drift (redstrike workflow verify <eng>), then re-pin explicitly with "
                  "`redstrike workflow pin <eng> --force` if the change is intentional, before reporting.")
        if mcp_pin_errors:
            print("MCP pin drift => a governed MCP server config or tool description/schema changed after "
                  "approval. Review the change and re-approve explicitly (`redstrike mcp approve <eng> "
                  "--server <name>`) before relying on the server.")
        if objective_dag_errors:
            print("The objective DAG is inconsistent or a revoked fact blocked a dependent objective => fix "
                  "the DAG (scripts/objective_dag.py check) or re-drive/unblock the objective with fresh "
                  "supporting evidence before reporting.")
    return gate_ok


def main() -> None:
    # A real run may land on a console/pipe using a legacy codepage (Windows cp1252) that can't encode
    # the status glyphs this gate prints (⚠/✗/ℹ); make stdout UTF-8 so it never dies on a UnicodeEncodeError.
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:  # noqa: BLE001 — older/replaced streams may lack reconfigure; printing stays best-effort
        pass
    ap = argparse.ArgumentParser(description="Redstrike mechanical completion gate.")
    ap.add_argument("--skill", help="skill dir containing review.md")
    ap.add_argument("--review", help="path to review.md (overrides --skill)")
    ap.add_argument("--out", help="engagement output dir to verify (per-skill mode)")
    ap.add_argument("--engagement", help="engagement dir for consolidated-layout validation")
    ap.add_argument("--json", action="store_true", dest="as_json", help="machine-readable output")
    args = ap.parse_args()

    if args.engagement:
        ok = validate_engagement(Path(args.engagement), args.as_json)
        sys.exit(0 if ok else 2)

    if not args.out:
        ap.error("--out is required in per-skill mode (or use --engagement)")

    if args.review:
        review_path = Path(args.review)
    elif args.skill:
        review_path = Path(args.skill) / "review.md"
    else:
        ap.error("need --skill or --review")

    out = Path(args.out)
    manifest = load_manifest(review_path)

    results = []
    for a in manifest["artifacts"]:
        required = a.get("required", True)
        passed, detail = check_artifact(a, out)
        results.append({"id": a.get("id"), "path": a.get("path"),
                        "required": required, "passed": passed, "detail": detail})

    failed_required = [r for r in results if r["required"] and not r["passed"]]
    passed = [r for r in results if r["passed"]]
    optional_failed = [r for r in results if not r["required"] and not r["passed"]]

    if args.as_json:
        print(json.dumps({"skill": manifest.get("skill"), "out": str(out),
                          "pass": not failed_required, "results": results}, indent=2))
    else:
        print(f"# Completion review -- {manifest.get('skill', '?')}  (out: {out})")
        for r in results:
            box = "x" if r["passed"] else " "
            opt = "" if r["required"] else "  (optional)"
            print(f"- [{box}] {r['id']}  {r['path']}{opt}  -- {r['detail']}")
        verdict = "PASS" if not failed_required else "FAIL"
        tail = f"; {len(optional_failed)} optional skipped" if optional_failed else ""
        print(f"\n{verdict}: {len(passed)}/{len(results)} passed; "
              f"{len(failed_required)} required failure(s){tail}.")
        if failed_required:
            print("Any failed box => re-run that step (see checklist.md).")

    sys.exit(0 if not failed_required else 2)


if __name__ == "__main__":
    main()
