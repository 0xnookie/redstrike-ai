#!/usr/bin/env python3
"""kill_chain.py -- governed, append-only kill-chain / attack-path recorder.

During an AUTHORIZED engagement this records post-exploitation progression as append-only,
secret-REDACTED JSON-lines at ``<engagement>/runtime/kill_chain.jsonl`` and projects that
progression onto the project's EXISTING objective graph (``scripts/objective_dag.py``) as a
chain of nodes -- so a multi-step compromise (recon -> initial-access -> privilege-escalation ->
lateral-movement -> command-and-control -> exfiltration) becomes an auditable attack path tied to
confirmed findings.

It is a RECORDER / PROJECTION ONLY. It never performs actions, never contacts hosts, never stores
secrets (it redacts them before they hit disk). Every CLI entry point refuses when the engagement
has no signed ``scope.yaml`` (mirrors ``scripts/engage_container.py``).

Each recorded step is projected onto the objective DAG as a node of ``kind="kill-chain"``, chained to
the previous step's node via a ``requires`` prerequisite edge; ``link_evidence`` ties a step to its
evidence file when one is given. ``"kill-chain"`` is a first-class ``objective_dag.NODE_KINDS`` member;
as a compatibility fallback (an older objective_dag that predates that kind) this module also registers
it in-process via ``_ensure_kind()`` -- a no-op against a current objective_dag. The DAG projection is
BEST-EFFORT: if objective_dag is unavailable or a projection raises, the jsonl is still written and the
failure is noted in the returned dict.

Stdlib only. CLI:
  python scripts/kill_chain.py record  --engagement <dir> --phase privilege-escalation --technique "..." --host h1
  python scripts/kill_chain.py list    --engagement <dir> [--json]
  python scripts/kill_chain.py summary --engagement <dir> [--json]
  python scripts/kill_chain.py project --engagement <dir> [--json]
"""
from __future__ import annotations

import argparse
import datetime as _dt
import json
import os
import re
import sys
from pathlib import Path

# --- objective_dag import (best-effort) -------------------------------------
# kill_chain.py lives in scripts/ alongside objective_dag.py; ensure that dir is importable whether
# this runs as a script (scripts/ is already sys.path[0]) or is imported from a test that put scripts/
# on the path. If the import fails for any reason, DAG projection is skipped and the jsonl still writes.
_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)
try:  # pragma: no cover - exercised indirectly
    import objective_dag as _dag
except Exception:  # noqa: BLE001 - projection is strictly best-effort
    _dag = None

__all__ = [
    "PHASES", "phase_index", "chain_path", "record_step", "load_steps",
    "summary", "to_dag", "main",
]

# ATT&CK enterprise tactic order (the fixed kill-chain ordering, per the shared contract).
PHASES = (
    "recon",
    "initial-access",
    "execution",
    "privilege-escalation",
    "defense-evasion",
    "credential-access",
    "discovery",
    "lateral-movement",
    "collection",
    "command-and-control",
    "exfiltration",
    "impact",
)

CHAIN_REL = "runtime/kill_chain.jsonl"

# The objective-DAG node kind every projected step carries.
_KIND = "kill-chain"
# Bounded retries when a projection write races another writer (objective_dag RevisionConflict).
_DAG_RETRIES = 4

_MASK = "[REDACTED]"


# --- secret redaction -------------------------------------------------------
# A kill-chain note / technique can easily carry a captured credential, token or key. We strip those
# BEFORE anything reaches disk. Over-redaction is acceptable here (a recorder must never persist a
# secret); evidence_ref / finding_id are references, not free text, and are left intact.
_SENS_KEYS = (
    r"pass(?:words?|wd|phrase)?|pwd|secret[_-]?keys?|secrets?|tokens?|api[_-]?keys?|apikey|"
    r"access[_-]?keys?|private[_-]?keys?|client[_-]?secret|refresh[_-]?token|id[_-]?token|"
    r"auth(?:orization)?|bearer|credentials?|creds?|session(?:[_-]?id)?|sessionid|cookie|"
    r"passcode|otp|pin|x-api-key"
)


def _kv_sub(m: "re.Match") -> str:
    return f"{m.group('k')}={_MASK}"


# Each entry is (compiled regex, replacement) applied in order. Specific/structured patterns first,
# then the generic high-entropy catch-all, so a labelled secret is masked wholesale.
_REDACTORS = [
    # key=value / key: value / "key": "value" (sensitive key names)
    (re.compile(r'(?i)(?P<k>\b(?:' + _SENS_KEYS + r'))["\']?\s*[:=]\s*'
                r'(?P<q>["\']?)(?P<v>[^\s"\',;&]+)(?P=q)'), _kv_sub),
    # HTTP auth schemes
    (re.compile(r'(?i)\bBearer\s+[A-Za-z0-9._\-+/=]+'), "Bearer " + _MASK),
    (re.compile(r'(?i)\bBasic\s+[A-Za-z0-9+/=]{8,}'), "Basic " + _MASK),
    # JWT (header.payload.signature)
    (re.compile(r'\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}'), _MASK),
    # AWS-style access-key ids
    (re.compile(r'\b(?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA|ANVA|AIPA)[0-9A-Z]{12,}\b'), _MASK),
    # common vendor token prefixes
    (re.compile(r'\b(?:sk|pk|rk)-[A-Za-z0-9]{10,}\b'), _MASK),
    (re.compile(r'\bgh[pousr]_[A-Za-z0-9]{20,}\b'), _MASK),
    (re.compile(r'\bgithub_pat_[A-Za-z0-9_]{20,}\b'), _MASK),
    (re.compile(r'\bxox[baprs]-[A-Za-z0-9-]{10,}\b'), _MASK),
    (re.compile(r'\bAIza[0-9A-Za-z_\-]{20,}\b'), _MASK),
    # long hex blob (hashes, keys)
    (re.compile(r'\b[0-9a-fA-F]{32,}\b'), _MASK),
    # generic high-entropy token: >=20 chars from a base64-ish alphabet that contains a digit
    # (the digit requirement spares ordinary long words / dotted hostnames).
    (re.compile(r'\b(?=[A-Za-z0-9+/_=-]*[0-9])[A-Za-z0-9+/_=-]{20,}\b'), _MASK),
]


def _redact(text) -> str:
    """Mask credential-shaped substrings in free text before it is persisted."""
    s = str(text or "")
    for rx, repl in _REDACTORS:
        s = rx.sub(repl, s)
    return s


# --- primitives -------------------------------------------------------------
def _now() -> str:
    return _dt.datetime.now(_dt.timezone.utc).isoformat()


def phase_index(phase) -> int:
    """Return the fixed ATT&CK-order index of ``phase``; raises ValueError for an unknown phase."""
    try:
        return PHASES.index(str(phase))
    except ValueError:
        raise ValueError(f"unknown kill-chain phase {phase!r}; must be one of {list(PHASES)}") from None


def chain_path(eng) -> Path:
    return Path(eng) / CHAIN_REL


def _node_id(seq: int) -> str:
    """Stable, DAG-id-safe node id for the Nth (1-based) step. Deterministic => idempotent backfill."""
    return f"KC-{int(seq):04d}"


def _claim(rec: dict) -> str:
    """Build a non-empty node claim from a (already-redacted) step record."""
    phase = rec.get("phase") or "?"
    tech = (rec.get("technique") or "").strip()
    host = (rec.get("host") or "").strip()
    status = (rec.get("status") or "").strip()
    base = f"{phase}: {tech}" if tech else str(phase)
    if host:
        base += f" @ {host}"
    if status:
        base += f" [{status}]"
    return base or str(phase)


def _append_jsonl(path: Path, rec: dict) -> None:
    """Append ONE line; never rewrites prior lines (the log is append-only)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(rec, sort_keys=True, ensure_ascii=False) + "\n")


def load_steps(eng) -> list:
    """Read every recorded step (in order). Missing file -> []; a corrupt line is skipped."""
    p = chain_path(eng)
    if not p.is_file():
        return []
    out = []
    for line in p.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict):
            out.append(obj)
    return out


# --- objective-DAG projection (best-effort) ---------------------------------
def _ensure_kind() -> None:
    """Ensure ``kill-chain`` is an accepted objective_dag node kind for this process.

    ``"kill-chain"`` is a first-class member of ``objective_dag.NODE_KINDS`` on disk, so this is
    normally a no-op. It remains as a COMPATIBILITY FALLBACK: against an older objective_dag that
    predates the kind, it extends the in-memory tuple once (mutating only this process's imported
    module object, no file written) so add_node / link_evidence / validate_graph still accept the
    projected kill-chain nodes."""
    if _dag is not None and _KIND not in _dag.NODE_KINDS:
        _dag.NODE_KINDS = tuple(_dag.NODE_KINDS) + (_KIND,)


def _add_with_retry(eng, node_id: str, claim: str, requires):
    """add_node with a bounded retry on RevisionConflict (a concurrent writer moved the graph)."""
    attempt = 0
    while True:
        try:
            return _dag.add_node(eng, node_id, _KIND, claim, requires=requires, status="open")
        except _dag.RevisionConflict:
            # Either another writer already created this node, or the write raced -- reload and decide.
            existing = _dag.get_node(eng, node_id)
            if existing is not None:
                return existing
            attempt += 1
            if attempt > _DAG_RETRIES:
                raise


def _project_one(eng, seq: int, rec: dict) -> dict:
    """Project one step (its 1-based ``seq``) onto the DAG. Pure best-effort; returns a status dict."""
    node_id = _node_id(seq)
    info = {"enabled": True, "ok": False, "node_id": node_id, "created": False,
            "linked": False, "error": None}
    try:
        _ensure_kind()
        prev_id = _node_id(seq - 1) if seq > 1 else None
        requires = [prev_id] if (prev_id and _dag.get_node(eng, prev_id) is not None) else []
        if _dag.get_node(eng, node_id) is None:
            _add_with_retry(eng, node_id, _claim(rec), requires)
            info["created"] = True
        ref = rec.get("evidence_ref")
        if ref:
            node = _dag.get_node(eng, node_id) or {}
            if ref not in (node.get("evidence_refs") or []):
                try:
                    _dag.link_evidence(eng, node_id, ref)
                    info["linked"] = True
                except Exception as e:  # noqa: BLE001 - evidence linkage is best-effort
                    info["evidence_error"] = f"{type(e).__name__}: {e}"
            else:
                info["linked"] = True
        info["ok"] = True
    except Exception as e:  # noqa: BLE001 - projection must never break the recorder
        info["error"] = f"{type(e).__name__}: {e}"
    return info


def record_step(eng, *, phase, technique, host, status="attempted", evidence_ref=None,
                finding_id=None, note="", dag=True) -> dict:
    """Record ONE kill-chain step.

    Validates ``phase`` against PHASES (an unknown phase raises ValueError and is NOT recorded),
    REDACTS secrets in ``technique`` / ``host`` / ``note``, appends a JSON line to the append-only log,
    then (unless ``dag`` is False or objective_dag is unavailable) projects the step onto the objective
    DAG as a ``kill-chain`` node chained to the previous step. Returns the stored record plus a ``dag``
    sub-dict describing the (best-effort) projection outcome."""
    if str(phase) not in PHASES:
        raise ValueError(f"unknown kill-chain phase {phase!r}; must be one of {list(PHASES)}")
    rec = {
        "ts": _now(),
        "phase": str(phase),
        "phase_index": phase_index(phase),
        "technique": _redact(technique),
        "host": _redact(host),
        "status": str(status or "attempted"),
        "evidence_ref": (str(evidence_ref) if evidence_ref else None),
        "finding_id": (str(finding_id) if finding_id else None),
        "note": _redact(note),
    }
    _append_jsonl(chain_path(eng), rec)

    result = dict(rec)
    if not dag:
        result["dag"] = {"enabled": False, "reason": "dag=False"}
        return result
    if _dag is None:
        result["dag"] = {"enabled": False, "reason": "objective_dag unavailable"}
        return result
    seq = len(load_steps(eng))  # 1-based index of the step just appended
    result["dag"] = _project_one(eng, seq, rec)
    return result


def summary(eng) -> dict:
    """Return {phases_reached, step_count, by_phase, hosts, latest} for the recorded chain."""
    steps = load_steps(eng)
    by_phase: dict = {}
    hosts: list = []
    seen: set = set()
    present: set = set()
    for s in steps:
        ph = s.get("phase")
        if ph:
            by_phase[ph] = by_phase.get(ph, 0) + 1
            present.add(ph)
        h = s.get("host")
        if h and h not in seen:
            seen.add(h)
            hosts.append(h)
    return {
        "phases_reached": [p for p in PHASES if p in present],
        "step_count": len(steps),
        "by_phase": by_phase,
        "hosts": sorted(hosts),
        "latest": steps[-1] if steps else None,
    }


def to_dag(eng) -> dict:
    """Idempotently (re)project EVERY recorded step onto the objective DAG.

    Node ids are derived from each step's stable 1-based position, so re-running does not duplicate
    nodes (an existing node is skipped). Consecutive steps are chained via ``requires`` edges. Returns
    a summary dict; a per-step projection failure is collected, never raised."""
    result = {"enabled": _dag is not None, "created": 0, "skipped": 0, "nodes": [], "errors": []}
    if _dag is None:
        result["reason"] = "objective_dag unavailable"
        return result
    for i, rec in enumerate(load_steps(eng), start=1):
        info = _project_one(eng, i, rec)
        result["nodes"].append(info["node_id"])
        if info.get("error"):
            result["errors"].append({"node_id": info["node_id"], "error": info["error"]})
        elif info.get("created"):
            result["created"] += 1
        else:
            result["skipped"] += 1
    return result


# --- CLI --------------------------------------------------------------------
def _add_common(p: argparse.ArgumentParser) -> None:
    p.add_argument("--engagement", required=True, help="engagement directory (must contain scope.yaml)")
    p.add_argument("--json", action="store_true", dest="as_json")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        prog="kill_chain",
        description="Governed kill-chain / attack-path recorder (append-only, secret-redacted; "
                    "projects onto the objective DAG).")
    sub = ap.add_subparsers(dest="cmd")

    pr = sub.add_parser("record", help="record one kill-chain step")
    _add_common(pr)
    pr.add_argument("--phase", required=True, help="ATT&CK tactic: " + ", ".join(PHASES))
    pr.add_argument("--technique", default="")
    pr.add_argument("--host", default="")
    pr.add_argument("--status", default="attempted")
    pr.add_argument("--evidence-ref", dest="evidence_ref", default=None,
                    help="engagement-relative evidence file to link on the DAG node")
    pr.add_argument("--finding-id", dest="finding_id", default=None)
    pr.add_argument("--note", default="")
    pr.add_argument("--no-dag", action="store_true", help="do not project onto the objective DAG")

    _add_common(sub.add_parser("list", help="list recorded steps"))
    _add_common(sub.add_parser("summary", help="summarize the kill chain"))
    _add_common(sub.add_parser("project", help="(re)project all steps onto the objective DAG (idempotent)"))

    args = ap.parse_args(argv)
    if not args.cmd:
        ap.error("a subcommand is required (record/list/summary/project)")

    eng = Path(args.engagement)
    if not eng.is_dir():
        print(f"error: engagement dir not found: {eng}", file=sys.stderr)
        return 2
    if not (eng / "scope.yaml").is_file():
        print(f"error: {eng / 'scope.yaml'} missing -- initialize/sign the engagement first",
              file=sys.stderr)
        return 2

    try:
        if args.cmd == "record":
            res = record_step(eng, phase=args.phase, technique=args.technique, host=args.host,
                              status=args.status, evidence_ref=args.evidence_ref,
                              finding_id=args.finding_id, note=args.note, dag=not args.no_dag)
            if args.as_json:
                print(json.dumps(res, indent=2, sort_keys=True))
            else:
                d = res.get("dag", {})
                dag_state = "skipped" if not d.get("enabled") else ("ok" if d.get("ok") else "failed")
                print(f"recorded [{res['phase']}] {res['technique'] or '-'} @ "
                      f"{res['host'] or '-'} ({res['status']}); dag={dag_state}")
            return 0
        if args.cmd == "list":
            steps = load_steps(eng)
            if args.as_json:
                print(json.dumps(steps, indent=2, sort_keys=True))
            elif not steps:
                print("(no steps recorded)")
            else:
                for i, s in enumerate(steps, 1):
                    print(f"{i:3d}. [{s.get('phase')}] {s.get('technique') or '-'} @ "
                          f"{s.get('host') or '-'} ({s.get('status')})")
            return 0
        if args.cmd == "summary":
            sm = summary(eng)
            if args.as_json:
                print(json.dumps(sm, indent=2, sort_keys=True))
            else:
                print(f"steps={sm['step_count']} phases_reached={sm['phases_reached']} "
                      f"hosts={sm['hosts']}")
            return 0
        if args.cmd == "project":
            res = to_dag(eng)
            if args.as_json:
                print(json.dumps(res, indent=2, sort_keys=True))
            else:
                print(f"projected: created={res.get('created')} skipped={res.get('skipped')} "
                      f"errors={len(res.get('errors', []))}"
                      + ("" if res.get("enabled") else f" ({res.get('reason')})"))
            return 0
    except (ValueError, KeyError, OSError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
