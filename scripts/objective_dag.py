#!/usr/bin/env python3
"""objective_dag.py -- versioned, revision-checked objective/evidence DAG.

A lightweight stdlib JSON graph (``<engagement>/runtime/objective_dag.json``) that records how an
engagement's objectives depend on facts / hypotheses / evidence / findings:

  * **Stable ids + revisions.** Every node carries a per-node monotonic ``revision``; every mutation
    is compare-and-swap (``expected_revision``) and draws a ``RevisionConflict`` when another writer
    moved the node first. The document also carries a graph-level ``revision``.
  * **AND/OR prerequisites.** ``requires`` = all prerequisite ids must remain available; ``requires_any``
    = at least one must remain available. Cycles are rejected.
  * **Typed outcomes tied to evidence.** ``outcome`` is a closed typed object (result enum +
    expected/observed + evidence_refs); top-level ``evidence_refs`` and outcome refs must be
    engagement-relative existing files (no path traversal) when validated with an engagement.
  * **Transitive blocking on revocation.** Revoking a fact/evidence node marks every dependent
    blocked (recursively): a minimum-required prereq revoked/blocked/refuted blocks dependents, and a
    ``requires_any`` group blocks when every alternative is unavailable. A blocked node cannot be
    claimed ``supported``/``achieved`` (``validate_graph`` rejects that contradiction).

This is an additive provenance/order artifact: the existing coverage/surface/findings ledgers stay
authoritative. The completion gate calls ``validate_graph`` / ``blocked_objectives`` when the file
exists.

Stdlib only. CLI:
  python scripts/objective_dag.py show  --engagement <dir> [--json]
  python scripts/objective_dag.py check --engagement <dir> [--json]
  python scripts/objective_dag.py add   --engagement <dir> --id OBJ-1 --kind objective --claim "..."
  python scripts/objective_dag.py revoke --engagement <dir> --id FACT-1 --reason "refuted"
"""
from __future__ import annotations

import argparse
import datetime as _dt
import json
import os
import re
import tempfile
from pathlib import Path

SCHEMA_VERSION = 1
DAG_REL = "runtime/objective_dag.json"
NODE_KINDS = ("objective", "fact", "hypothesis", "evidence", "finding", "conclusion", "task",
              "kill-chain")
NODE_STATUSES = ("open", "supported", "refuted", "blocked", "achieved", "revoked")
SUPPORTED_STATUSES = frozenset({"supported", "achieved"})
UNAVAILABLE_STATUSES = frozenset({"revoked", "blocked", "refuted"})
OUTCOME_RESULTS = frozenset({"observed", "confirmed", "refuted", "inconclusive", "success", "failure"})
_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")


class DagError(ValueError):
    """Invalid graph operation / shape."""


class RevisionConflict(DagError):
    """Compare-and-swap failure: the node/document changed since the caller read it."""


def _now() -> str:
    return _dt.datetime.now(_dt.timezone.utc).isoformat()


def dag_path(engagement_dir) -> Path:
    return Path(engagement_dir) / DAG_REL


def empty_graph(engagement_dir) -> dict:
    return {
        "version": SCHEMA_VERSION,
        "engagement": Path(engagement_dir).resolve().name,
        "revision": 0,
        "created_at": _now(),
        "updated_at": _now(),
        "nodes": {},
    }


def _atomic_write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        os.replace(tmp, path)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def load_graph(engagement_dir, *, strict: bool = True) -> dict:
    """Load the engagement DAG; missing file -> empty graph. Corrupt/shape-bad -> DagError."""
    eng = Path(engagement_dir).resolve()
    p = dag_path(eng)
    if not p.is_file():
        return empty_graph(eng)
    try:
        doc = json.loads(p.read_text(encoding="utf-8"))
    except Exception as e:
        raise DagError(f"objective_dag.json unreadable ({type(e).__name__})") from e
    if not isinstance(doc, dict) or not isinstance(doc.get("nodes"), dict):
        raise DagError("objective_dag.json has an invalid shape (expected object with nodes{})")
    doc.setdefault("version", SCHEMA_VERSION)
    doc.setdefault("engagement", eng.name)
    doc.setdefault("revision", 0)
    if strict:
        errs = validate_graph(doc, eng, require_evidence_exists=True)
        if errs:
            raise DagError("invalid objective DAG: " + "; ".join(errs[:5]))
    return doc


def save_graph(engagement_dir, doc: dict) -> Path:
    eng = Path(engagement_dir).resolve()
    doc = dict(doc)
    doc["version"] = SCHEMA_VERSION
    doc.setdefault("engagement", eng.name)
    doc["updated_at"] = _now()
    p = dag_path(eng)
    _atomic_write(p, json.dumps(doc, indent=2, sort_keys=True) + "\n")
    return p


# --- validation helpers ------------------------------------------------------
def _safe_rel_ref(eng: Path | None, ref: str) -> str | None:
    """Validate an engagement-relative evidence ref; returns an error string or None."""
    s = str(ref or "").strip()
    if not s:
        return "empty evidence_ref"
    if os.path.isabs(s) or re.match(r"^[A-Za-z]:[\\/]", s):
        return f"evidence_ref must be engagement-relative, not absolute: {s!r}"
    norm = s.replace("\\", "/")
    if ".." in norm.split("/"):
        return f"evidence_ref escapes the engagement (path traversal): {s!r}"
    if eng is not None:
        p = (eng / norm).resolve()
        try:
            p.relative_to(eng.resolve())
        except Exception:
            return f"evidence_ref resolves outside the engagement: {s!r}"
        if not p.is_file():
            return f"evidence_ref does not exist: {s!r}"
        try:
            if p.stat().st_size == 0:
                return f"evidence_ref is an empty file: {s!r}"
        except OSError:
            return f"evidence_ref unreadable: {s!r}"
    return None


def _validate_outcome(eng: Path | None, outcome, node_id: str) -> list[str]:
    errs: list[str] = []
    if outcome is None:
        return errs
    if not isinstance(outcome, dict):
        return [f"{node_id}: outcome must be an object"]
    extra = set(outcome) - {"result", "expected", "observed", "evidence_refs", "note"}
    if extra:
        errs.append(f"{node_id}: outcome has unexpected key(s) {sorted(extra)}")
    res = str(outcome.get("result") or "").strip().lower()
    if res not in OUTCOME_RESULTS:
        errs.append(f"{node_id}: outcome.result must be one of {sorted(OUTCOME_RESULTS)}")
    for k in ("expected", "observed", "note"):
        if k in outcome and not isinstance(outcome[k], str):
            errs.append(f"{node_id}: outcome.{k} must be a string")
    refs = outcome.get("evidence_refs")
    if refs is not None:
        if not isinstance(refs, list) or not all(isinstance(r, str) for r in refs):
            errs.append(f"{node_id}: outcome.evidence_refs must be a list of strings")
        else:
            for r in refs:
                bad = _safe_rel_ref(eng, r)
                if bad:
                    errs.append(f"{node_id}: outcome.{bad}")
    return errs


def _prereq_unavailable(doc: dict, prereq_id: str) -> bool:
    n = (doc.get("nodes") or {}).get(prereq_id)
    if not isinstance(n, dict):
        return True
    return str(n.get("status") or "").lower() in UNAVAILABLE_STATUSES


def _prereqs_failed(doc: dict, node: dict) -> list[str]:
    """IDs of blocking prerequisites for `node` (required-unavailable + all-of-any unavailable)."""
    bad: list[str] = []
    for p in node.get("requires") or []:
        if _prereq_unavailable(doc, p):
            bad.append(p)
    any_ids = list(node.get("requires_any") or [])
    if any_ids and all(_prereq_unavailable(doc, p) for p in any_ids):
        bad.extend(any_ids)
    return sorted(set(bad))


def _cycle_errors(doc: dict) -> list[str]:
    nodes = doc.get("nodes") or {}
    errors: list[str] = []
    color: dict[str, int] = {}

    def visit(nid: str, stack: list[str]) -> None:
        color[nid] = 1
        node = nodes.get(nid) or {}
        for p in list(node.get("requires") or []) + list(node.get("requires_any") or []):
            if p not in nodes:
                continue
            if color.get(p) == 1:
                errors.append("prerequisite cycle: " + " -> ".join(stack + [nid, p]))
            elif color.get(p, 0) == 0:
                visit(p, stack + [nid])
        color[nid] = 2

    for nid in sorted(nodes):
        if color.get(nid, 0) == 0:
            visit(nid, [])
    return errors


def validate_graph(doc: dict, engagement_dir=None, *, require_evidence_exists: bool = True) -> list[str]:
    """Return a list of integrity errors for a DAG document ([] == valid). Pure-ish."""
    eng = Path(engagement_dir).resolve() if engagement_dir is not None else None
    errs: list[str] = []
    if not isinstance(doc, dict):
        return ["objective DAG must be a JSON object"]
    if doc.get("version") != SCHEMA_VERSION:
        errs.append(f"version must be {SCHEMA_VERSION} (got {doc.get('version')!r})")
    nodes = doc.get("nodes")
    if not isinstance(nodes, dict):
        return errs + ["nodes must be an object keyed by node id"]
    for nid, node in nodes.items():
        if not isinstance(node, dict):
            errs.append(f"node {nid!r} must be an object")
            continue
        if str(node.get("id") or "") != str(nid):
            errs.append(f"node key {nid!r} does not match node.id {node.get('id')!r}")
        if not _ID_RE.match(str(nid)):
            errs.append(f"invalid node id {nid!r}")
        kind = str(node.get("kind") or "").lower()
        if kind not in NODE_KINDS:
            errs.append(f"{nid}: kind must be one of {list(NODE_KINDS)}")
        status = str(node.get("status") or "").lower()
        if status not in NODE_STATUSES:
            errs.append(f"{nid}: status must be one of {list(NODE_STATUSES)}")
        if not str(node.get("claim") or "").strip():
            errs.append(f"{nid}: claim must be a non-empty string")
        if not isinstance(node.get("revision"), int) or node.get("revision", 0) < 1:
            errs.append(f"{nid}: revision must be a positive integer")
        for key in ("requires", "requires_any", "evidence_refs"):
            val = node.get(key, [])
            if not isinstance(val, list) or not all(isinstance(x, str) and x.strip() for x in val):
                errs.append(f"{nid}: {key} must be a list of non-empty strings")
        for p in list(node.get("requires") or []) + list(node.get("requires_any") or []):
            if p not in nodes:
                errs.append(f"{nid}: prerequisite id {p!r} does not exist")
            elif p == nid:
                errs.append(f"{nid}: node cannot depend on itself")
        if eng is not None or not require_evidence_exists:
            for ref in node.get("evidence_refs") or []:
                bad = _safe_rel_ref(eng if require_evidence_exists else None, ref)
                if bad:
                    errs.append(f"{nid}: {bad}")
        errs.extend(_validate_outcome(eng if require_evidence_exists else None,
                                      node.get("outcome"), nid))
        # a supported/achieved node cannot rest on unavailable prerequisites
        if status in SUPPORTED_STATUSES:
            bad = _prereqs_failed(doc, node)
            if bad:
                errs.append(f"{nid}: status '{status}' is contradicted by unavailable prerequisite(s) "
                            f"{', '.join(bad)}")
    errs.extend(_cycle_errors(doc))
    return errs


# --- mutations (compare-and-swap) -------------------------------------------
def _check_id(node_id: str) -> str:
    nid = str(node_id or "").strip()
    if not _ID_RE.match(nid):
        raise DagError(f"invalid node id {node_id!r} (must match {_ID_RE.pattern})")
    return nid


def _clean_ids(values) -> list[str]:
    if values is None:
        return []
    if isinstance(values, str):
        values = [v.strip() for v in values.split(",") if v.strip()]
    out, seen = [], set()
    for v in values:
        s = str(v).strip()
        if s and s not in seen:
            seen.add(s)
            out.append(s)
    return out


def _check_refs(eng: Path, refs) -> list[str]:
    out = _clean_ids(refs)
    for r in out:
        bad = _safe_rel_ref(eng, r)
        if bad:
            raise DagError(bad)
    return out


def get_node(engagement_dir, node_id: str) -> dict | None:
    doc = load_graph(engagement_dir, strict=False)
    n = (doc.get("nodes") or {}).get(str(node_id))
    return n if isinstance(n, dict) else None


def add_node(engagement_dir, node_id: str, kind: str, claim: str, *,
             requires=None, requires_any=None, evidence_refs=None, outcome=None,
             status: str = "open", expected_revision: int | None = 0, actor: str | None = None) -> dict:
    """Create a node with revision 1 (expected_revision must be 0/None for a new node)."""
    eng = Path(engagement_dir).resolve()
    nid = _check_id(node_id)
    kind_l = str(kind or "").strip().lower()
    if kind_l not in NODE_KINDS:
        raise DagError(f"kind must be one of {list(NODE_KINDS)}")
    status_l = str(status or "open").strip().lower()
    if status_l not in NODE_STATUSES or status_l in ("revoked", "blocked"):
        raise DagError(f"new node status must be one of {[s for s in NODE_STATUSES if s not in ('revoked','blocked')]}")
    if not str(claim or "").strip():
        raise DagError("claim must be a non-empty string")
    req = _clean_ids(requires)
    req_any = _clean_ids(requires_any)
    refs = _check_refs(eng, evidence_refs)
    doc = load_graph(eng, strict=False)
    nodes = doc["nodes"]
    if nid in nodes:
        raise RevisionConflict(
            f"node {nid!r} already exists at revision {nodes[nid].get('revision')} -- use update_node")
    if expected_revision not in (0, None):
        raise RevisionConflict(f"node {nid!r} is new; expected_revision must be 0/None")
    for p in req + req_any:
        if p not in nodes:
            raise DagError(f"prerequisite id {p!r} does not exist (add it first)")
        if p == nid:
            raise DagError("node cannot depend on itself")
    errs = _validate_outcome(eng, outcome, nid)
    if errs:
        raise DagError("; ".join(errs))
    now = _now()
    node = {
        "id": nid, "kind": kind_l, "claim": str(claim).strip(), "status": status_l,
        "revision": 1, "requires": req, "requires_any": req_any, "evidence_refs": refs,
        "outcome": outcome, "created_at": now, "updated_at": now,
    }
    if actor:
        node["created_by"] = str(actor)
    nodes[nid] = {k: v for k, v in node.items() if v is not None}
    if status_l in SUPPORTED_STATUSES:
        bad = _prereqs_failed(doc, nodes[nid])
        if bad:
            raise DagError(f"{nid}: cannot set status {status_l!r}; unavailable prerequisite(s): {', '.join(bad)}")
    doc["revision"] = int(doc.get("revision") or 0) + 1
    save_graph(eng, doc)
    return nodes[nid]


def update_node(engagement_dir, node_id: str, *, expected_revision: int,
                status: str | None = None, claim: str | None = None, outcome="__unset__",
                evidence_refs=None, requires=None, requires_any=None, actor: str | None = None) -> dict:
    """Compare-and-swap update; expected_revision must equal the node's current revision."""
    eng = Path(engagement_dir).resolve()
    doc = load_graph(eng, strict=False)
    nodes = doc.get("nodes") or {}
    nid = _check_id(node_id)
    if nid not in nodes:
        raise KeyError(f"node {nid!r} not found")
    node = dict(nodes[nid])
    if expected_revision is None or int(expected_revision) != int(node.get("revision", 0)):
        raise RevisionConflict(
            f"node {nid!r} is at revision {node.get('revision')}, expected {expected_revision}")
    if claim is not None:
        if not str(claim).strip():
            raise DagError("claim must be a non-empty string")
        node["claim"] = str(claim).strip()
    if status is not None:
        sl = str(status).strip().lower()
        if sl not in NODE_STATUSES:
            raise DagError(f"status must be one of {list(NODE_STATUSES)}")
        node["status"] = sl
    if requires is not None:
        req = _clean_ids(requires)
        for p in req:
            if p not in nodes:
                raise DagError(f"prerequisite id {p!r} does not exist")
        node["requires"] = req
    if requires_any is not None:
        ra = _clean_ids(requires_any)
        for p in ra:
            if p not in nodes:
                raise DagError(f"prerequisite id {p!r} does not exist")
        node["requires_any"] = ra
    if evidence_refs is not None:
        node["evidence_refs"] = _check_refs(eng, evidence_refs)
    if outcome != "__unset__":
        errs = _validate_outcome(eng, outcome, nid)
        if errs:
            raise DagError("; ".join(errs))
        if outcome is None:
            node.pop("outcome", None)
        else:
            node["outcome"] = outcome
    if any(p == nid for p in list(node.get("requires") or []) + list(node.get("requires_any") or [])):
        raise DagError("node cannot depend on itself")
    if str(node.get("status") or "").lower() in SUPPORTED_STATUSES:
        bad = _prereqs_failed(doc, node)
        if bad:
            raise DagError(f"{nid}: cannot set status {node['status']!r}; unavailable prerequisite(s): "
                           f"{', '.join(bad)}")
    node["revision"] = int(node.get("revision") or 0) + 1
    node["updated_at"] = _now()
    if actor:
        node["updated_by"] = str(actor)
    nodes[nid] = node
    doc["revision"] = int(doc.get("revision") or 0) + 1
    if str(node.get("status") or "").lower() == "revoked":
        _propagate_blocking(doc)
    errs = validate_graph(doc, eng)
    if errs:
        raise DagError("update would corrupt the DAG: " + "; ".join(errs[:5]))
    save_graph(eng, doc)
    return node


def link_evidence(engagement_dir, node_id: str, evidence_ref: str, *,
                  expected_revision: int | None = None, actor: str | None = None) -> dict:
    eng = Path(engagement_dir).resolve()
    ref = str(evidence_ref or "").strip()
    bad = _safe_rel_ref(eng, ref)
    if bad:
        raise DagError(bad)
    doc = load_graph(eng, strict=False)
    nid = _check_id(node_id)
    node = (doc.get("nodes") or {}).get(nid)
    if not isinstance(node, dict):
        raise KeyError(f"node {nid!r} not found")
    if expected_revision is not None and int(expected_revision) != int(node.get("revision", 0)):
        raise RevisionConflict(f"node {nid!r} is at revision {node.get('revision')}, expected {expected_revision}")
    refs = list(node.get("evidence_refs") or [])
    if ref not in refs:
        refs.append(ref)
    return update_node(eng, nid, expected_revision=int(node.get("revision", 0)),
                       evidence_refs=refs, actor=actor)


def _propagate_blocking(doc: dict) -> list[str]:
    """Mark every dependent of an unavailable node 'blocked' transitively. Mutates doc."""
    nodes = doc.get("nodes") or {}
    newly: list[str] = []
    changed = True
    while changed:
        changed = False
        for nid in sorted(nodes):
            node = nodes[nid]
            if not isinstance(node, dict):
                continue
            status = str(node.get("status") or "").lower()
            if status in ("revoked", "blocked"):
                continue
            bad = _prereqs_failed(doc, node)
            if bad:
                node["previous_status"] = status
                node["status"] = "blocked"
                node["blocked_by"] = bad
                node["blocked_at"] = _now()
                node["revision"] = int(node.get("revision") or 0) + 1
                node["updated_at"] = _now()
                newly.append(nid)
                changed = True
    if newly:
        doc["revision"] = int(doc.get("revision") or 0) + len(newly)
    return newly


def revoke_node(engagement_dir, node_id: str, *, expected_revision: int | None = None,
                reason: str = "", actor: str | None = None) -> dict:
    """Revoke a node and transitively block every dependent; returns the affected ids."""
    eng = Path(engagement_dir).resolve()
    doc = load_graph(eng, strict=False)
    nodes = doc.get("nodes") or {}
    nid = _check_id(node_id)
    if nid not in nodes:
        raise KeyError(f"node {nid!r} not found")
    node = nodes[nid]
    if expected_revision is not None and int(expected_revision) != int(node.get("revision", 0)):
        raise RevisionConflict(f"node {nid!r} is at revision {node.get('revision')}, expected {expected_revision}")
    node["previous_status"] = node.get("status")
    node["status"] = "revoked"
    if reason:
        node["revoked_reason"] = str(reason)
    node["revoked_at"] = _now()
    node["revision"] = int(node.get("revision") or 0) + 1
    node["updated_at"] = _now()
    if actor:
        node["updated_by"] = str(actor)
    doc["revision"] = int(doc.get("revision") or 0) + 1
    blocked = _propagate_blocking(doc)
    save_graph(eng, doc)
    return {"revoked": nid, "blocked": blocked, "revision": doc["revision"],
            "blocked_by": node.get("blocked_by")}


def dependents(doc: dict, node_id: str, *, transitive: bool = True) -> list[str]:
    """IDs of nodes that depend on `node_id` (direct or transitive)."""
    nodes = doc.get("nodes") or {}
    direct: dict[str, set] = {nid: set() for nid in nodes}
    for nid, node in nodes.items():
        if not isinstance(node, dict):
            continue
        for p in list(node.get("requires") or []) + list(node.get("requires_any") or []):
            if p in direct:
                direct[p].add(nid)
    out: set[str] = set()
    stack = list(direct.get(node_id, ()))
    while stack:
        cur = stack.pop()
        if cur in out:
            continue
        out.add(cur)
        if transitive:
            stack.extend(direct.get(cur, ()))
    return sorted(out)


def blocked_objectives(doc: dict) -> list[str]:
    return sorted(nid for nid, n in (doc.get("nodes") or {}).items()
                  if isinstance(n, dict) and str(n.get("kind") or "").lower() == "objective"
                  and str(n.get("status") or "").lower() in ("blocked", "revoked"))


def summary(doc: dict) -> dict:
    nodes = doc.get("nodes") or {}
    by_kind: dict = {}
    by_status: dict = {}
    for n in nodes.values():
        if not isinstance(n, dict):
            continue
        by_kind[str(n.get("kind") or "?")] = by_kind.get(str(n.get("kind") or "?"), 0) + 1
        by_status[str(n.get("status") or "?")] = by_status.get(str(n.get("status") or "?"), 0) + 1
    return {
        "version": doc.get("version"), "revision": doc.get("revision"), "nodes": len(nodes),
        "by_kind": by_kind, "by_status": by_status,
        "blocked_objectives": blocked_objectives(doc),
        "blocked_nodes": sorted(nid for nid, n in nodes.items()
                                if isinstance(n, dict) and str(n.get("status")) == "blocked"),
    }


def engagement_dag_check(engagement_dir) -> tuple[list[str], list[str], dict]:
    """(hard_errors, warnings, summary) for the completion gate. No DAG file -> no-op."""
    eng = Path(engagement_dir).resolve()
    p = dag_path(eng)
    if not p.is_file():
        return [], [], {"present": False}
    try:
        doc = load_graph(eng, strict=False)
    except Exception as e:  # noqa: BLE001
        return [f"objective DAG unreadable/invalid: {e}"], [], {"present": True, "ok": False}
    errs = validate_graph(doc, eng)
    hard: list[str] = []
    warns: list[str] = []
    if errs:
        hard = ["objective-dag integrity failed: " + e for e in errs[:10]]
    bo = blocked_objectives(doc)
    if bo:
        hard.append("objective-dag: objective(s) blocked/revoked by a revoked prerequisite: "
                    + ", ".join(bo))
    sm = summary(doc)
    sm.update({"present": True, "ok": not errs and not bo, "errors": errs})
    return hard, warns, sm


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="versioned objective/evidence DAG (JSON, cycle/revision safe)")
    ap.add_argument("action", choices=["show", "check", "add", "update", "revoke", "link"])
    ap.add_argument("--engagement", required=True)
    ap.add_argument("--id", dest="node_id")
    ap.add_argument("--kind", choices=list(NODE_KINDS))
    ap.add_argument("--claim")
    ap.add_argument("--status", choices=list(NODE_STATUSES))
    ap.add_argument("--requires", default=None, help="comma-separated prerequisite ids (AND)")
    ap.add_argument("--requires-any", dest="requires_any", default=None,
                    help="comma-separated prerequisite ids (OR)")
    ap.add_argument("--evidence-ref", action="append", dest="evidence_refs", default=None)
    ap.add_argument("--outcome", help="JSON object, e.g. '{\"result\":\"confirmed\"}'")
    ap.add_argument("--expected-revision", type=int, default=None)
    ap.add_argument("--reason", default="")
    ap.add_argument("--actor", default=None)
    ap.add_argument("--json", action="store_true", dest="as_json")
    args = ap.parse_args(argv)
    eng = Path(args.engagement)
    try:
        if args.action in ("show", "check"):
            if args.action == "check":
                hard, warns, sm = engagement_dag_check(eng)
                doc = {"ok": not hard, "errors": hard, "warnings": warns, "summary": sm}
            else:
                doc = load_graph(eng, strict=False)
                doc = {"summary": summary(doc), "graph": doc}
            print(json.dumps(doc, indent=2) if args.as_json else
                  json.dumps(doc, indent=2))
            if args.action == "check" and doc.get("errors"):
                return 2
            return 0
        if not args.node_id:
            ap.error("--id is required")
        if args.action == "add":
            if not args.kind or not args.claim:
                ap.error("--kind and --claim are required for add")
            outcome = json.loads(args.outcome) if args.outcome else None
            node = add_node(eng, args.node_id, args.kind, args.claim,
                            requires=args.requires, requires_any=args.requires_any,
                            evidence_refs=args.evidence_refs, outcome=outcome,
                            status=args.status or "open",
                            expected_revision=args.expected_revision if args.expected_revision is not None else 0,
                            actor=args.actor)
            print(json.dumps(node, indent=2))
            return 0
        if args.action == "link":
            if not args.evidence_refs:
                ap.error("--evidence-ref is required for link")
            node = link_evidence(eng, args.node_id, args.evidence_refs[0],
                                 expected_revision=args.expected_revision, actor=args.actor)
            print(json.dumps(node, indent=2))
            return 0
        if args.action == "revoke":
            res = revoke_node(eng, args.node_id, expected_revision=args.expected_revision,
                              reason=args.reason, actor=args.actor)
            print(json.dumps(res, indent=2))
            return 0
        if args.action == "update":
            cur = get_node(eng, args.node_id)
            if cur is None:
                print(f"error: node {args.node_id!r} not found")
                return 1
            rev = args.expected_revision if args.expected_revision is not None else cur.get("revision")
            outcome = json.loads(args.outcome) if args.outcome else "__unset__"
            node = update_node(eng, args.node_id, expected_revision=rev, status=args.status,
                               claim=args.claim, outcome=outcome,
                               evidence_refs=args.evidence_refs, requires=args.requires,
                               requires_any=args.requires_any, actor=args.actor)
            print(json.dumps(node, indent=2))
            return 0
    except (DagError, KeyError, ValueError) as e:
        print(f"error: {e}")
        return 2
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
