#!/usr/bin/env python3
"""
coverage.py -- Redstrike DETERMINISTIC routing + coverage ledger (Phase 1).

Two jobs, one source of truth (skills/_contract/routing-map.json):

  --plan      Turn (routing map + recon signals + active phases) into a coverage ledger:
              every vulnerability category is marked `pending` (routed -> must be attempted),
              `skipped` (no trigger matched -> WITH a reason), or `n/a` (phase not in scope).
              This replaces model-interpreted routing. Writes coverage_ledger.json.

  --validate  Check an engagement's coverage_ledger.json: it accounts for EVERY category in the
              map (no silent omissions), nothing is still `pending` at close (an un-run route is a
              gap), every skipped/n-a/blocked has a reason, and (soft) categories with findings are
              `attempted`. Exit non-zero on a gap so the orchestrator cannot quietly skip a class.

  --mark      Flip ONE ledger category after running it, in place, instead of hand-editing JSON:
              `--mark <id> --status attempted --count N [--note "..."]`. Enforces the status enum
              and the skipped/n-a/blocked-needs-a-reason rule. (Needs --engagement.)
              For a `pattern: family` category, `--mark <family> --subsurface <agent> --status …`
              sets ONE leg's (sub-surface) status; the family's top-level status is then a derived
              ROLL-UP (worst-case / least-covered) so no family status can mask an untested leg.

  --ingest-marks  Fold EXECUTOR-EMITTED coverage into the ledger. An executor writes a STRUCTURED
              `<engagement>/<skill-name>/coverage_mark.json` (schema coverage_mark.schema.json) declaring
              the coverage it achieved; this discovers every such file, validates it, and applies each mark
              THROUGH the --mark code path — so depth-substance, sub-surface roll-up and refusal logic all
              still apply. The declarative alternative to hand-running --mark. (Needs --engagement.)

  --reaffirm  Re-affirm an already-worked category against its ALREADY-RETAINED depth payload, with NO new
              free-text note (`--reaffirm <id>` [--subsurface <leg>]). Recomputes depth_substantiated purely
              from what the entry already carries; succeeds if that substantiates the clear, REFUSES with the
              specific gap otherwise. Kills the copy-paste-note loop (re-asserting a worked class by
              re-typing the same --depth-note) that tripped the oversight/duplication classifier. (Needs
              --engagement.)

The point of Phase 1: make "not attempted" a first-class, visible state. A category that never ran
and a category that ran-and-found-nothing must look different.

Stdlib only. Examples:
  python scripts/coverage.py --plan --signals signals.json --phases web \\
      --engagement engagements/acme-2026-10
  echo '["param:injectable","flow:auth","endpoint:https"]' | python scripts/coverage.py --plan --signals -
  python scripts/coverage.py --validate --engagement engagements/acme-2026-10
  python scripts/coverage.py --list
  python scripts/coverage.py --selftest
"""
import argparse
import contextlib
import datetime
import io
import json
import os
import re
import sys
import time
from pathlib import Path

# atomic_write: one shared helper for ledger writes. scripts/ is on sys.path for a direct run and for
# the validate.py / verify_completion spec-loads; fall back to a path-load when it is not (e.g. the
# _contract tests load this module by path directly).
try:
    from atomicio import atomic_write
except ImportError:  # pragma: no cover - only hit under path-based loading without scripts/ on sys.path
    import importlib.util as _ilu
    _aspec = _ilu.spec_from_file_location("atomicio", str(Path(__file__).resolve().parent / "atomicio.py"))
    _amod = _ilu.module_from_spec(_aspec)
    _aspec.loader.exec_module(_amod)
    atomic_write = _amod.atomic_write


# --- concurrent-writer safety -------------------------------------------------------------------- #
# The hunt now fans out as CONCURRENT subagents that update this ledger simultaneously. `atomic_write`
# already guarantees a reader never sees a torn file, but two writers that each read-then-write would
# still clobber each other (last-write-wins drops the first writer's mark). A per-file advisory lock
# serializes the read-modify-write so every concurrent mark/close/merge survives. coverage.py stays the
# SOLE reconciler — this only makes coverage.py's OWN writes to its ledger mutually exclusive.
class _FileLock:
    """Best-effort cross-process advisory lock via an exclusive lock file (stdlib only; no fcntl/msvcrt,
    so Windows + Linux/WSL behave identically). Spins up to ``timeout``; a lock older than ``stale`` is
    treated as abandoned (the holder crashed) and broken. If it still can't acquire by the deadline it
    proceeds anyway (degraded last-write-wins) rather than deadlock the hunt — ``atomic_write`` keeps the
    file un-torn either way."""

    def __init__(self, target, *, timeout: float = 30.0, poll: float = 0.05, stale: float = 120.0):
        self._path = str(target) + ".lock"
        self._timeout, self._poll, self._stale = timeout, poll, stale
        self._held = False

    def __enter__(self):
        deadline = time.monotonic() + self._timeout
        while True:
            try:
                fd = os.open(self._path, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            except (FileExistsError, PermissionError):  # Windows: EACCES on a pending-delete .lock
                try:
                    if time.time() - os.path.getmtime(self._path) > self._stale:
                        os.unlink(self._path)   # break an abandoned lock
                        continue
                except OSError:
                    pass
                if time.monotonic() >= deadline:
                    return self                 # proceed un-locked rather than block the whole hunt
                time.sleep(self._poll)
                continue
            try:
                os.write(fd, str(os.getpid()).encode("ascii", "replace"))
            finally:
                os.close(fd)
            self._held = True
            return self

    def __exit__(self, *exc):
        if self._held:
            try:
                os.unlink(self._path)
            except OSError:
                pass
            self._held = False
        return False


ROOT = Path(__file__).resolve().parent.parent
MAP_PATH = ROOT / "skills" / "_contract" / "routing-map.json"
LEDGER_NAME = "coverage_ledger.json"
_OPEN_STATUSES = {"pending"}
_NEED_REASON = {"skipped", "n/a", "blocked"}
_MARK_STATUSES = {"pending", "attempted", "blocked", "skipped", "n/a", "pipeline"}
# A sub-surface (family leg) can hold any category status EXCEPT `pipeline` (that is a capability-phase
# roll-up over findings, never a per-leg state). The task's leg-status enum: attempted|blocked|skipped|
# pending|n/a.
_SUBSURFACE_STATUSES = {"attempted", "blocked", "skipped", "pending", "n/a"}
# FAMILY ROLL-UP precedence (roadmap L-A). The family top-level `status` is a roll-up over its sub-surface
# legs: the WORST-CASE / LEAST-COVERED leg wins, so a family can never read more-covered than any one leg
# (no masking). Ordered most-concerning (dominant) -> most-covered: a single `pending` (un-run) leg keeps
# the whole family `pending` (an open gap); only when every leg is attempted/terminal does it roll up clean.
_ROLLUP_ORDER = ["pending", "blocked", "attempted", "skipped", "n/a"]

# --- DEPTH-SUBSTANCE BAR (Trust: no rubber-stamped recall) ------------------------------------------ #
# META-LESSON: "a step/gate the workflow can route around is not real." A bare `--mark <id> --status
# attempted --count 0` can be RUBBER-STAMPED — "attempted" alone does not PROVE the surface was actually
# worked, so a shallow pass masquerades as covered and the completion gate passes. The depth-substance bar
# closes that: an `attempted` category with ZERO findings (a "clear") may only count as covered when the
# mark carries real depth evidence — enough distinct probe ATTEMPTS and technique VARIANTS, plus a
# differential/blocker NOTE of real length OR an evidence POINTER. A category that produced >=1 finding is
# self-evidently substantiated (the finding is the proof) and is exempt. The thresholds are per-class,
# configured in routing-map.json's `depth_substance` block; _DEFAULT_DEPTH is only the fallback when that
# block is absent. The bar is enforced in TWO places that can't be routed around:
#   * mark(): records the depth payload and computes `depth_substantiated`; refuses the flip under
#             --require-depth (the flip then simply never lands, so the category STAYS re-drivable).
#   * validate() (the completion gate): RECOMPUTES substance from the entry's own fields, so even a
#             hand-edited `"status":"attempted"` with no depth is REJECTED and re-driven — never counted.
_MIN_DEPTH_NOTE = 24                                 # chars — a differential/blocker note "of real length"
# The DEFAULT floor governs the UNSIGNALLED / medium-prior / no-signal classes (every class the map's
# depth_substance.classes block does NOT override). Raised 3->4 attempts and 2->3 variants so a shallow
# "attempted 2 variants" clear no longer passes for an unsignalled class — the recall shallow-clear bar now
# extends BEYOND only the high-prior classes (the escalation ladder floor), not just them.
_DEFAULT_DEPTH = {"min_attempts": 4, "min_variants": 3}  # fallback when the map declares no depth_substance


def _safe_map() -> dict:
    """Load the routing map for threshold lookups WITHOUT ever aborting the caller — load_map() sys.exits on
    a missing/invalid map, but a depth-threshold read must degrade to the built-in default, not kill a mark.
    Returns {} on any failure (depth_thresholds then falls back to _DEFAULT_DEPTH)."""
    try:
        return load_map()
    except SystemExit:
        return {}
    except Exception:  # noqa: BLE001
        return {}


# A `blocked` row whose reason is sourced from a WHOLE-SURFACE environmental block (the diagnostics
# transport-block auto-populate writes `reason = "transport: WAF block_rate ... on <host> (...)"`) is NOT
# the per-leg family mask this granularity rule targets: when the entire host/WAF is down, NO sibling
# sub-surface was reachable, so a family block there cannot hide an untested-but-reachable sibling. Such a
# disclosed whole-surface block is exempt from the sub-surface-enumeration requirement.
def _is_whole_surface_block(entry: dict) -> bool:
    return str((entry or {}).get("reason") or "").strip().lower().startswith("transport:")


def family_agents(m: dict, cat_id: str) -> list:
    """The sub-agent ids of ``cat_id`` when it is a ``pattern: family`` category with MORE THAN ONE
    sub-agent (e.g. auth -> [auth-bypass, jwt, oauth]; sqli -> [sqli-inband, sqli-blind]) — else []. These
    are the categories whose single `blocked` row can silently absorb an untested in-scope sibling
    sub-surface; a single-agent category can't mask a sibling. Pure; tolerant of a missing/malformed map."""
    for c in (m or {}).get("categories", []) or []:
        if c.get("id") == cat_id and c.get("pattern") == "family":
            agents = [str(a) for a in (c.get("agents") or []) if str(a).strip()]
            if len(agents) > 1:
                return agents
    return []


def rollup_status(statuses):
    """The family top-level roll-up over its sub-surface leg statuses: the worst-case / least-covered
    status present (``_ROLLUP_ORDER``: pending > blocked > attempted > skipped > n/a). None when there are
    no legs. An UNRECOGNIZED status is treated as the most concerning (ranked above pending) so a bad leg
    status can never inflate the family's coverage. Pure."""
    present = [str(s) for s in statuses if s]
    if not present:
        return None
    best = None
    for s in present:
        rank = _ROLLUP_ORDER.index(s) if s in _ROLLUP_ORDER else -1
        if best is None or rank < best[0]:
            best = (rank, s)
    return best[1]


def subsurface_map(entry: dict, fam=None) -> dict:
    """{leg_agent_id: status} for a family entry, read from the AUTHORITATIVE ``subsurfaces[]`` first, then
    filled from the #128 compat fields (``blocked_subsurfaces`` -> 'blocked', ``pending_subsurfaces`` ->
    'pending') for any leg not already covered. When ``fam`` (the routing-map agents[]) is given the result
    is restricted to those legs (a named host that is not a leg is dropped — it's not a sub-surface). {} when
    the entry carries NO per-leg detail (the uniform, backward-compatible case). Pure."""
    out = {}
    for ss in (entry.get("subsurfaces") or []):
        if not isinstance(ss, dict):
            continue
        leg = str(ss.get("agent") or ss.get("id") or "").strip()
        st = str(ss.get("status") or "").strip()
        if leg and st:
            out.setdefault(leg, st)
    for leg in (entry.get("blocked_subsurfaces") or []):
        leg = str(leg).strip()
        if leg and leg not in out:
            out[leg] = "blocked"
    for leg in (entry.get("pending_subsurfaces") or []):
        leg = str(leg).strip()
        if leg and leg not in out:
            out[leg] = "pending"
    if fam is not None:
        fam_set = set(fam)
        out = {k: v for k, v in out.items() if k in fam_set}
    return out


def _rollup_reason(roll, leg_status, fam) -> str:
    """A derived family reason that NAMES each leg group — so a rolled-up `blocked`/`skipped`/`n/a` family
    satisfies the needs-a-reason rule AND the family-block enumeration check (the blocked legs are named)."""
    buckets = [("attempted", [l for l in fam if leg_status.get(l) == "attempted"]),
               ("blocked", [l for l in fam if leg_status.get(l) == "blocked"]),
               ("pending", [l for l in fam if leg_status.get(l) == "pending"]),
               ("skipped/na", [l for l in fam if leg_status.get(l) in ("skipped", "n/a")])]
    parts = [f"{label}: {', '.join(legs)}" for label, legs in buckets if legs]
    return "family roll-up over sub-surfaces [" + "; ".join(parts) + "]"


def _apply_subsurface(hit: dict, fam: list, agent: str, status: str, reason, count, depth=None, m=None):
    """Set ONE family leg's (sub-surface) status inside ``hit['subsurfaces']``, materializing every other
    routing-map leg as 'pending' the first time (so an un-marked leg is VISIBLE, never silently covered),
    then DERIVE the family roll-up: top-level ``status`` (``rollup_status``), ``reason`` (names the legs),
    ``findings_count`` (sum of the legs'), and the #128 ``blocked_subsurfaces``/``pending_subsurfaces``
    mirror so the existing gate checks keep working. Mutates ``hit`` in place. Pure w.r.t. I/O.

    PER-LEG DEPTH SUBSTANCE (R4): ``depth`` is this leg's own depth payload
    ({attempts, variants, escalations, depth_note, evidence}) — applied to the LEG (not only the family) so
    each `attempted` leg must PROVE its own depth (>= min_attempts / min_variants + a note/evidence) or carry
    a per-leg finding. Each attempted leg gets its own ``depth_substantiated``, and the family depth rolls UP
    from the legs: the family is depth-substantiated only when the aggregate clears AND every attempted leg
    clears — so a rubber-stamped leg (e.g. xss-dom attempted, 0 variants) can no longer hide behind a deep
    sibling. ``m`` is the routing map for the (family) thresholds; falls back to ``_safe_map()``."""
    existing = {}
    order = list(fam)
    for ss in (hit.get("subsurfaces") or []):
        if not isinstance(ss, dict):
            continue
        leg = str(ss.get("agent") or ss.get("id") or "").strip()
        if not leg:
            continue
        rec = {k: v for k, v in ss.items() if k != "id"}
        rec["agent"] = leg
        existing[leg] = rec
        if leg not in order:
            order.append(leg)
    for leg in fam:
        existing.setdefault(leg, {"agent": leg, "status": "pending"})
    tgt = existing[agent]
    tgt["status"] = status
    if reason is not None:
        tgt["reason"] = reason
    if count is not None:
        tgt["findings_count"] = count
    # per-leg depth payload: record it ON the leg so the leg's own depth-substance can be judged (R4).
    if depth:
        a = depth.get("attempts")
        if a is not None:
            try:
                tgt["attempts"] = max(0, int(a))
            except (TypeError, ValueError):
                pass
        if depth.get("variants"):
            tgt["variants_tried"] = _merge_list(tgt.get("variants_tried"), depth["variants"])
        if depth.get("escalations"):
            tgt["escalations"] = _merge_list(tgt.get("escalations"), depth["escalations"])
        if depth.get("depth_note") is not None:
            tgt["depth_note"] = depth["depth_note"]
        if depth.get("evidence") is not None:
            tgt["evidence"] = depth["evidence"]
    hit["subsurfaces"] = [existing[leg] for leg in order if leg in existing]
    leg_status = {leg: str(existing[leg].get("status") or "") for leg in existing}
    roll = rollup_status(leg_status.values())
    hit["status"] = roll
    total = 0
    for ss in hit["subsurfaces"]:
        try:
            total += int(ss.get("findings_count") or 0)
        except (TypeError, ValueError):
            pass
    hit["findings_count"] = total
    blocked_legs = [leg for leg in fam if leg_status.get(leg) == "blocked"]
    pending_legs = [leg for leg in fam if leg_status.get(leg) == "pending"]
    if blocked_legs:
        hit["blocked_subsurfaces"] = blocked_legs
    else:
        hit.pop("blocked_subsurfaces", None)
    if pending_legs:
        hit["pending_subsurfaces"] = pending_legs
    else:
        hit.pop("pending_subsurfaces", None)
    hit["reason"] = _rollup_reason(roll, leg_status, fam)
    # PER-LEG DEPTH (R4): each attempted leg substantiates its OWN depth; the family depth rolls up from the
    # legs (aggregate clears AND every attempted leg clears). The same threshold the family declares applies
    # to each of its legs — a zero-depth attempted leg fails even when a sibling is deep.
    thr = depth_thresholds(m or _safe_map(), str(hit.get("id") or ""))
    legs_ok = True
    for rec in existing.values():
        if str(rec.get("status")) == "attempted":
            leg_ok = attempted_substance_gap(rec, thr) is None
            rec["depth_substantiated"] = leg_ok
            legs_ok = legs_ok and leg_ok
        else:
            rec.pop("depth_substantiated", None)
    if roll == "attempted":
        hit["depth_substantiated"] = (attempted_substance_gap(hit, thr) is None) and legs_ok
    return roll


def depth_thresholds(m: dict, cat_id: str) -> dict:
    """The (min_attempts, min_variants) a zero-finding `attempted` clear must prove for ``cat_id``: the map's
    ``depth_substance.default`` overlaid by any ``depth_substance.classes[cat_id]`` override, starting from
    _DEFAULT_DEPTH. Pure; tolerant of a missing/malformed block (falls back to the default)."""
    out = dict(_DEFAULT_DEPTH)
    cfg = (m or {}).get("depth_substance") or {}
    for layer in (cfg.get("default"), (cfg.get("classes") or {}).get(cat_id)):
        if isinstance(layer, dict):
            for k in ("min_attempts", "min_variants"):
                v = layer.get(k)
                if isinstance(v, int) and not isinstance(v, bool) and v >= 0:
                    out[k] = v
    return out


def _variant_set(entry: dict) -> set:
    """The distinct technique variants a category has recorded — the UNION of the new ``variants_tried``
    field and the existing escalation-ladder ``escalations`` field, so an executor that already records
    ladder ids (the recall shallow-clear fix) automatically earns variant credit here. Pure."""
    out = set()
    for key in ("variants_tried", "escalations"):
        v = entry.get(key)
        if isinstance(v, list):
            out |= {str(x).strip() for x in v if str(x).strip()}
    return out


# An evidence POINTER must look like a reference — a scheme (nb://, burp://, https://), a path with a real
# segment (/sitemap, /2026-001), a file extension (.json, .har), or a receipt/ref/artifact/id prefix — NOT
# arbitrary prose. The depth bar's evidence branch exists to point at a real artifact; a bare short string
# ("ran.", "done", "n/a", "ran the brute-force") is a self-attested shallow clear, not evidence (prose belongs
# in the depth_note/differential branch, which carries its own length floor).
_EV_POINTER_RE = re.compile(
    r"^\w+://|/\w{2,}|\.\w{2,8}(?:$|[/?#])|^(?:receipt|ref|artifact|evidence|ev|id)[:\-]", re.I)


def _is_evidence_pointer(ev) -> bool:
    """True iff `ev` is a non-trivial evidence POINTER (a path / scheme-URI / file-with-extension / ref id),
    not prose or junk. Pure. Closes the shallow-clear hole where any >=4-char string satisfied the depth bar's
    evidence branch — the same artifact-vs-free-text distinction the recon-depth rung floor enforces."""
    if not isinstance(ev, str):
        return False
    s = ev.strip()
    if len(s) < 4:
        return False
    return bool(_EV_POINTER_RE.search(s))


def _depth_signals(entry: dict) -> dict:
    """Normalize an entry's recorded depth evidence into {attempts, variants, note_len, has_evidence}.
    `attempts` is the recorded count floored by the variant count (each recorded variant is at least one
    attempt); `note` is the longest of depth_note/differential; `evidence` is any non-trivial POINTER
    (`_is_evidence_pointer` — a path/URI/ref, not prose)."""
    variants = _variant_set(entry)
    try:
        attempts = int(entry.get("attempts") or 0)
    except (TypeError, ValueError):
        attempts = 0
    attempts = max(attempts, len(variants))
    note = ""
    for key in ("depth_note", "differential"):
        val = entry.get(key)
        if isinstance(val, str) and len(val.strip()) > len(note):
            note = val.strip()
    has_ev = _is_evidence_pointer(entry.get("evidence"))
    return {"attempts": attempts, "variants": variants, "note_len": len(note), "has_evidence": has_ev}


def attempted_substance_gap(entry: dict, thresholds: dict, untested_elements=None):
    """Return None when an `attempted` entry is substantiated, else a short reason string naming what is
    missing. A category with >=1 finding is self-evidently substantiated FOR DEPTH. A zero-finding ('clear')
    attempt must prove depth: >= min_attempts distinct probe attempts AND >= min_variants technique variants
    AND a differential/blocker note of real length OR an evidence pointer. Pure (no I/O). A class configured
    to {min_attempts:0, min_variants:0} is depth-exempt (a deterministic, version-controlled carve-out —
    never a per-mark runtime bypass).

    `untested_elements` closes the BREADTH hole the depth bar alone cannot see: the depth bar counts technique
    VARIANTS, not the BREADTH of the surface — an executor can clear 2 variants on ONE param and mark the
    whole class done while other routed params/endpoints go untested. When the caller passes the surface
    ledger's still-DISCOVERED (untested) elements routed to this class, any such element is a breadth gap
    (checked FIRST, before the findings exemption) — a per-element surface mark is required, so a depth clear
    on some elements can never cover the untested ones. Default None => breadth not asserted here (backward
    compatible; the mark/roll-up call sites that have no surface context pass nothing)."""
    ue = [str(x).strip() for x in (untested_elements or []) if str(x).strip()]
    if ue:
        shown = ", ".join(ue[:6]) + ("…" if len(ue) > 6 else "")
        return (f"{len(ue)} routed surface element(s) discovered but not individually tested/skipped "
                f"(breadth gap: {shown}) — breadth is enforced per-ELEMENT; a per-element surface mark is "
                "required (scripts/surface.py --mark), depth on other elements does not cover these")
    try:
        n = int(entry.get("findings_count") or 0)
    except (TypeError, ValueError):
        n = 0
    if n >= 1:
        return None
    min_a = int(thresholds.get("min_attempts", 0) or 0)
    min_v = int(thresholds.get("min_variants", 0) or 0)
    if min_a <= 0 and min_v <= 0:
        return None
    s = _depth_signals(entry)
    missing = []
    if s["attempts"] < min_a:
        missing.append(f"attempts {s['attempts']}/{min_a}")
    if len(s["variants"]) < min_v:
        missing.append(f"variants {len(s['variants'])}/{min_v}")
    if s["note_len"] < _MIN_DEPTH_NOTE and not s["has_evidence"]:
        missing.append(f"a differential/blocker note (>={_MIN_DEPTH_NOTE} chars) or an evidence pointer")
    if not missing:
        return None
    return "zero-finding 'attempted' clear lacks depth evidence (" + "; ".join(missing) + ")"


def shallow_attempted_ids(led: dict, m: dict, untested_by_cat=None) -> list:
    """Category ids whose `attempted` status FAILS the depth-substance OR per-element BREADTH bar — a
    rubber-stamped shallow clear, or a class cleared while routed params/endpoints went untested. The
    completion gate rejects these and the resume loop must re-drive them. `untested_by_cat`
    ({cat_id: [untested element values]}, from the surface ledger via surface.untested_by_category) adds the
    breadth dimension; omit it (None) for a depth-only check. Pure."""
    ubc = untested_by_cat or {}
    out = []
    for c in (led or {}).get("categories", []) or []:
        if not isinstance(c, dict) or str(c.get("status", "")).lower() != "attempted":
            continue
        cid = str(c.get("id") or "")
        if attempted_substance_gap(c, depth_thresholds(m, cid), ubc.get(cid)) is not None:
            out.append(cid)
    return out


def redrivable_ids(led: dict, m: dict, untested_by_cat=None) -> list:
    """Category ids the completion gate does NOT consider genuinely covered: status `pending`/`blocked`
    PLUS any shallow (depth-unsubstantiated) OR breadth-incomplete `attempted`. coverage.py is the single
    owner of what 'genuinely covered' means, so this is the authoritative re-drivable set the resume loop
    re-runs (runloop's own pending/blocked view is a conservative subset of this). `untested_by_cat` folds in
    the per-element breadth dimension so a class cleared while routed params went untested is re-driven until
    each is marked. Pure, sorted."""
    out = set()
    for c in (led or {}).get("categories", []) or []:
        if isinstance(c, dict) and str(c.get("status", "")).lower() in ("pending", "blocked"):
            cid = c.get("id") or c.get("name")
            if cid:
                out.add(str(cid))
    out |= set(shallow_attempted_ids(led, m, untested_by_cat))
    return sorted(out)


def load_map(path: Path = MAP_PATH) -> dict:
    if not path.is_file():
        sys.exit(f"[!] routing map not found: {path}")
    try:
        m = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as e:
        sys.exit(f"[!] routing map invalid JSON: {e}")
    if "categories" not in m:
        sys.exit("[!] routing map has no 'categories'")
    return m


def _load_signals(ref: str) -> set:
    """Load the recon signal set. Accepts three shapes ('-' = stdin):
      1. a bare JSON list of signal strings:       ["tech:wordpress", "param:injectable"]
      2. a flat object mapping signal -> truthy:    {"tech:wordpress": true, "x": false}
      3. the signals feeder's nested document:      {"signals": [...], "signal_evidence": {...}, ...}
    Shape 3 is what the Redstrike signals feeder emits; without this branch its top-level
    KEYS ("signals", "signal_evidence", ...) were taken as the signal set, silently
    collapsing routing to baseline-only with no error.
    """
    if ref is None:
        return None
    raw = sys.stdin.read() if ref == "-" else Path(ref).read_text(encoding="utf-8")
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as e:
        sys.exit(f"[!] signals not valid JSON: {e}")
    if isinstance(data, list):
        return {str(x) for x in data}
    if isinstance(data, dict):
        # Nested feeder document: a "signals" list wins over the top-level keys.
        inner = data.get("signals")
        if isinstance(inner, list):
            return {str(x) for x in inner}
        if isinstance(inner, dict):
            return {str(k) for k, v in inner.items() if v}
        # Flat object: {signal: truthy}. Drop known non-signal metadata keys so a
        # mistakenly-flat feeder doc can't smuggle "signal_evidence" etc. in as signals.
        _META = {"_comment", "signal_evidence", "surfaces_ruled_out", "phases"}
        return {k for k, v in data.items() if v and k not in _META}
    sys.exit("[!] signals must be a JSON list or object")


def _active_phases(m: dict, requested: set, signals: set) -> set:
    """web + capability always; a phase activates when requested or when one of its auto_on signals fires;
    plus the phase of any category whose own trigger matched (so a stray signal pulls in its phase)."""
    phases = set(requested or set())
    for name, meta in m.get("phases", {}).items():
        if meta.get("default"):
            phases.add(name)
        auto = meta.get("auto_on")
        if auto and signals:
            if any(tok in signals for tok in auto.split("|")):
                phases.add(name)
    if signals:
        for c in m["categories"]:
            if any(t in signals for t in c.get("triggers", [])):
                phases.add(c["phase"])
    return phases


# --- ENABLEMENT GATE (honest coverage: an un-enabled class is blocked, never a false clean) ----------- #
# A handful of classes can only be tested FAITHFULLY with an operator-provided ENABLEMENT: a second test
# identity ("identity-B") to prove cross-account/cross-role access (IDOR/privesc/BOLA), out-of-band
# callback infrastructure ("oob") for the blind variants, or a driven browser ("browser"). Without the
# enablement an executor can only do a shallow single-identity / in-band probe that then gets stamped
# `attempted`/clean — a FALSE clean that masks an untested surface (the near-missed-P1 / identity gap).
#
# The honest representation: when the enablement state is KNOWN and a required enablement is NOT provided,
# plan() marks such a class `blocked` with a `needs-enablement:` reason (+ machine fields `blocked_kind` /
# `needs_enablement`) INSTEAD of routing it `pending`. That PRESERVES the surface (a `blocked` class is
# re-drivable the moment the enablement lands) and keeps it OUT of the covered set (the completion view
# never counts a `blocked` class as covered) — it is never silently dropped and the deterministic recall
# floor is untouched. The orchestrator ASK that collects the enablement state lives elsewhere; this is the
# coverage-side representation + plan behaviour only.
#
# `provided_enablements=None` (the default) means the state is UNKNOWN → the gate is OFF (recall-safe,
# backward-compatible: every existing caller is unchanged). A set (even empty) means the state is KNOWN →
# the gate fires against it. identity-B is ALSO implied by the standing `identities:multi` recon signal
# (the operator's second-identity declaration), resolved by the CLI before plan() is called.
_DEFAULT_ENABLEMENT_REQ = {
    # The authz family (IDOR + privesc) PROVES a break only with a SECOND identity — A reaching B's object,
    # a low-priv role performing a high-priv action. With just one identity every pass is a shallow probe
    # that masquerades as a clear, so without identity-B the class is blocked:needs-enablement, not attempted.
    "authz": ("identity-B",),
}


def category_enablements(c: dict) -> list:
    """The operator enablements a category's FAITHFUL execution requires (``identity-B`` a 2nd test identity,
    ``oob`` out-of-band callback infra, ``browser`` a driven browser, …). Read from the category's optional
    ``requires_enablement`` field first (data-driven, forward-compatible so the sibling can declare more in
    the map without touching this code), else the built-in ``_DEFAULT_ENABLEMENT_REQ`` table. [] when the
    category needs no special enablement. Pure."""
    raw = c.get("requires_enablement")
    if isinstance(raw, (list, tuple)):
        out = [str(x).strip() for x in raw if str(x).strip()]
        if out:
            return out
    return list(_DEFAULT_ENABLEMENT_REQ.get(c.get("id"), ()))


def _apply_needs_enablement(entry: dict, c: dict, missing: list) -> None:
    """Flip a would-be-attempted category to `blocked` with a `needs-enablement:` reason (surface preserved,
    re-drivable once the enablement lands; never dropped). Records the machine-readable ``blocked_kind`` /
    ``needs_enablement`` and, for a `pattern: family` category, names EVERY leg in ``blocked_subsurfaces``
    (the whole family is equally blocked by the missing enablement) so the validator's family-block +
    per-leg-accounting checks pass without masking an untested sibling. Mutates ``entry`` in place. Pure."""
    names = ", ".join(missing)
    entry["status"] = "blocked"
    entry["reason"] = (f"needs-enablement: {names} — this class's faithful coverage requires it and it was "
                       f"NOT provided; blocked (surface preserved, re-drivable the moment the enablement "
                       f"lands) rather than counted as an attempted clear")
    entry["blocked_kind"] = "needs-enablement"
    entry["needs_enablement"] = list(missing)
    if c.get("pattern") == "family":
        agents = [str(a) for a in (c.get("agents") or []) if str(a).strip()]
        if len(agents) > 1:
            entry["blocked_subsurfaces"] = agents


def _apply_enablement_waiver(entry: dict, waived_missing: list) -> None:
    """(D4) Keep an enablement-gated category ROUTED (`pending`) when EVERY missing enablement is on the
    operator's explicit WAIVE list — the recall-safe floor: a waived class still runs (a shallow single-
    identity / in-band pass), never a silent skip. Annotate that it ran UNDER a waiver so the report +
    recall views know the pass was limited-faithfulness (re-run with the real enablement to deepen it).
    Mutates ``entry`` in place; the status stays `pending`. Pure."""
    names = ", ".join(waived_missing)
    entry["enablement_waived"] = list(waived_missing)
    entry["reason"] += (f" [enablement WAIVED: {names} — the operator chose to run this class without it; "
                        f"the pass is limited-faithfulness (single-identity / in-band), re-run with the "
                        f"enablement to deepen it — NOT a silent skip]")


def needs_enablement_ids(led: dict) -> list:
    """Category ids `blocked` specifically because an operator enablement is missing (``blocked_kind ==
    'needs-enablement'``). The completion view shows these as an HONEST, reason-ed gap — NOT covered,
    NOT a false clean — distinct from an over-cautious approval block. Pure, sorted."""
    out = []
    for c in (led or {}).get("categories", []) or []:
        if isinstance(c, dict) and str(c.get("blocked_kind", "")) == "needs-enablement":
            cid = c.get("id") or c.get("name")
            if cid:
                out.append(str(cid))
    return sorted(out)


def enablement_asks(led: dict) -> dict:
    """(D4) Build the CONSOLIDATED up-front ask from a planned ledger: map each still-needed enablement →
    the sorted class ids blocked:needs-enablement for it. The autonomous launcher surfaces this ONCE so the
    operator can, in a single step, either PROVIDE the enablement (scope.yaml `enablements:`) or WAIVE it
    (scope.yaml `enablements.waive:`) to run the class's shallow pass anyway. A WAIVED class is already
    routed (not blocked), so it never appears here. Pure, deterministic (sorted)."""
    asks: dict = {}
    for c in (led or {}).get("categories", []) or []:
        if not isinstance(c, dict) or str(c.get("blocked_kind", "")) != "needs-enablement":
            continue
        cid = str(c.get("id") or c.get("name") or "")
        for en in (c.get("needs_enablement") or []):
            asks.setdefault(str(en), set()).add(cid)
    return {en: sorted(ids) for en, ids in sorted(asks.items())}


def required_enablements(m: dict, signals: set, requested_phases: set) -> list:
    """(D4) The sorted set of DISTINCT enablements that at least one would-be-routed (`pending`) category
    requires for a faithful pass — computed by planning with an EMPTY provided set so every requirement
    surfaces. Lets the launcher DETECT enablement needs from the routing map up front (before any ask) without
    reading a seeded ledger. Pure."""
    led = plan(m, signals, requested_phases, provided_enablements=set())
    out: set = set()
    for c in led.get("categories", []) or []:
        for en in (c.get("needs_enablement") or []):
            out.add(str(en))
    return sorted(out)


def resolve_enablements(raw, signals) -> set:
    """Resolve the KNOWN operator-enablement set for the plan gate from the ``--enablements`` CLI value.
    ``raw is None`` (the flag absent) returns None → the gate stays OFF (recall-safe, backward compatible).
    When the flag is given (any value, incl. an empty string) the state is declared KNOWN: parse the CSV and
    ALSO imply ``identity-B`` from the standing ``identities:multi`` recon signal (the operator's second-
    identity declaration), so a caller need only name ``oob``/``browser`` explicitly. Pure."""
    if raw is None:
        return None
    out = {t.strip() for t in str(raw).split(",") if t.strip()}
    if signals and "identities:multi" in signals:
        out.add("identity-B")
    return out


# --- COVERAGE PROFILES (budget cost control: adaptive breadth by engagement intent) -------------------- #
# `full` (default) is byte-identical to the historical routing. An explicit operator/mission profile can
# narrow the breadth gate for a single-objective run such as a CTF challenge: the ledger still accounts
# for EVERY category (nothing omitted), pending classes become `skipped` with an explicit reason, and
# `explicit_operator_scope` + `scope_provenance` record that the narrowing was an operator choice (so the
# recall audit downgrades skipped-but-signalled gaps to advisory info instead of a blocking recall gap).
COVERAGE_PROFILES = ("full", "ctf")


def apply_coverage_profile(led: dict, profile) -> dict:
    """Apply a coverage profile to a planned ledger. Pure-ish (mutates + returns `led`).

    * full (default / None / ""): no-op, byte-identical to historical behavior.
    * ctf: single-objective CTF mode -- breadth coverage gate disabled (pending -> skipped with a
      concrete reason naming the ctf-solver mission); `explicit_operator_scope` + `scope_provenance`
      are stamped so the completion/recall gates treat the narrowing as a recorded operator scope.
    Raises ValueError on an unknown profile (fail closed at the CLI)."""
    prof = str(profile or "full").strip().lower()
    if prof in ("", "full"):
        return led
    if prof not in COVERAGE_PROFILES:
        raise ValueError(f"unknown coverage profile {profile!r} (known: {', '.join(COVERAGE_PROFILES)})")
    if prof == "ctf":
        reason = ("coverage profile 'ctf': single-objective CTF mode -- breadth coverage gate disabled; the "
                  "ctf-solver mission drives the capture objective (no per-class depth demanded; re-run with "
                  "the default 'full' profile for complete pentest coverage)")
        for c in led.get("categories") or []:
            if not isinstance(c, dict):
                continue
            if str(c.get("status", "")).lower() == "pending":
                c["status"] = "skipped"
                c["reason"] = reason
        led["coverage_profile"] = "ctf"
        led["explicit_operator_scope"] = True
        led["scope_provenance"] = {
            "source": "coverage-profile",
            "profile": "ctf",
            "note": ("the operator selected the explicit 'ctf' coverage profile: breadth classes are recorded "
                     "skipped-with-reason, NOT a silent recall cut; the full default profile remains available"),
        }
    return led


def plan(m: dict, signals: set, requested_phases: set, engagement: str = "",
         provided_enablements: set = None, waived_enablements: set = None,
         profile: str = "full") -> dict:
    """Deterministically route every category. signals=None means 'no recon signal data' -> attempt
    every in-scope category (recall-safe default); an empty set means 'signals gathered, none present'.

    ``provided_enablements`` is the KNOWN set of operator enablements (identity-B / oob / browser). None
    (the default) leaves the enablement gate OFF (recall-safe, backward compatible); a set turns it on, and
    a routed (`pending`) class that REQUIRES an enablement not in the set is marked blocked:needs-enablement
    (surface preserved, never dropped, never a false clean) — see the ENABLEMENT GATE note above.

    ``waived_enablements`` (D4) is the set the operator explicitly WAIVED: a class whose missing enablements
    are ALL waived stays ROUTED (`pending`) — the recall-safe floor, a shallow pass still runs — annotated
    ``enablement_waived`` (limited-faithfulness, re-run to deepen). A class with any NON-waived missing
    enablement is still blocked:needs-enablement. Ignored when the gate is OFF (provided is None)."""
    waived = waived_enablements or set()
    active = _active_phases(m, requested_phases, signals)
    cats = []
    for c in m["categories"]:
        phase = c["phase"]
        skills = ([c["feeder"]] if c.get("feeder") and c["feeder"] != "-" else []) + list(c.get("agents", []))
        entry = {"id": c["id"], "name": c.get("name", c["id"]), "phase": phase,
                 "skills": skills, "triggers_matched": [], "findings_count": 0,
                 "decided_by": "deterministic-map"}
        if phase == "capability":
            entry["status"] = "pipeline"
            entry["reason"] = "runs as a pipeline stage over accepted findings, not signal-routed"
        elif phase not in active:
            entry["status"] = "n/a"
            entry["reason"] = f"phase '{phase}' not in engagement scope (active: {', '.join(sorted(active))})"
        elif c.get("baseline"):
            entry["status"] = "pending"
            entry["reason"] = "baseline — always run for an in-scope target"
        else:
            matched = [t for t in c.get("triggers", []) if signals and t in signals]
            if matched:
                entry["status"] = "pending"
                entry["reason"] = "trigger matched: " + ", ".join(matched)
                entry["triggers_matched"] = matched
            elif signals is None:
                entry["status"] = "pending"
                entry["reason"] = "signals unavailable — attempted for coverage (recall-safe default)"
            else:
                entry["status"] = "skipped"
                entry["reason"] = c.get("skip_reason") or "no routing trigger matched"
        # ENABLEMENT GATE: only downgrades a would-be-attempted (`pending`) class when the enablement state
        # is KNOWN and a required enablement is missing — a skipped/n-a/pipeline class is not routed here
        # anyway, and `blocked` preserves the surface (never a drop, never a false clean).
        if provided_enablements is not None and entry["status"] == "pending":
            missing = [e for e in category_enablements(c) if e not in provided_enablements]
            if missing:
                blocking = [e for e in missing if e not in waived]
                if blocking:
                    _apply_needs_enablement(entry, c, blocking)
                else:
                    # every missing enablement is WAIVED: keep routed (recall floor), note the waiver (D4).
                    _apply_enablement_waiver(entry, missing)
        if c.get("risk"):
            entry["reason"] += f" [{c['risk']}-risk]"
        cats.append(entry)
    led = {
        "engagement": engagement,
        "generated_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "map_version": m.get("version", 0),
        "active_phases": sorted(active),
        "signals_used": sorted(signals) if signals else [],
        "categories": cats,
    }
    return apply_coverage_profile(led, profile)


# --- EXPLICIT OPERATOR SCOPE provenance (recall-safe diff-scope narrowing) ----------------------------- #
# When a ledger is planned from a CI diff-scope signal set (ci_scope.py writes runtime/diff_scope_signals.json
# + runtime/ci_scope.json), the plan deliberately marks the UNCHANGED surface's classes `skipped` (with a
# reason). That is NOT a silent recall cut — it is an EXPLICIT operator-chosen narrowing. This stamps the
# ledger so the completeness / recall-audit / exhaustion-adversary gates KNOW the skips were operator-narrowed
# (vs a stealth drop): `explicit_operator_scope: true`, a `scope_provenance` block (mode + base..head + the
# out-of-scope count + the note), and — when the ci_scope names one — a `baseline_engagement_ref` so an
# 'unchanged-surface' skip is justified ONLY against a NAMED prior full run. Pure (operates on parsed dicts);
# never lowers a floor or changes a status — it only records WHY the narrowing is legitimate.
def stamp_scope_provenance(led: dict, ci_scope, *, artifact: str = "") -> dict:
    """Record on the coverage ledger ``led`` that its narrowing is an EXPLICIT operator CI diff-scope. Sets
    ``explicit_operator_scope: true`` + a ``scope_provenance`` block, and (when ``ci_scope`` names one) a
    top-level ``baseline_engagement_ref``. ``ci_scope`` is the parsed runtime/ci_scope.json, or None when only
    its presence is known (a minimal stamp is still written — the stamp is never silently omitted). Mutates +
    returns ``led``. Pure (no I/O)."""
    led["explicit_operator_scope"] = True
    prov = {
        "source": "ci-scope",
        "artifact": artifact or "runtime/ci_scope.json",
        "note": ("the coverage narrowing is an EXPLICIT operator-chosen CI diff-scope — only the CHANGED "
                 "attack surface is in play; every out-of-scope class is recorded skipped-with-a-reason, NOT "
                 "a silent recall cut. For whole-estate depth, run a normal (non-diff-scoped) engagement."),
    }
    if isinstance(ci_scope, dict):
        for k in ("mode", "base", "head", "generated"):
            v = ci_scope.get(k)
            if v not in (None, ""):
                prov[k] = v
        oos = ci_scope.get("out_of_scope_classes")
        if isinstance(oos, list):
            prov["out_of_scope_count"] = len(oos)
        baseline = ci_scope.get("baseline_engagement_ref")
        if baseline:
            prov["baseline_engagement_ref"] = baseline
            led["baseline_engagement_ref"] = baseline
    led["scope_provenance"] = prov
    return led


_VC_MOD = None


def _load_vc():
    """Lazy-load the _contract/verify_completion module BY PATH (scripts/ may not be a package on the path).
    Shared by the findings-discovery cross-check and the coverage-mark schema validation — both reuse this
    one loader. Returns the module, or None if it can't be loaded (callers then degrade gracefully)."""
    global _VC_MOD
    if _VC_MOD is None:
        try:
            import importlib.util
            p = ROOT / "skills" / "_contract" / "verify_completion.py"
            spec = importlib.util.spec_from_file_location("rs_vc_coverage", p)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            _VC_MOD = mod
        except Exception:  # noqa: BLE001
            _VC_MOD = None
    return _VC_MOD


def _discover_findings(eng: Path):
    """Reuse verify_completion's multi-layout finding discovery (root / per-skill / consolidated) so the
    soft cross-check fires on the REAL per-skill layout (<eng>/*/findings.json), not only a root
    findings.json. Returns a flat list, or None when none/unparseable (cross-check then skipped)."""
    vc = _load_vc()
    if vc is None:
        return None
    try:
        findings, _src = vc._discover_engagement_findings(eng)
        return findings
    except Exception:  # noqa: BLE001
        return None


_SURF_MOD = None


def _load_surface():
    """Lazy-load scripts/surface.py BY PATH (so nothing on sys.path shadows it) for the per-element breadth
    read. None when unavailable — the breadth check then simply no-ops (depth-only), never crashes the gate."""
    global _SURF_MOD
    if _SURF_MOD is None:
        try:
            import importlib.util
            p = ROOT / "scripts" / "surface.py"
            if not p.is_file():
                return None
            spec = importlib.util.spec_from_file_location("rs_surface_coverage", p)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            _SURF_MOD = mod
        except Exception:  # noqa: BLE001
            _SURF_MOD = False
    return _SURF_MOD or None


def _untested_by_category(eng: Path) -> dict:
    """{category_id: [untested element values]} from the engagement's surface_ledger.json — the per-ELEMENT
    breadth view a depth-only coverage check cannot see (a class cleared on 2 variants of 1 param while 18
    routed params stay DISCOVERED). {} when there is no surface ledger / it is unreadable (breadth then
    simply isn't asserted, depth-only — never a crash). Best-effort; reuses surface.untested_by_category when
    the module loads, else an inline equivalent so the gate still bites without the import."""
    p = Path(eng) / SURFACE_LEDGER_NAME
    if not p.is_file():
        return {}
    try:
        led = json.loads(p.read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001
        return {}
    sf = _load_surface()
    if sf is not None and hasattr(sf, "untested_by_category"):
        try:
            return sf.untested_by_category(led)
        except Exception:  # noqa: BLE001
            pass
    # Inline fallback (surface.py unimportable): mirror surface._category_open — a breadth gap is per
    # (element x CLASS), so a routed class still ABSENT from an element's consumed_by is owed even once the
    # element's first consumer flipped it to `tested`. Only an element-level skipped/n-a is closed.
    out: dict = {}
    for s in (led.get("surfaces") or []):
        if not isinstance(s, dict) or s.get("status") in ("skipped", "n/a"):
            continue
        consumed = s.get("consumed_by") or []
        for cat in (s.get("routed_to") or []):
            if cat and str(cat) not in consumed:
                out.setdefault(str(cat), []).append(s.get("value"))
    return out


def validate(eng: Path, m: dict, strict: bool = False):
    """Return (ok, lines, warnings). ok=False => a real coverage gap (silent omission or pending-at-close)."""
    lines, warnings, errors = [], [], []
    # per-ELEMENT breadth: the surface ledger's still-discovered elements grouped by the class they route to,
    # so an `attempted` clear whose routed params/endpoints weren't individually tested is rejected as a
    # breadth gap (not just a depth check). {} when there is no surface ledger (breadth not asserted here).
    untested_by_cat = _untested_by_category(eng)
    ledger_path = eng / LEDGER_NAME
    if not ledger_path.is_file():
        return (not strict), [], [f"no {LEDGER_NAME} — category coverage not tracked "
                                  f"(run: scripts/coverage.py --plan --engagement {eng})"]
    try:
        led = json.loads(ledger_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as e:
        return False, [], [f"{LEDGER_NAME} invalid JSON: {e}"]

    by_id = {c["id"]: c for c in led.get("categories", [])}
    map_ids = {c["id"] for c in m["categories"]}
    active = set(led.get("active_phases", []))

    # 1. every category in the map must appear in the ledger (no silent omission)
    missing = sorted(map_ids - set(by_id))
    for mid in missing:
        errors.append(f"category '{mid}' is in the routing map but ABSENT from the ledger (silent gap)")

    # 2. per-entry checks
    for cid, c in by_id.items():
        if cid not in map_ids:
            warnings.append(f"ledger category '{cid}' is not in the routing map (stale?)")
        st = c.get("status")
        if st in _OPEN_STATUSES:
            errors.append(f"'{cid}' is still '{st}' at validation — a routed category that never ran is a gap")
        if st in _NEED_REASON and not (c.get("reason") or "").strip():
            errors.append(f"'{cid}' is '{st}' but has no reason")
        # FAMILY-BLOCK SUB-SURFACE GRANULARITY (QW2): a `pattern: family` category (>1 sub-agents) marked
        # `blocked` must ENUMERATE the blocked sub-surface(s) — a `blocked_subsurfaces` list, or at least a
        # reason that names a family sub-agent — or one leg's block silently absorbs an untested in-scope
        # sibling (the near-missed-P1). Recomputed from the entry's own fields (un-gameable) so a
        # hand-edited whole-family `blocked` is rejected and re-driven, not counted.
        if st == "blocked" and not _is_whole_surface_block(c):
            fam = family_agents(m, cid)
            if fam:
                named = [str(a) for a in (c.get("blocked_subsurfaces") or []) if str(a).strip()]
                # a subsurfaces[] leg recorded 'blocked' is an enumeration too (the authoritative form).
                sub_blocked = [k for k, v in subsurface_map(c, fam).items() if v == "blocked"]
                reason_names = any(a.lower() in (c.get("reason") or "").lower() for a in fam)
                if not named and not sub_blocked and not reason_names:
                    errors.append(f"'{cid}' is a family (agents: {', '.join(fam)}) marked 'blocked' without "
                                  f"naming the blocked sub-surface(s) — a family block can mask an untested "
                                  f"in-scope sibling; record blocked_subsurfaces (coverage.py --mark {cid} "
                                  f"--status blocked --blocked-subsurfaces <agent/host> --note ...)")
        # SUB-SURFACE / PER-LEG ACCOUNTING (roadmap L-A): generalize the blocked-only rule above to ALL
        # statuses. Once a family records ANY per-leg detail (subsurfaces[] / blocked_/pending_subsurfaces)
        # it must account for EVERY routing-map leg (an un-named leg can hide a silent untested surface), and
        # a family claiming `attempted` must not carry a leg that is still pending/blocked — an `attempted`
        # family with an untested leg is a GAP, not a silent pass (the near-missed-P1 root cause). A family
        # with NO per-leg detail is the uniform, backward-compatible case (handled exactly as before).
        # Recomputed from the entry's own fields so a hand-edited roll-up can't slip through.
        if st not in ("pipeline",) and not _is_whole_surface_block(c):
            fam2 = family_agents(m, cid)
            leg_map = subsurface_map(c, fam2) if fam2 else {}
            if fam2 and leg_map:
                unaccounted = [a for a in fam2 if a not in leg_map]
                if unaccounted:
                    errors.append(f"'{cid}' is a family (agents: {', '.join(fam2)}) that records sub-surface "
                                  f"status for some legs but NOT {', '.join(unaccounted)} — an un-accounted leg "
                                  f"can hide an untested surface; mark it (coverage.py --mark {cid} "
                                  f"--subsurface <agent> --status ...)")
                if st == "attempted":
                    uncovered = [a for a in fam2 if leg_map.get(a) in ("pending", "blocked")]
                    if uncovered:
                        errors.append(f"'{cid}' is 'attempted' but sub-surface leg(s) {', '.join(uncovered)} "
                                      f"are not covered (pending/blocked) — a family 'attempted' must not mask "
                                      f"an untested/under-covered leg; mark each leg (coverage.py --mark {cid} "
                                      f"--subsurface <agent> --status ...) or roll the family down")
        # DEPTH-SUBSTANCE + BREADTH BAR: a zero-finding `attempted` clear that does not PROVE depth is a
        # rubber-stamp; a clear whose routed surface elements weren't each individually tested is a breadth
        # miss. Reject either (re-computing from the entry's own fields + the surface ledger, so a hand-edited
        # status can't slip through) so the gate re-routes it instead of counting a shallow/partial pass as
        # covered.
        if st == "attempted":
            _thr = depth_thresholds(m, cid)
            _gap = attempted_substance_gap(c, _thr, untested_by_cat.get(cid))
            if _gap is not None:
                errors.append(f"'{cid}' is 'attempted' but {_gap} — a shallow/partial clear is re-drivable, "
                              "not covered")
            # PER-LEG DEPTH SUBSTANCE (R4): the family aggregate above can read substantiated while a leg was
            # rubber-stamped (e.g. a family with one deep finding-bearing leg and a sibling marked `attempted`
            # with 0 attempts/0 variants). Gate EACH attempted leg on its own depth so no shallow leg hides
            # behind a deep sibling. Re-computed from the leg's own fields (un-gameable). Only families with
            # per-leg detail are affected; a uniform family (no subsurfaces[]) is unchanged.
            for _leg in (c.get("subsurfaces") or []):
                if not isinstance(_leg, dict) or str(_leg.get("status")) != "attempted":
                    continue
                _lgap = attempted_substance_gap(_leg, _thr)
                if _lgap is not None:
                    _lid = _leg.get("agent") or _leg.get("id") or "?"
                    errors.append(f"'{cid}' leg '{_lid}' is 'attempted' but {_lgap} — a shallow leg can't "
                                  "hide behind a deep sibling in the family aggregate; prove the leg's own "
                                  "depth (--subsurface {leg} --attempts/--variants/--depth-note) or record "
                                  "its finding (--count)".replace("{leg}", str(_lid)))

    # 3. soft cross-check against the engagement's findings — ANY layout (root / per-skill / consolidated),
    #    not just a root findings.json (the real layout is per-skill <eng>/*/findings.json, so the old
    #    root-only check never fired).
    findings = _discover_findings(eng)
    if findings is not None:
        n = len([f for f in findings if isinstance(f, dict)])
        attempted = [c for c in by_id.values() if c.get("status") == "attempted"]
        if n and not attempted:
            warnings.append(f"{n} finding(s) across the engagement but no category is marked 'attempted' "
                            f"(ledger not updated after the run?)")

    # tally
    from collections import Counter
    tally = Counter(c.get("status") for c in by_id.values())
    lines.append(f"ledger: {len(by_id)}/{len(map_ids)} categories; "
                 + ", ".join(f"{k}={tally[k]}" for k in sorted(tally)))
    lines.append(f"active phases: {', '.join(sorted(active)) or '(none)'}")
    return (not errors), lines, (errors + warnings),


def _print_plan_human(led: dict):
    from collections import Counter
    tally = Counter(c["status"] for c in led["categories"])
    print(f"# Coverage plan -- {led.get('engagement') or '(unnamed)'}  "
          f"(map v{led['map_version']}, phases: {', '.join(led['active_phases'])})")
    order = {"pending": 0, "attempted": 1, "blocked": 2, "pipeline": 3, "skipped": 4, "n/a": 5}
    for c in sorted(led["categories"], key=lambda c: (order.get(c["status"], 9), c["phase"], c["id"])):
        print(f"- [{c['status']:^9}] {c['id']:<22} ({c['phase']}) -- {c['reason']}")
    print("\n" + ", ".join(f"{k}={tally[k]}" for k in sorted(tally)))
    print(f"{tally['pending']} categories to run; {tally['skipped']} skipped with reason; {tally['n/a']} out-of-phase.")


def cmd_list(m: dict, as_json: bool):
    if as_json:
        print(json.dumps(m, indent=2))
        return
    print(f"# Routing map v{m.get('version')} -- {len(m['categories'])} categories")
    for c in m["categories"]:
        base = "baseline" if c.get("baseline") else ("|".join(c.get("triggers", [])) or "(pipeline)")
        print(f"- {c['id']:<22} [{c['phase']}] <- {base}")


def selftest() -> int:
    m = load_map()
    ids = [c["id"] for c in m["categories"]]
    assert len(ids) == len(set(ids)), "duplicate category ids"
    # every agent referenced exactly once; feeders/triggers well-formed
    agents = [a for c in m["categories"] for a in c.get("agents", [])]
    assert len(agents) == len(set(agents)), "an executor is mapped to two categories"
    sig_vocab = set(m.get("signals", {}))
    for c in m["categories"]:
        for t in c.get("triggers", []):
            assert t in sig_vocab, f"{c['id']} uses undefined signal '{t}'"
        if not c.get("baseline") and c["phase"] not in ("capability",):
            assert c.get("skip_reason"), f"{c['id']} non-baseline with no skip_reason"
    # plan with no signals -> every in-scope (web/capability + auto) category pending/pipeline, none skipped
    led = plan(m, None, {"web"})
    webcats = [c for c in led["categories"] if c["phase"] == "web"]
    assert all(c["status"] == "pending" for c in webcats), "no-signals plan should attempt all web cats"
    # plan with a signal set -> untriggered non-baseline web cats are skipped WITH reason
    led2 = plan(m, {"flow:auth", "endpoint:https"}, {"web"})
    sqli = next(c for c in led2["categories"] if c["id"] == "sqli")
    assert sqli["status"] == "skipped" and sqli["reason"], "sqli should skip-with-reason when not triggered"
    auth = next(c for c in led2["categories"] if c["id"] == "auth")
    assert auth["status"] == "pending", "auth should route on flow:auth"
    tls = next(c for c in led2["categories"] if c["id"] == "tls-attacks")
    assert tls["status"] == "pending", "tls-attacks should route on endpoint:https"
    # the 9 formerly-orphaned executors are all routable
    orphans = {"nosql-injection", "ldap-injection", "prototype-pollution", "race-condition",
               "parameter-pollution", "crypto-attacks", "tls-attacks", "supply-chain"}
    mapped = set(agents)
    assert orphans <= mapped, f"orphan executors missing: {orphans - mapped}"
    # EXPLICIT OPERATOR SCOPE provenance (C2): stamping records explicit_operator_scope + provenance + a named
    # baseline, so a diff-scope narrowing is a recorded operator scope, never a silent cut.
    _ds = stamp_scope_provenance(plan(m, {"flow:auth"}, {"web"}),
                                 {"mode": "combined", "base": "v1", "head": "v2",
                                  "out_of_scope_classes": [{"class": "xxe", "reason": "r"}],
                                  "baseline_engagement_ref": "acme-2026-10"},
                                 artifact="runtime/ci_scope.json")
    assert _ds["explicit_operator_scope"] is True
    assert _ds["baseline_engagement_ref"] == "acme-2026-10"
    assert _ds["scope_provenance"]["out_of_scope_count"] == 1 and _ds["scope_provenance"]["base"] == "v1"
    # a minimal stamp (no ci_scope dict) still marks the scope explicit — the stamp is never silently omitted
    _dsmin = stamp_scope_provenance(plan(m, set(), {"web"}), None)
    assert _dsmin["explicit_operator_scope"] is True and "baseline_engagement_ref" not in _dsmin
    # web3/llm phases auto-activate on their signal
    led3 = plan(m, {"asset:smart-contract"}, {"web"})
    assert "web3" in led3["active_phases"], "web3 phase should auto-activate"
    sc = next(c for c in led3["categories"] if c["id"] == "sc")
    assert sc["status"] == "pending", "sc should route when contracts in scope"
    # close-write: reconcile findings_count + flip pending->attempted from the authoritative findings.
    _led = {"categories": [{"id": "code-audit", "status": "pending", "findings_count": 0},
                           {"id": "xss", "status": "pending", "findings_count": 0}]}
    _chg = reconcile_counts(_led, [{"id": "RS-1", "title": "t"}, {"id": "RS-2", "composite": True}],
                            source_category="code-audit")
    _ca = next(c for c in _led["categories"] if c["id"] == "code-audit")
    assert _ca["status"] == "attempted" and _ca["findings_count"] == 1, _ca  # composite excluded
    _xss = next(c for c in _led["categories"] if c["id"] == "xss")
    assert _xss["status"] == "pending" and _xss["findings_count"] == 0, _xss  # no findings -> untouched
    assert _chg == ["code-audit"], _chg
    # per-skill _rs_source_skill attribution (no source_category needed)
    _led2 = {"categories": [{"id": "idor", "status": "pending", "findings_count": 0}]}
    reconcile_counts(_led2, [{"id": "RS-3", "_rs_source_skill": "idor"}])
    assert _led2["categories"][0]["status"] == "attempted" and _led2["categories"][0]["findings_count"] == 1
    # SUB-SURFACE / PER-LEG ROLL-UP (roadmap L-A): the family top-level status is the worst-case / least-
    # covered leg — a single un-run leg keeps the family open, so no family status masks an untested leg.
    assert rollup_status(["attempted", "attempted", "attempted"]) == "attempted"
    assert rollup_status(["attempted", "pending", "attempted"]) == "pending"   # one un-run leg dominates
    assert rollup_status(["attempted", "skipped", "n/a"]) == "attempted"
    assert rollup_status(["blocked", "attempted"]) == "blocked"
    assert rollup_status([]) is None
    _fam = family_agents(m, "auth")                       # ["auth-bypass", "jwt", "oauth"]
    _e = {"id": "auth", "status": "pending"}
    _apply_subsurface(_e, _fam, "jwt", "attempted", "jwt forge battery ran, all rejected", 0)
    assert _e["status"] == "pending", _e                  # auth-bypass + oauth still pending -> family pending
    assert {s["agent"]: s["status"] for s in _e["subsurfaces"]}["jwt"] == "attempted"
    assert sorted(_e["pending_subsurfaces"]) == ["auth-bypass", "oauth"]
    for _leg in _fam:                                      # cover every leg -> family rolls up attempted
        _apply_subsurface(_e, _fam, _leg, "attempted", "ran", 0)
    assert _e["status"] == "attempted" and not _e.get("pending_subsurfaces"), _e
    # EXECUTOR-EMITTED COVERAGE MARKS (roadmap L-G): a coverage_mark.json folds in through mark(), and
    # --reaffirm re-asserts a worked class from its retained payload with no new note.
    import tempfile
    with tempfile.TemporaryDirectory() as _d:
        _eng = Path(_d)
        _led = plan(m, None, {"web"}, _eng.name)
        atomic_write(_eng / LEDGER_NAME, json.dumps(_led, indent=2) + "\n")
        (_eng / "sqli").mkdir()
        atomic_write(_eng / "sqli" / MARK_NAME, json.dumps(
            {"category": "sqli", "status": "attempted", "findings_count": 0, "attempts": 6,
             "variants": ["derive-not-assume", "encoding-ladder", "waf-bypass"],
             "depth_note": "boolean/time/union differential all negative on id,q,search"}) + "\n")
        with contextlib.redirect_stdout(io.StringIO()):
            _rc = ingest_marks(_eng, require_depth=True)
        assert _rc == 0, "a substantiated executor mark must ingest clean"
        _back = json.loads((_eng / LEDGER_NAME).read_text(encoding="utf-8"))
        _sqli = next(c for c in _back["categories"] if c["id"] == "sqli")
        assert _sqli["status"] == "attempted" and _sqli["depth_substantiated"] is True, _sqli
        assert _sqli["variants_tried"] == ["derive-not-assume", "encoding-ladder", "waf-bypass"], _sqli
        # --reaffirm against the now-retained payload succeeds with NO new note.
        with contextlib.redirect_stdout(io.StringIO()):
            assert reaffirm(_eng, "sqli") == 0
        # a bare clear with no retained depth (cors is pending, zero payload) is REFUSED by --reaffirm
        # (it never invents a note).
        with contextlib.redirect_stdout(io.StringIO()):
            assert reaffirm(_eng, "cors") == 2, "an un-substantiated clear cannot be reaffirmed"
    # PER-HOST SCHEDULING seed: hosts rank by surface richness; a blocked host is demoted to `sample`;
    # every host is still listed (ORDER/budget only — never a skip).
    _hd = {"live_hosts": [{"host": "app.acme.com"}, {"host": "admin.acme.com"}, {"host": "cdn.acme.com"}],
           "subdomains": ["lonely.acme.com"]}
    _surf = {"surfaces": [{"kind": "endpoint", "value": "https://app.acme.com/a"},
                          {"kind": "endpoint", "value": "https://app.acme.com/b"},
                          {"kind": "endpoint", "value": "https://admin.acme.com/x"}]}
    _th = {"hosts": [{"host": "cdn.acme.com", "classification": "blocked"}]}
    _ranked = host_ranking(_hd, _surf, _th, deep_fraction=0.3)
    _by = {h["host"]: h for h in _ranked}
    assert _by["app.acme.com"]["surface_count"] == 2 and _by["app.acme.com"]["tier"] == "deep", _by
    assert _by["cdn.acme.com"]["blocked"] and _by["cdn.acme.com"]["tier"] == "sample", _by  # blocked -> sample
    assert _by["lonely.acme.com"]["tier"] == "sample", _by                                  # zero-surface -> sample
    assert len(_ranked) == 4, "every host is listed — host-ranking never drops a host"
    assert _host_of("https://user:pw@App.ACME.com:8443/x?y=1") == "app.acme.com", _host_of
    _plan = build_host_plan("acme-eng", _hd, _surf, _th)
    assert _plan["hosts"] == _ranked and "ORDER" in _plan["note"]
    assert all(h["confirmed_findings"] == 0 for h in _ranked), _ranked      # no findings -> all zero
    # FINDING-WEIGHTED ORDERING (T2.4): a confirmed/accepted finding ranks its host ABOVE an equal-surface
    # never-productive host and bumps it standard->deep — ORDER + tier only, never a skip, never a drop.
    _hd2 = {"live_hosts": [{"host": "a.acme.com"}, {"host": "b.acme.com"}]}
    _surf2 = {"surfaces": [{"kind": "endpoint", "value": "https://a.acme.com/1"},
                           {"kind": "endpoint", "value": "https://b.acme.com/1"}]}        # equal surface
    _base2 = host_ranking(_hd2, _surf2)                                                    # no findings
    assert [h["host"] for h in _base2] == ["a.acme.com", "b.acme.com"]                     # tie -> lexical
    _find = [{"id": "RS-2026-001", "asset": "https://b.acme.com/1", "status": "verified"}]
    _wtd = host_ranking(_hd2, _surf2, findings=_find)
    assert _wtd[0]["host"] == "b.acme.com" and _wtd[0]["confirmed_findings"] == 1, _wtd    # finding host first
    assert _wtd[0]["tier"] == "deep", _wtd                                                 # bumped to deep
    # findings ABSENT -> byte-identical to the surface-only order (None / [] / omitted are all no-ops).
    assert host_ranking(_hd2, _surf2, findings=None) == _base2 == host_ranking(_hd2, _surf2, findings=[])
    # a REJECTED / un-reviewed / duplicate finding does NOT count (acceptance gate) -> order unchanged.
    _noncount = [{"id": "RS-2026-002", "asset": "https://b.acme.com/1", "review": {"verdict": "rejected"}},
                 {"id": "RS-2026-003", "asset": "https://b.acme.com/1", "status": "open"},
                 {"id": "RS-2026-004", "asset": "https://b.acme.com/1", "status": "duplicate"}]
    assert [h["host"] for h in host_ranking(_hd2, _surf2, findings=_noncount)] == ["a.acme.com", "b.acme.com"]
    # a blocked host with a finding STAYS `sample` (floor-covered, never depth-hunted into a WAF wall).
    _wtd_blocked = host_ranking(_hd, _surf, _th,
                                findings=[{"asset": "https://cdn.acme.com/x", "status": "verified"}])
    _byb = {h["host"]: h for h in _wtd_blocked}
    assert _byb["cdn.acme.com"]["tier"] == "sample" and _byb["cdn.acme.com"]["blocked"], _byb
    assert len(_wtd_blocked) == 4, "finding-weighting never drops a host"
    # ENABLEMENT GATE: a routed class needing an un-provided enablement is blocked:needs-enablement (surface
    # preserved, NOT a false clean), never dropped; the gate is OFF when the state is unknown (recall-safe).
    _led_gate = plan(m, {"objref:enumerable"}, {"web"}, provided_enablements=set())
    _authz = next(c for c in _led_gate["categories"] if c["id"] == "authz")
    assert _authz["status"] == "blocked" and _authz["blocked_kind"] == "needs-enablement", _authz
    assert _authz["needs_enablement"] == ["identity-B"], _authz
    assert sorted(_authz["blocked_subsurfaces"]) == ["idor", "privesc"], _authz  # whole family blocked
    assert needs_enablement_ids(_led_gate) == ["authz"], _led_gate
    # validate() ACCOUNTS for the family block cleanly — the needs-enablement reason + enumerated legs raise
    # NO complaint about authz (a reason-ed, leg-enumerated block is not a silent gap or an unnamed mask);
    # the only validation errors on a fresh plan are the other categories still `pending`.
    with tempfile.TemporaryDirectory() as _gd:
        _ge = Path(_gd)
        atomic_write(_ge / LEDGER_NAME, json.dumps(_led_gate, indent=2) + "\n")
        _vok, _vl, _vm = validate(_ge, m)
        assert not any("authz" in _msg for _msg in _vm), _vm   # the needs-enablement block is clean
    assert "authz" in redrivable_ids(_led_gate, m), "a needs-enablement block is re-drivable, not covered"
    # identity-B provided (explicitly OR via the identities:multi signal) -> NOT gated, routes pending.
    _led_ok = plan(m, {"objref:enumerable"}, {"web"}, provided_enablements={"identity-B"})
    assert next(c for c in _led_ok["categories"] if c["id"] == "authz")["status"] == "pending"
    assert resolve_enablements("", {"identities:multi"}) == {"identity-B"}
    assert resolve_enablements(None, {"identities:multi"}) is None       # flag absent -> gate off
    _led_sig = plan(m, {"objref:enumerable", "identities:multi"}, {"web"},
                    provided_enablements=resolve_enablements("", {"objref:enumerable", "identities:multi"}))
    assert next(c for c in _led_sig["categories"] if c["id"] == "authz")["status"] == "pending"
    # gate OFF (provided_enablements=None) -> byte-identical legacy routing: authz stays pending.
    _led_off = plan(m, {"objref:enumerable"}, {"web"})
    assert next(c for c in _led_off["categories"] if c["id"] == "authz")["status"] == "pending"
    # (D4) the CONSOLIDATED ask: required_enablements detects the need up front; enablement_asks maps it to
    # the blocked class ids; both are deterministic.
    assert required_enablements(m, {"objref:enumerable"}, {"web"}) == ["identity-B"], \
        required_enablements(m, {"objref:enumerable"}, {"web"})
    assert enablement_asks(_led_gate) == {"identity-B": ["authz"]}, enablement_asks(_led_gate)
    assert enablement_asks(_led_ok) == {}, "a satisfied gate asks for nothing"
    # (D4) WAIVER = recall-safe floor: gate ON but identity-B waived -> authz stays ROUTED (pending), annotated
    # enablement_waived (limited-faithfulness), NOT blocked, NOT a silent skip, and NOT in the ask.
    _led_waive = plan(m, {"objref:enumerable"}, {"web"}, provided_enablements=set(),
                      waived_enablements={"identity-B"})
    _authz_w = next(c for c in _led_waive["categories"] if c["id"] == "authz")
    assert _authz_w["status"] == "pending", _authz_w
    assert _authz_w.get("enablement_waived") == ["identity-B"], _authz_w
    assert "blocked_kind" not in _authz_w, _authz_w
    assert needs_enablement_ids(_led_waive) == [], _led_waive
    assert enablement_asks(_led_waive) == {}, "a waived class is routed, so not in the ask"
    # a PARTIAL waiver (waiving an enablement the class does not need) still blocks on the real missing one.
    _led_partial = plan(m, {"objref:enumerable"}, {"web"}, provided_enablements=set(),
                        waived_enablements={"oob"})
    assert next(c for c in _led_partial["categories"] if c["id"] == "authz")["status"] == "blocked", _led_partial
    # DEEPER DEPTH FLOOR (deliver #4): the DEFAULT (unsignalled) floor is now {4,3}, so a shallow
    # "attempted 2 variants" clear no longer passes for an unsignalled class.
    assert depth_thresholds(m, "open-redirect") == {"min_attempts": 4, "min_variants": 3}, depth_thresholds(m, "open-redirect")
    assert depth_thresholds(m, "sqli")["min_variants"] == 3
    _two = {"id": "open-redirect", "findings_count": 0, "attempts": 5,
            "variants_tried": ["a", "b"], "depth_note": "x" * 30}
    assert attempted_substance_gap(_two, depth_thresholds(m, "open-redirect")) is not None, "2 variants must fail the raised floor"
    _two["variants_tried"] = ["a", "b", "c"]
    assert attempted_substance_gap(_two, depth_thresholds(m, "open-redirect")) is None, "3 variants + note clears"
    # PER-ELEMENT BREADTH (deliver #3): a depth-substantiated clear with routed surface elements still
    # DISCOVERED is a breadth gap — redrivable, not covered — even though depth is proven / findings exist.
    _full_depth = {"id": "sqli", "findings_count": 0, "attempts": 6,
                   "variants_tried": ["derive-not-assume", "encoding-ladder", "waf-bypass"],
                   "depth_note": "boolean/time/union differential all negative"}
    assert attempted_substance_gap(_full_depth, depth_thresholds(m, "sqli")) is None   # depth clears
    _bgap = attempted_substance_gap(_full_depth, depth_thresholds(m, "sqli"),
                                    untested_elements=["q@/search", "id@/users"])
    assert _bgap is not None and "breadth gap" in _bgap, _bgap
    _led_breadth = {"categories": [dict(_full_depth, status="attempted")]}
    assert shallow_attempted_ids(_led_breadth, m) == []                                 # depth-only: clean
    assert shallow_attempted_ids(_led_breadth, m, {"sqli": ["q@/search"]}) == ["sqli"]  # breadth: re-drivable
    assert "sqli" in redrivable_ids(_led_breadth, m, {"sqli": ["q@/search"]})
    # even a class WITH a finding is breadth-re-drivable while a routed element stays untested.
    _led_bf = {"categories": [{"id": "sqli", "status": "attempted", "findings_count": 2}]}
    assert shallow_attempted_ids(_led_bf, m, {"sqli": ["id@/users"]}) == ["sqli"]
    print("coverage.py selftest: OK "
          f"({len(ids)} categories, {len(set(agents))} executors, orphans wired, phases auto-activate, "
          f"executor-marks ingest + reaffirm, host-ranking + finding-weighting, enablement-gate)")
    return 0


def _merge_list(current, incoming) -> list:
    """De-duped, order-preserving merge of ``incoming`` into ``current`` (both lists of tokens)."""
    have = list(current or [])
    seen = set(have)
    for t in incoming or []:
        t = str(t).strip()
        if t and t not in seen:
            seen.add(t)
            have.append(t)
    return have


def mark(eng: Path, cat_id: str, status: str, count=None, note=None, as_json=False,
         escalations=None, attempts=None, variants=None, depth_note=None, evidence=None,
         require_depth=False, blocked_subsurfaces=None, subsurface=None) -> int:
    """Update one ledger category in place (status / findings_count / reason / escalations + depth payload).

    This is the first-class way an orchestrator flips an entry after running a
    category, instead of hand-editing the JSON. Enforces the status enum and the
    'skipped/n/a/blocked need a reason' rule the validator checks for.

    `escalations` (a list of escalation.py ladder technique ids) is MERGED into the entry's
    `escalations` list — de-duped, order-preserving — so an executor records which ladder steps it
    climbed on an empty-but-signalled surface. The recall-audit shallow-clear gate reads this to tell an
    exhausted, honest clear from an untrustworthy first-payload clear (fix #3 — persist ladder progress).

    DEPTH-SUBSTANCE BAR (Trust: no rubber-stamped recall). `attempts` (int), `variants` (technique ids,
    merged like escalations into ``variants_tried``), `depth_note`/`differential` and `evidence` are the
    depth payload a zero-finding `attempted` clear must carry so it cannot be rubber-stamped. On an
    `attempted` flip the entry's `depth_substantiated` is (re)computed from these (a category with >=1
    finding is self-evidently substantiated). With ``require_depth`` an UNsubstantiated `attempted` flip is
    REFUSED (rc=2, nothing written) — the category then simply STAYS at its prior re-drivable status rather
    than being stamped covered. Without it the flip is still recorded but as a VISIBLY weaker
    `depth_substantiated:false` with a loud warning, and the completion gate rejects/re-drives it — so a
    shallow clear can never pass SILENTLY. Backward compatible: a mark that supplies the fields (or carries
    real findings) is unaffected.

    SUB-SURFACE / PER-LEG GRANULARITY (roadmap L-A). `subsurface` (a family sub-agent / leg id) sets THAT
    leg's status (``status`` is then the LEG status: attempted|blocked|skipped|pending|n/a) in the entry's
    authoritative ``subsurfaces[]`` list, materializing every other routing-map leg as 'pending' the first
    time, and DERIVES the family top-level status as a worst-case / least-covered ROLL-UP — so no family
    status can mask an untested leg. Any depth payload (--attempts/--variants/--depth-note/--evidence) passed
    with it applies at the family level (for the roll-up's depth-substance check). Only valid on a
    `pattern: family` category; single-agent categories reject it.

    FAMILY-BLOCK SUB-SURFACE GRANULARITY (QW2). `blocked_subsurfaces` (a list of sub-agent ids / hosts)
    names which leg(s) of a `pattern: family` category (auth/sqli/ssrf/… — >1 sub-agents) are blocked, so
    one leg's block can't silently absorb an untested in-scope sibling. On a `blocked` flip of a family
    category the named set (this arg UNION any family sub-agent named in the reason) is recorded as
    `blocked_subsurfaces` and every un-named sibling as a still-owed `pending_subsurfaces`; a family block
    that names NOTHING is REFUSED (rc=2, nothing written). A whole-surface transport block (reason
    `"transport: ..."`) is exempt (nothing was reachable). Single-agent categories are unaffected."""
    ledger_path = eng / LEDGER_NAME
    if not ledger_path.is_file():
        print(f"[!] no {LEDGER_NAME} at {eng} (run: scripts/coverage.py --plan --engagement {eng})")
        return 2
    if status not in _MARK_STATUSES:
        print(f"[!] invalid status {status!r}; choose one of {sorted(_MARK_STATUSES)}")
        return 2
    # Lock the read-modify-write so concurrent --mark calls (one per wave subagent) can't clobber each
    # other: the load happens INSIDE the lock, after any prior writer has committed.
    with _FileLock(ledger_path):
        try:
            led = json.loads(ledger_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as e:
            print(f"[!] {LEDGER_NAME} invalid JSON: {e}")
            return 2
        cats = led.get("categories", [])
        hit = next((c for c in cats if c.get("id") == cat_id), None)
        if hit is None:
            ids = ", ".join(sorted(str(c.get("id")) for c in cats))
            print(f"[!] no category {cat_id!r} in ledger. known ids: {ids}")
            return 2
        # SUB-SURFACE / PER-LEG MARK (roadmap L-A): `--subsurface <agent> --status <leg-status>` sets ONE
        # family leg's status and derives the family roll-up. A separate, self-contained path (returns from
        # inside the lock, releasing it): the family top-level status/reason/findings_count become a DERIVED
        # roll-up, never hand-set, so the family can't read more-covered than its least-covered leg.
        if subsurface:
            fam = family_agents(_safe_map(), cat_id)
            if not fam:
                print(f"[!] --subsurface is only valid on a `pattern: family` category (>1 sub-agents); "
                      f"{cat_id!r} is not one")
                return 2
            if subsurface not in fam:
                print(f"[!] {subsurface!r} is not a sub-agent of family {cat_id!r} (legs: {', '.join(fam)})")
                return 2
            if status not in _SUBSURFACE_STATUSES:
                print(f"[!] sub-surface status {status!r} invalid; choose one of "
                      f"{sorted(_SUBSURFACE_STATUSES)}")
                return 2
            if status in _NEED_REASON and not (note or "").strip():
                print(f"[!] sub-surface status {status!r} on leg {subsurface!r} requires a reason — "
                      f"pass --note \"...\"")
                return 2
            # Depth payload supplied alongside the leg mark. It is applied BOTH to the family (for the
            # roll-up's aggregate depth check, back-compatible) AND to THIS leg (R4 per-leg depth: each
            # attempted leg must prove its own depth, so a shallow leg can't hide behind a deep sibling).
            if escalations:
                hit["escalations"] = _merge_list(hit.get("escalations"), escalations)
            if attempts is not None:
                try:
                    hit["attempts"] = max(0, int(attempts))
                except (TypeError, ValueError):
                    pass
            if variants:
                hit["variants_tried"] = _merge_list(hit.get("variants_tried"), variants)
            if depth_note is not None:
                hit["depth_note"] = depth_note
            if evidence is not None:
                hit["evidence"] = evidence
            leg_depth = {"attempts": attempts, "variants": variants, "escalations": escalations,
                         "depth_note": depth_note, "evidence": evidence}
            roll = _apply_subsurface(hit, fam, subsurface, status, note, count,
                                     depth=leg_depth, m=_safe_map())
            atomic_write(ledger_path, json.dumps(led, indent=2) + "\n")
            owed = hit.get("pending_subsurfaces") or []
            if as_json:
                print(json.dumps({"id": cat_id, "subsurface": subsurface, "subsurface_status": status,
                                  "status": roll, "findings_count": hit.get("findings_count"),
                                  "subsurfaces": hit.get("subsurfaces", []),
                                  "pending_subsurfaces": owed,
                                  "blocked_subsurfaces": hit.get("blocked_subsurfaces", []),
                                  "depth_substantiated": hit.get("depth_substantiated")}, indent=2))
            else:
                tail = f"  owed={','.join(owed)}" if owed else ""
                print(f"ok: {cat_id} subsurface {subsurface} -> {status}; family roll-up -> {roll}{tail}")
            return 0
        if status in _NEED_REASON and not (note or (hit.get("reason") or "").strip()):
            print(f"[!] status {status!r} requires a reason — pass --note \"...\"")
            return 2
        # Apply findings/reason/escalations + the depth payload to the entry FIRST, so the substance bar
        # is evaluated against the fields supplied in THIS same call (not stale on-disk state).
        if count is not None:
            hit["findings_count"] = count
        if note is not None:
            hit["reason"] = note
        if escalations:
            hit["escalations"] = _merge_list(hit.get("escalations"), escalations)
        if attempts is not None:
            try:
                hit["attempts"] = max(0, int(attempts))
            except (TypeError, ValueError):
                pass
        if variants:
            hit["variants_tried"] = _merge_list(hit.get("variants_tried"), variants)
        if depth_note is not None:
            hit["depth_note"] = depth_note
        if evidence is not None:
            hit["evidence"] = evidence

        # FAMILY-BLOCK SUB-SURFACE GRANULARITY (QW2): a `blocked` row on a `pattern: family` category
        # (auth/sqli/ssrf/xxe/… — >1 sub-agents) must NAME which sub-agent(s)/host(s) are blocked, or one
        # leg's block silently absorbs the whole family — the near-missed-P1 where `auth` blocked on its
        # out-of-scope OAuth leg masked the untested in-scope `jwt` surface. The named set is recorded as
        # `blocked_subsurfaces`; every UN-named sibling is recorded as a still-owed `pending_subsurfaces`
        # (re-drivable, NOT silently covered). Reason-named agents count too (back-compat with prose
        # reasons). A family block that names nothing is REFUSED (rc=2, nothing written) — like the
        # 'needs-a-reason' rule, the flip simply never lands and the category stays re-drivable.
        if status == "blocked" and not _is_whole_surface_block(hit):
            fam = family_agents(_safe_map(), cat_id)
            if fam:
                reason_text = (hit.get("reason") or "")
                from_reason = [a for a in fam if a.lower() in reason_text.lower()]
                named = _merge_list(from_reason, [s for s in (blocked_subsurfaces or []) if str(s).strip()])
                if not named:
                    print(f"[!] status 'blocked' on family category {cat_id!r} (agents: {', '.join(fam)}) "
                          f"must NAME which sub-agent(s)/host(s) are blocked — pass --blocked-subsurfaces "
                          f"<agent-or-host>[,...] or name them in --note. Un-named siblings stay pending so a "
                          f"family block can't silently absorb an untested in-scope sibling surface.")
                    return 2
                hit["blocked_subsurfaces"] = named
                owed = [a for a in fam if a not in named]
                if owed:
                    hit["pending_subsurfaces"] = owed
                else:
                    hit.pop("pending_subsurfaces", None)

        # DEPTH-SUBSTANCE BAR on the `attempted` flip: a zero-finding clear must PROVE depth or it is a
        # rubber-stamp. `gap` is None when substantiated (incl. any entry with >=1 finding).
        depth_gap = None
        if status == "attempted":
            depth_gap = attempted_substance_gap(hit, depth_thresholds(_safe_map(), cat_id))
            hit["depth_substantiated"] = depth_gap is None
            if depth_gap is not None and require_depth:
                # Refuse the flip: write NOTHING, so the category keeps its prior (re-drivable) status
                # instead of being stamped a shallow 'attempted' that the gate would only reject later.
                print(f"[!] refusing to mark {cat_id!r} attempted — {depth_gap}. Supply the depth payload "
                      f"(--attempts / --variants / --depth-note or --evidence) or record real findings "
                      f"(--count). The category stays re-drivable.")
                return 2
        hit["status"] = status
        atomic_write(ledger_path, json.dumps(led, indent=2) + "\n")
    if depth_gap is not None and not require_depth:
        # Non-silent: recorded, but visibly weaker (depth_substantiated:false) — the completion gate will
        # reject and re-drive this shallow clear. (Loud so it can't be rubber-stamped SILENTLY.)
        print(f"[warn] {cat_id} marked 'attempted' WITHOUT depth evidence — {depth_gap}. Recorded as "
              f"depth_substantiated:false; the completion gate will re-drive it until depth is proven "
              f"or real findings land.")
    owed_sibs = hit.get("pending_subsurfaces") or []
    if status == "blocked" and owed_sibs:
        # Loud: naming only some legs as blocked leaves the rest OWED — they are not covered by this block.
        print(f"[note] {cat_id} blocked only on {', '.join(hit.get('blocked_subsurfaces') or [])}; "
              f"sibling sub-surface(s) {', '.join(owed_sibs)} stay re-drivable (still owed, not covered).")
    if as_json:
        print(json.dumps({"id": cat_id, "status": status,
                          "findings_count": hit.get("findings_count"),
                          "reason": hit.get("reason"),
                          "escalations": hit.get("escalations", []),
                          "variants_tried": hit.get("variants_tried", []),
                          "attempts": hit.get("attempts"),
                          "blocked_subsurfaces": hit.get("blocked_subsurfaces", []),
                          "pending_subsurfaces": hit.get("pending_subsurfaces", []),
                          "depth_substantiated": hit.get("depth_substantiated")}, indent=2))
    else:
        tail = (f" findings={count}" if count is not None else "") + (f"  reason={note}" if note else "")
        tail += (f"  escalations+={len(escalations)}" if escalations else "")
        tail += (f"  variants+={len(variants)}" if variants else "")
        if status == "blocked" and hit.get("blocked_subsurfaces"):
            tail += f"  blocked_subsurfaces={','.join(hit['blocked_subsurfaces'])}"
        if status == "attempted":
            tail += f"  depth_substantiated={hit.get('depth_substantiated')}"
        print(f"ok: {cat_id} -> status={status}{tail}")
    return 0


# --- close-write: reconcile the ledger with the authoritative findings at audit close ------------- #
# The silent-green-at-0 failure (shopware-2026-11-19): the autorun crashed, a hunter swarm wrote
# findings.json directly, and nobody flipped the coverage ledger — so every category stayed `pending`
# with findings_count=0 even though 48 findings (code-audit) existed, and the console read a false green.
# `close_write` reconciles the ledger FROM the authoritative findings at close so the ledger reflects
# reality instead of leaving it silent-green.

def _finding_category_counts(findings, *, source_category=None):
    """Count non-composite findings per coverage-category id. Attribution:
      * a per-skill `_rs_source_skill` tag (the per-skill executor layout) maps a finding to that id;
      * `source_category` (e.g. 'code-audit' for a white-box run) claims every otherwise-unattributed
        non-composite finding — in a source engagement all findings come from the code-audit executor.
    Returns {category_id: count}. Pure (no I/O)."""
    from collections import Counter
    counts = Counter()
    for f in findings or []:
        if not isinstance(f, dict):
            continue
        if f.get("composite") or f.get("_composite"):
            continue
        skill = f.get("_rs_source_skill")
        if skill:
            counts[str(skill)] += 1
        elif source_category:
            counts[str(source_category)] += 1
    return dict(counts)


def reconcile_counts(led, findings, *, source_category=None):
    """Update a coverage ledger IN PLACE from the engagement's authoritative findings so it stops reading
    'silent-green at 0' when findings exist. For each category that produced findings: set findings_count
    and, when it is still `pending`/`blocked`, flip it to `attempted` (it clearly ran). A category with no
    findings is left untouched (so the close-write only ever ADDS accuracy, never hides a real gap). Returns
    the list of changed category ids. Pure (operates on the passed dict)."""
    counts = _finding_category_counts(findings, source_category=source_category)
    changed = []
    for c in led.get("categories", []) or []:
        if not isinstance(c, dict):
            continue
        cid = c.get("id")
        n = counts.get(str(cid), 0)
        if n <= 0:
            continue
        dirty = False
        if int(c.get("findings_count", 0) or 0) != n:
            c["findings_count"] = n
            dirty = True
        if str(c.get("status", "")).lower() in ("pending", "blocked"):
            c["status"] = "attempted"
            dirty = True
        if dirty:
            # A finding-backed flip is self-evidently substantiated (the finding is the depth proof), so it
            # clears the depth-substance bar — record that so the completion gate never re-drives it.
            c["depth_substantiated"] = True
            changed.append(cid)
    return changed


def close_write(eng: Path, findings=None, *, source_category=None) -> list:
    """Reconcile coverage_ledger.json from the engagement's authoritative findings at CLOSE and persist it
    (atomic + locked). Best-effort: no ledger / unreadable ledger => no-op ([]). When `findings` is None,
    discovers them the way the completion gate does (root / per-skill / consolidated). Returns changed
    category ids. The reconcile is run under the ledger lock (findings discovery is done first, outside
    it, to keep the hold short) so a concurrent wave-subagent --mark can't clobber the reconciled counts."""
    ledger_path = eng / LEDGER_NAME
    if not ledger_path.is_file():
        return []
    if findings is None:
        findings = _discover_findings(eng) or []
    with _FileLock(ledger_path):
        try:
            led = json.loads(ledger_path.read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001
            return []
        changed = reconcile_counts(led, findings, source_category=source_category)
        if changed:
            led["generated_at"] = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            atomic_write(ledger_path, json.dumps(led, indent=2) + "\n")
    return changed


def update_ledger(eng: Path, mutate):
    """Merge-safe read-modify-write of coverage_ledger.json — the concurrent WAVE-MERGE path.

    Acquires the per-file lock, reads the CURRENT on-disk ledger (so a parallel writer's just-committed
    mark is seen, never clobbered), applies ``mutate(led)`` (edit the dict in place or return a
    replacement), refreshes ``generated_at``, then ``atomic_write``s. Returns the written ledger dict, or
    None when no ledger exists / it is unreadable. Public + ADDITIVE: the existing writers
    (``mark`` / ``close_write``) keep their signatures and are already lock-safe; the engine-core
    wave-merge step uses THIS primitive to fold a whole wave's result in atomically without a race.
    coverage.py remains the sole reconciler — this does not let another module own the ledger, it only
    gives that owner a race-free write."""
    ledger_path = Path(eng) / LEDGER_NAME
    with _FileLock(ledger_path):
        if not ledger_path.is_file():
            return None
        try:
            led = json.loads(ledger_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None
        out = mutate(led)
        if out is None:
            out = led
        out["generated_at"] = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        atomic_write(ledger_path, json.dumps(out, indent=2) + "\n")
        return out


# --- EXECUTOR-EMITTED COVERAGE MARKS (roadmap L-G) ------------------------------------------------- #
# Today the orchestrator marks coverage by hand-running `coverage.py --mark <cat> --status attempted
# --depth-note "..." --evidence ...`. Two problems the retro flagged: an executor can't emit its OWN
# coverage declaratively, and re-affirming an already-worked category forced copy-pasting the same
# free-text depth note (which tripped an oversight/duplication classifier). This block adds:
#   * a STRUCTURED, executor-emitted artifact `<engagement>/<skill-name>/coverage_mark.json` (schema
#     coverage_mark.schema.json) that `--ingest-marks` folds into the ledger THROUGH the existing mark()
#     path — so every depth-substance, sub-surface roll-up and refusal rule still applies, nothing is
#     bypassed; and
#   * a `--reaffirm <CATEGORY>` op that re-affirms a category against its ALREADY-RETAINED depth payload
#     with NO new free-text note, killing the copy-paste-note loop.
MARK_NAME = "coverage_mark.json"
MARK_SCHEMA_REL = "skills/_contract/coverage_mark.schema.json"


def _validate_mark_doc(data):
    """Validate a loaded coverage_mark.json document (a single mark object OR an array of them) against
    coverage_mark.schema.json, REUSING verify_completion's schema validator (the `jsonschema` package when
    present, else the repo's stdlib subset checker) — the same approach the artifact gate uses. Returns
    (ok, note). DEGRADES GRACEFULLY: if the validator module can't be loaded at all, returns
    (True, "...unavailable") so ingest still proceeds — mark() re-enforces status/reason/depth itself, so a
    malformed mark can't slip through even when schema pre-validation is skipped."""
    vc = _load_vc()
    if vc is None or not hasattr(vc, "_validate_against_schema"):
        return True, "schema check unavailable (validator not importable)"
    try:
        return vc._validate_against_schema(data, MARK_SCHEMA_REL)
    except Exception as e:  # noqa: BLE001
        return True, f"schema check error: {e} (skipped)"


def _apply_mark_obj(eng: Path, obj: dict, require_depth: bool = True):
    """Apply ONE validated mark object THROUGH the existing mark() code path (so depth-substance, family
    roll-up and refusal logic are never bypassed), capturing mark()'s message. Returns (rc, detail):
    rc==0 => applied, rc!=0 => refused by mark()'s own rules (under-depth, missing reason, un-named family
    block, unknown category/leg). Pure field mapping from the artifact vocabulary onto mark()'s signature."""
    cat = str(obj.get("category") or "").strip()
    status = str(obj.get("status") or "").strip()
    count = obj.get("findings_count")
    if isinstance(count, bool):            # JSON true/false is never a count
        count = None
    attempts = obj.get("attempts")
    if isinstance(attempts, bool):
        attempts = None
    variants = [str(v).strip() for v in (obj.get("variants") or []) if str(v).strip()] or None
    escalations = [str(v).strip() for v in (obj.get("escalations") or []) if str(v).strip()] or None
    blocked_sub = [str(v).strip() for v in (obj.get("blocked_subsurfaces") or []) if str(v).strip()] or None
    note = obj.get("reason")
    depth_note = obj.get("depth_note")
    if depth_note is None:                 # `differential` is the documented alias for depth_note
        depth_note = obj.get("differential")
    evidence = obj.get("evidence")
    subsurface = obj.get("subsurface") or None
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = mark(eng, cat, status, count=count, note=note, as_json=False,
                  escalations=escalations, attempts=attempts, variants=variants,
                  depth_note=depth_note, evidence=evidence, require_depth=require_depth,
                  blocked_subsurfaces=blocked_sub, subsurface=subsurface)
    return rc, buf.getvalue().strip()


def ingest_marks(eng: Path, as_json: bool = False, require_depth: bool = True) -> int:
    """Discover every `<eng>/*/coverage_mark.json`, validate each against coverage_mark.schema.json, and fold
    each mark into coverage_ledger.json THROUGH the existing mark() path (so all depth-substance, sub-surface
    roll-up and refusal logic still applies — nothing is bypassed). Idempotent + concurrency-safe: each
    mark() call takes the ledger lock on its own (ingest never holds an outer lock, so a wave subagent's
    concurrent --mark can't deadlock against it). A successfully-ingested mark FILE is LEFT IN PLACE and
    logged — engagement artifacts are never silently deleted, and leaving the file keeps ingest idempotent
    (re-applying the same mark is a no-op in effect). Returns 0 only when every discovered mark applied
    cleanly; 2 when a mark file was malformed/schema-invalid or any individual mark was REFUSED (the per-mark
    report says which, so the orchestrator knows what stays re-drivable)."""
    eng = Path(eng)
    ledger_path = eng / LEDGER_NAME
    if not ledger_path.is_file():
        msg = f"[!] no {LEDGER_NAME} at {eng} (run: scripts/coverage.py --plan --engagement {eng})"
        print(json.dumps({"engagement": str(eng), "error": msg}, indent=2) if as_json else msg)
        return 2
    files = sorted(eng.glob("*/" + MARK_NAME))
    results = []
    rc_overall = 0
    for mf in files:
        rel = mf.relative_to(eng).as_posix()
        try:
            data = json.loads(mf.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as e:
            results.append({"file": rel, "ok": False, "applied": False,
                            "detail": f"unreadable / invalid JSON: {e}"})
            rc_overall = 2
            continue
        ok_schema, note = _validate_mark_doc(data)
        if not ok_schema:
            results.append({"file": rel, "ok": False, "applied": False, "detail": f"schema: {note}"})
            rc_overall = 2
            continue
        objs = data if isinstance(data, list) else [data]
        for idx, obj in enumerate(objs):
            if not isinstance(obj, dict):
                results.append({"file": rel, "index": idx, "ok": False, "applied": False,
                                "detail": "mark is not an object"})
                rc_overall = 2
                continue
            rc, detail = _apply_mark_obj(eng, obj, require_depth)
            applied = rc == 0
            results.append({"file": rel, "index": idx, "category": obj.get("category"),
                            "subsurface": obj.get("subsurface"), "status": obj.get("status"),
                            "ok": True, "applied": applied, "detail": detail})
            if not applied:
                rc_overall = 2
    if as_json:
        print(json.dumps({"engagement": str(eng), "mark_files": len(files),
                          "results": results, "pass": rc_overall == 0}, indent=2))
    else:
        if not files:
            print(f"ingest-marks: no {MARK_NAME} files under {eng} (nothing to ingest)")
        else:
            n_applied = sum(1 for r in results if r.get("applied"))
            n_refused = sum(1 for r in results if r.get("ok") and not r.get("applied"))
            n_bad = sum(1 for r in results if not r.get("ok"))
            print(f"ingest-marks: {len(files)} file(s); {n_applied} applied, "
                  f"{n_refused} refused, {n_bad} invalid")
            for r in results:
                tag = "applied" if r.get("applied") else ("INVALID" if not r.get("ok") else "REFUSED")
                where = r["file"] + (f"[{r['index']}]" if "index" in r else "")
                cat = r.get("category") or ""
                leg = f"/{r['subsurface']}" if r.get("subsurface") else ""
                st = r.get("status") or ""
                detail = ("  — " + r["detail"]) if r.get("detail") else ""
                print(f"  [{tag:^8}] {where}: {cat}{leg} -> {st}{detail}")
            print("\nNote: ingested mark files are left in place (engagement artifacts are never deleted).")
    return rc_overall


def _entry_substance_gap(hit: dict, m: dict):
    """The depth-substance gap of a ledger entry computed PURELY from its already-retained fields (attempts +
    variants_tried/escalations + an existing depth_note/differential/evidence, or >=1 finding) — no new
    input. None => the retained payload substantiates an `attempted` clear."""
    return attempted_substance_gap(hit, depth_thresholds(m, str(hit.get("id") or "")))


def reaffirm(eng: Path, cat_id: str, subsurface=None, as_json: bool = False) -> int:
    """Re-affirm an already-worked category against its ALREADY-RETAINED depth payload, with NO new free-text
    note — the replacement for the copy-paste-note loop (re-running `--mark <cat> --status attempted
    --depth-note "<the same note again>"` to re-assert a worked category tripped an oversight/duplication
    classifier). Recomputes depth_substantiated PURELY from the entry's retained fields: if the retained
    payload SUBSTANTIATES the clear, sets status=attempted (refreshing the ledger timestamp) and succeeds; if
    it is absent or insufficient, REFUSES (rc=2) naming the specific gap — it never invents a note. Supports
    --subsurface to re-affirm ONE family leg from its retained state, re-deriving the family roll-up.
    Concurrency-safe (own read-modify-write under the ledger lock)."""
    ledger_path = eng / LEDGER_NAME
    if not ledger_path.is_file():
        print(f"[!] no {LEDGER_NAME} at {eng} (run: scripts/coverage.py --plan --engagement {eng})")
        return 2
    m = _safe_map()
    with _FileLock(ledger_path):
        try:
            led = json.loads(ledger_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as e:
            print(f"[!] {LEDGER_NAME} invalid JSON: {e}")
            return 2
        cats = led.get("categories", [])
        hit = next((c for c in cats if c.get("id") == cat_id), None)
        if hit is None:
            ids = ", ".join(sorted(str(c.get("id")) for c in cats))
            print(f"[!] no category {cat_id!r} in ledger. known ids: {ids}")
            return 2
        fam = family_agents(m, cat_id)
        # --- sub-surface (family leg) reaffirm --------------------------------------------------------
        if subsurface:
            if not fam:
                print(f"[!] --subsurface is only valid on a `pattern: family` category (>1 sub-agents); "
                      f"{cat_id!r} is not one")
                return 2
            if subsurface not in fam:
                print(f"[!] {subsurface!r} is not a sub-agent of family {cat_id!r} (legs: {', '.join(fam)})")
                return 2
            legmap = subsurface_map(hit, fam)
            cur = legmap.get(subsurface)
            if cur is None:
                print(f"[!] refusing to reaffirm leg {subsurface!r} of {cat_id!r} — it has no retained "
                      f"status to reaffirm (mark the leg first).")
                return 2
            existing = next((s for s in (hit.get("subsurfaces") or [])
                             if str(s.get("agent") or s.get("id") or "").strip() == subsurface), {})
            roll = _apply_subsurface(hit, fam, subsurface, cur,
                                     existing.get("reason"), existing.get("findings_count"))
            led["generated_at"] = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            atomic_write(ledger_path, json.dumps(led, indent=2) + "\n")
            if as_json:
                print(json.dumps({"id": cat_id, "subsurface": subsurface, "subsurface_status": cur,
                                  "status": roll, "reaffirmed": True}, indent=2))
            else:
                print(f"ok: reaffirmed {cat_id} leg {subsurface} -> {cur}; family roll-up -> {roll}")
            return 0
        # --- category-level reaffirm ------------------------------------------------------------------
        # A family that records per-leg detail must NOT be reaffirmed while a leg is still uncovered — that
        # would mask an untested leg (the sub-surface rule). Refuse and name the uncovered legs.
        if fam:
            legmap = subsurface_map(hit, fam)
            uncovered = [a for a in fam if legmap.get(a) in ("pending", "blocked")]
            if legmap and uncovered:
                print(f"[!] refusing to reaffirm {cat_id!r} — family leg(s) {', '.join(uncovered)} are not "
                      f"covered (pending/blocked); reaffirm/mark those legs first. A family can't be "
                      f"reaffirmed over an untested leg.")
                return 2
        gap = _entry_substance_gap(hit, m)
        if gap is not None:
            print(f"[!] refusing to reaffirm {cat_id!r} — the retained depth payload does not substantiate "
                  f"the clear: {gap}. Re-run the class with the depth payload (--attempts / --variants / "
                  f"--depth-note or --evidence) or record findings; reaffirm will not invent a note. The "
                  f"category stays re-drivable.")
            return 2
        hit["status"] = "attempted"
        hit["depth_substantiated"] = True
        led["generated_at"] = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        atomic_write(ledger_path, json.dumps(led, indent=2) + "\n")
    if as_json:
        print(json.dumps({"id": cat_id, "status": "attempted", "depth_substantiated": True,
                          "reaffirmed": True, "findings_count": hit.get("findings_count")}, indent=2))
    else:
        print(f"ok: reaffirmed {cat_id} -> attempted (depth_substantiated from the retained payload; "
              f"no new note)")
    return 0


# --- PER-HOST SCHEDULING seed (autonomy loop-enforcement — host dimension) ------------------------ #
# The coverage ledger ranks CLASSES; this adds the orthogonal HOST dimension — which in-scope hosts are
# richest and which are blocked — so the autonomy loop + the strategist can ORDER host effort (hunt the
# rich hosts deep first, SAMPLE the long tail / blocked hosts) instead of pouring every shard onto host #1.
#
# ABSOLUTE INVARIANT (identical to the strategist's): this is ORDER + DEPTH-BUDGET ONLY. It never skips a
# host and never records a coverage status — every in-scope host still owes its FULL class coverage, which
# the coverage ledger + the recall floor enforce unchanged. "sample" is a budget tier (floor coverage), not
# a skip. `host_plan.json` is a ranking artifact, exactly like `hunt_plan.json`; coverage.py stays the sole
# ledger owner and this writes NO ledger.
HOST_PLAN_NAME = "host_plan.json"


def _host_of(value) -> str:
    """A stable host key from a bare host or a URL/endpoint value (scheme/path/userinfo/port stripped,
    lower-cased). '' when nothing host-like is present. Pure."""
    s = str(value or "").strip().lower()
    if not s:
        return ""
    if "://" in s:
        s = s.split("://", 1)[1]
    s = s.split("/", 1)[0].split("?", 1)[0]
    s = s.split("@")[-1]            # strip userinfo
    if s.startswith("[") and "]" in s:   # [ipv6]
        return s[1:s.index("]")]
    if s.count(":") == 1:          # host:port (not bare ipv6)
        s = s.split(":", 1)[0]
    return s


_ACCEPTED_VERDICTS = frozenset({"accepted", "blocked"})


def _finding_host(f) -> str:
    """The host an engagement finding lands on, derived from its asset/host/component URL (reuses `_host_of`).
    '' when the finding carries nothing host-like. Pure."""
    if not isinstance(f, dict):
        return ""
    return _host_of(f.get("asset") or f.get("host") or f.get("component") or "")


def _finding_accepted(f) -> bool:
    """True iff a finding is reviewer-ACCEPTED and real — the SAME acceptance gate the reporting/submission
    filters use: review.verdict ∈ {accepted, blocked}, else a bare lifecycle status 'verified'; a 'duplicate'
    never counts and a composite kill-chain is excluded (non-additive, no single host). Pure."""
    if not isinstance(f, dict) or f.get("composite"):
        return False
    st = str(f.get("status", "")).lower()
    if st == "duplicate":
        return False
    verdict = str(((f.get("review") or {}).get("verdict")) or "").lower()
    if verdict:
        return verdict in _ACCEPTED_VERDICTS
    return st == "verified"


def _confirmed_by_host(findings) -> dict:
    """{host: count of ACCEPTED findings on it} from an engagement findings list. {} when findings is
    falsy/None — so the finding-weighting is a strict no-op and the ranking stays byte-identical to the
    surface-only order. Pure."""
    out: dict = {}
    for f in findings or []:
        if _finding_accepted(f):
            h = _finding_host(f)
            if h:
                out[h] = out.get(h, 0) + 1
    return out


# --- VALUE-WEIGHTED host ordering (the target-value / HVT axis on the HOST dimension) ------------ #
# A per-host VALUE prior folded into the host sort so a high-VALUE host (payment / admin / PII — a value
# CHOKE-POINT) out-ranks a higher-SURFACE low-value host (a CDN): "position over severity". ORDER + DEPTH
# ONLY — identical invariant to the strategist + finding-weighting: value can REORDER a host sooner and
# DEEPEN its tier (standard -> deep), it NEVER drops a host, never lifts a blocked/zero-surface `sample`
# host off its floor, writes no ledger, and can never lower the recall floor. With no target_model /
# no asset_value the term is 0 and the order is BYTE-IDENTICAL to the surface-only ranking.
HOST_VALUE_WEIGHT = 20          # max value-prior (score=100) contribution to a host's sort priority — on the
#                                 scale of ~2 accepted findings (finding_weight=10); a prior, never an override.
HOST_VALUE_DEEP_THRESHOLD = 45  # host_value >= this (the `sensitive` band floor) bumps a standard host -> deep.
_VALUE_TIER_BANDS = (("crown-jewel", 70), ("sensitive", 45), ("standard", 20), ("low", 0))


def _value_tier_for(score) -> str:
    """Map a 0-100 host value score to its ordinal band (crown-jewel>=70 / sensitive45-69 / standard20-44 /
    low<20) — mirrors scripts/value_rank.tier_for without a hard import. Pure."""
    try:
        s = float(score)
    except (TypeError, ValueError):
        return "low"
    for tier, floor in _VALUE_TIER_BANDS:
        if s >= floor:
            return tier
    return "low"


def _host_value_map(surface_ledger, target_model, hosts) -> dict:
    """{host: MAX asset_value.score routed to it} — the per-host VALUE prior.

    Primary source: each surface element's OPTIONAL `asset_value.score` (populated by surface.py --plan when
    a target_model exists). Fallback: target_model crown_jewels whose surface_ref / asset_ref / name resolves
    (via `_host_of`) to a KNOWN host — so value still lands even if the ledger wasn't re-stamped. {} (every
    host 0) when neither is present, making the value term a strict no-op (byte-identical order). Pure."""
    out: dict = {}
    known = set(hosts or [])

    def _bump(raw, score, *, require_known=False):
        if not isinstance(score, (int, float)):
            return
        h = _host_of(raw)
        if not h or (require_known and h not in known):
            return
        s = int(score)
        if s > out.get(h, 0):
            out[h] = s

    for s in (surface_ledger or {}).get("surfaces", []) or []:
        if not isinstance(s, dict):
            continue
        av = s.get("asset_value")
        if isinstance(av, dict) and av.get("score") is not None:
            _bump(s.get("value") or s.get("host") or "", av.get("score"))
    for cj in (target_model or {}).get("crown_jewels", []) or []:
        if not isinstance(cj, dict):
            continue
        vobj = cj.get("value") if isinstance(cj.get("value"), dict) else {}
        score = vobj.get("score")
        if score is None:
            continue
        # a crown-jewel ref may be a bare id (no host) — require_known filters those out, so a bogus
        # pseudo-host never enters the map.
        for ref in list(cj.get("surface_refs") or []) + [cj.get("asset_ref"), cj.get("name")]:
            _bump(ref, score, require_known=True)
    return out


def host_ranking(host_discovery, surface_ledger, transport_health=None, *, deep_fraction=0.3,
                 findings=None, finding_weight=10, target_model=None,
                 value_weight=HOST_VALUE_WEIGHT, value_deep_threshold=HOST_VALUE_DEEP_THRESHOLD) -> list:
    """Rank in-scope hosts by how much attack SURFACE routes to them AND by confirmed PRODUCTIVITY — a host
    that already yielded an ACCEPTED finding is the best place to spend the next wave (chaining, adjacent
    endpoints/objects) — demoting transport-BLOCKED hosts to the `sample` tier so a wave doesn't pour depth
    into a WAF wall. Returns a list of {host, rank, surface_count, confirmed_findings, blocked, tier} where
    tier ∈ {deep, standard, sample}; the richest `deep_fraction` of hosts (unblocked) are `deep`, blocked or
    zero-surface hosts are `sample`, the rest are `standard`.

    FINDING-WEIGHTING is ORDER + DEPTH-TIER only: each host's count of ACCEPTED findings adds
    `finding_weight` per finding to its sort priority (so a finding-bearing host outranks an equal-surface
    never-productive one), and a `standard` host carrying an accepted finding is bumped ONE tier to `deep`.
    It NEVER lifts a `sample` host (a blocked / zero-surface host stays floor-covered) and NEVER drops a host
    — a mis-weight can only RE-ORDER, never lower the recall floor. With no `findings` it is a strict no-op
    and the ranking is byte-identical to the surface-only order.

    VALUE-WEIGHTING (`target_model`) is the same ORDER + DEPTH-TIER prior on the VALUE axis: each host's
    `host_value` (= MAX `asset_value.score` over its surface elements, falling back to a target_model
    crown-jewel resolving to the host) adds up to `value_weight` to its sort priority, so a high-VALUE host
    (a payment/admin/PII choke-point) out-ranks a higher-SURFACE low-value host — "position over severity".
    A `standard` host whose `host_value >= value_deep_threshold` is bumped ONE tier to `deep` (the
    choke-point -> deep rule). Each valued host also carries an OPTIONAL informational `value` {score,tier}.
    With no `target_model` / no asset_value the value term is 0, no `value` field is added, and the ranking
    is BYTE-IDENTICAL to today. Like finding-weighting it NEVER lifts a `sample` host and NEVER drops one.
    ORDER + DEPTH-BUDGET only — every host is still listed and still owes full class coverage. Pure (no I/O)."""
    hd = host_discovery or {}
    hosts: dict = {}
    for h in (hd.get("live_hosts") or []) + (hd.get("hosts") or []):
        if isinstance(h, dict):
            key = _host_of(h.get("host") or h.get("url") or "")
        else:
            key = _host_of(h)
        if key:
            hosts.setdefault(key, 0)
    for s in (hd.get("subdomains") or []):
        key = _host_of(s)
        if key:
            hosts.setdefault(key, 0)
    for s in (surface_ledger or {}).get("surfaces", []) or []:
        if isinstance(s, dict):
            key = _host_of(s.get("value") or s.get("host") or "")
            if key:
                hosts[key] = hosts.get(key, 0) + 1
    blocked_hosts = set()
    for h in (transport_health or {}).get("hosts", []) or []:
        if isinstance(h, dict) and h.get("classification") == "blocked":
            bh = _host_of(h.get("host"))
            if bh:
                blocked_hosts.add(bh)
    confirmed = _confirmed_by_host(findings)   # {host: accepted-finding count}; {} when no findings
    host_val = _host_value_map(surface_ledger, target_model, hosts)  # {host: max asset value}; {} when none

    def _value_term(h):
        hv = host_val.get(h, 0)
        # 0 (int) when no value, so with no target_model the key == (-surface - finding, host) == today.
        return (value_weight * hv / 100.0) if hv else 0
    # finding priority adds `finding_weight` per accepted finding + the value prior, so a productive OR a
    # high-VALUE host outranks an equal-surface never-productive low-value one. With neither, every added
    # term is 0 -> key == (-surface, host) == the surface-only order (byte-identical).
    ranked = sorted(hosts.items(),
                    key=lambda kv: (-(kv[1]) - finding_weight * confirmed.get(kv[0], 0) - _value_term(kv[0]),
                                    kv[0]))
    n = len(ranked)
    deep_cut = max(1, int(round(n * deep_fraction))) if n else 0
    out = []
    for i, (host, cnt) in enumerate(ranked):
        fc = confirmed.get(host, 0)
        if host in blocked_hosts:
            tier = "sample"              # a blocked host is sampled, not depth-hunted (ADAPT-TIMING)
        elif i < deep_cut and cnt > 0:
            tier = "deep"
        elif cnt > 0:
            tier = "standard"
        else:
            tier = "sample"              # zero-surface host: floor coverage only, not depth
        # FINDING + CHOKE-POINT BUMP: a productive OR high-VALUE `standard` host earns `deep` for the next
        # wave (chaining / adjacent objects on a payment/admin/PII choke-point). STRICTLY standard->deep — it
        # never lifts a `sample` host (a blocked host stays sampled so a wave doesn't pour depth into a WAF
        # wall; a zero-surface host stays on its floor tier), so the recall floor and the WAF-wall demotion
        # are untouched.
        hv = host_val.get(host, 0)
        if tier == "standard" and (fc > 0 or hv >= value_deep_threshold):
            tier = "deep"
        rec = {"host": host, "rank": i + 1, "surface_count": cnt, "confirmed_findings": fc,
               "blocked": host in blocked_hosts, "tier": tier}
        # OPTIONAL informational value tag — added ONLY for a valued host, so with no target_model the host
        # dict is byte-identical to today (no `value` key at all).
        if hv > 0:
            rec["value"] = {"score": hv, "tier": _value_tier_for(hv)}
        out.append(rec)
    return out


def build_host_plan(eng, host_discovery=None, surface_ledger=None, transport_health=None,
                    findings=None, target_model=None) -> dict:
    """The host-plan artifact (ranked hosts + per-host tier) — ORDER + DEPTH-BUDGET only, NEVER a skip.
    `findings` (the engagement's accepted findings) weight a productive host UP the order and may bump it one
    tier (standard->deep). `target_model` (the post-recon VALUE model) adds the per-host VALUE prior so a
    high-value choke-point out-ranks a higher-surface low-value host and may bump standard->deep, and tags
    each valued host with an OPTIONAL `value` {score,tier}. Both absent => the surface-only order,
    byte-identical to before."""
    return {
        "engagement": Path(eng).name if eng else "",
        "generated_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "note": ("ORDER + DEPTH-BUDGET only — every in-scope host still owes its FULL class coverage; "
                 "'sample' is a floor-coverage budget tier, never a skip. A confirmed finding or a high "
                 "asset value only re-orders / bumps a host's depth tier, never drops one. coverage.py owns "
                 "the ledger; this writes none."),
        "hosts": host_ranking(host_discovery, surface_ledger, transport_health, findings=findings,
                              target_model=target_model),
    }


def _latest_transport_health(eng: Path):
    """Best-effort: the latest diagnostics run's transport_health (runtime/diagnostics.json runs[-1]), so a
    blocked host is demoted to `sample`. None when absent/unreadable."""
    try:
        doc = json.loads((eng / "runtime" / "diagnostics.json").read_text(encoding="utf-8"))
        runs = doc.get("runs") if isinstance(doc, dict) else None
        if isinstance(runs, list) and runs and isinstance(runs[-1], dict):
            return runs[-1].get("transport_health")
    except Exception:  # noqa: BLE001
        pass
    return None


def host_plan_cmd(eng: Path, as_json: bool = False) -> int:
    """Build + write <eng>/host_plan.json from the engagement's recon artifacts (host_discovery + surface
    ledger + the latest transport health). ORDER + DEPTH-BUDGET only — writes NO coverage ledger."""
    def _rj(p):
        try:
            return json.loads(Path(p).read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001
            return None
    hd = (_rj(eng / "host-discovery" / "host_discovery.json")
          or _rj(eng / "host_discovery.json") or {})
    surf = _rj(eng / SURFACE_LEDGER_NAME) or {}
    th = _latest_transport_health(eng)
    findings = _discover_findings(eng)   # accepted findings weight a productive host up/into deep (ORDER+tier)
    tm = _rj(eng / "target_model.json") or {}   # VALUE prior: a high-value choke-point ranks sooner/deeper
    doc = build_host_plan(eng, hd, surf, th, findings, target_model=tm)
    out = eng / HOST_PLAN_NAME
    out.parent.mkdir(parents=True, exist_ok=True)
    atomic_write(out, json.dumps(doc, indent=2) + "\n")
    if as_json:
        print(json.dumps(doc, indent=2))
    else:
        tiers = {}
        for h in doc["hosts"]:
            tiers[h["tier"]] = tiers.get(h["tier"], 0) + 1
        print(f"# Host plan -- {doc['engagement']}  ({len(doc['hosts'])} hosts: "
              + ", ".join(f"{k}={v}" for k, v in sorted(tiers.items())) + ")")
        for h in doc["hosts"][:20]:
            flag = " [BLOCKED]" if h["blocked"] else ""
            fflag = f" findings={h['confirmed_findings']}" if h.get("confirmed_findings") else ""
            vflag = f" value={h['value']['score']}({h['value']['tier']})" if h.get("value") else ""
            print(f"- [{h['tier']:^8}] {h['host']:<32} surface={h['surface_count']}{fflag}{vflag}{flag}")
        print(f"\nwrote {out}  (ORDER + depth only — every host still owes full class coverage)")
    return 0


SURFACE_LEDGER_NAME = "surface_ledger.json"


def main() -> int:
    ap = argparse.ArgumentParser(description="Redstrike deterministic routing + coverage ledger.")
    ap.add_argument("--plan", action="store_true", help="emit a coverage ledger from map + signals")
    ap.add_argument("--validate", action="store_true", help="validate an engagement's coverage_ledger.json")
    ap.add_argument("--mark", metavar="CATEGORY_ID",
                    help="update one ledger category in the engagement (use with --status; needs --engagement)")
    ap.add_argument("--status", help="new status for --mark: " + "|".join(sorted(_MARK_STATUSES)))
    ap.add_argument("--count", type=int, help="findings_count to set for --mark")
    ap.add_argument("--note", help="reason/note for --mark (required when status is skipped/n/a/blocked)")
    ap.add_argument("--escalations", help="--mark: comma-separated escalation.py ladder technique id(s) tried "
                    "(e.g. derive-not-assume,encoding-ladder); MERGED into the entry's escalations list")
    ap.add_argument("--attempts", type=int, help="--mark: count of distinct probe attempts run for this "
                    "category (depth-substance bar for a zero-finding 'attempted' clear)")
    ap.add_argument("--variants", help="--mark: comma-separated technique-variant id(s) actually tried; "
                    "MERGED into the entry's variants_tried (counts toward the depth-substance bar)")
    ap.add_argument("--depth-note", dest="depth_note", help="--mark: a differential/blocker note of real "
                    "length recording what the depth work observed (depth-substance bar)")
    ap.add_argument("--evidence", help="--mark: an evidence pointer for the depth work (notebook/log/path) "
                    "(satisfies the depth-substance bar's pointer requirement)")
    ap.add_argument("--require-depth", action="store_true", dest="require_depth",
                    help="--mark: REFUSE an 'attempted' flip that fails the depth-substance bar (rc=2, "
                    "nothing written) so the category stays re-drivable instead of a rubber-stamped clear")
    ap.add_argument("--blocked-subsurfaces", dest="blocked_subsurfaces",
                    help="--mark --status blocked: comma-separated sub-agent id(s)/host(s) that are blocked "
                    "on a `pattern: family` category (e.g. oauth, or auth.example.com). REQUIRED to block a "
                    "family — un-named siblings stay pending so a block can't absorb an untested sibling")
    ap.add_argument("--subsurface", dest="subsurface",
                    help="--mark: set ONE sub-surface (family leg / sub-agent) status on a `pattern: family` "
                    "category — `--mark <family> --subsurface <agent> --status <attempted|blocked|skipped|"
                    "pending|n/a>`. The family's top-level status becomes a derived worst-case roll-up so no "
                    "family status can mask an untested leg")
    ap.add_argument("--ingest-marks", action="store_true", dest="ingest_marks",
                    help="discover every <eng>/*/coverage_mark.json, validate each against "
                         "coverage_mark.schema.json, and fold it into the ledger THROUGH the --mark path "
                         "(the declarative, executor-emitted coverage path; needs --engagement)")
    ap.add_argument("--reaffirm", metavar="CATEGORY_ID",
                    help="re-affirm a category from its ALREADY-RETAINED depth payload with NO new note "
                         "(needs --engagement) — replaces the copy-paste-note loop. Add --subsurface for a "
                         "family leg. Refuses if the retained payload doesn't substantiate the clear")
    ap.add_argument("--close", action="store_true",
                    help="reconcile the ledger's findings_count+status from the engagement's findings at "
                         "close (needs --engagement); use --source-category for a white-box run")
    ap.add_argument("--source-category", dest="source_category", default=None,
                    help="--close: attribute every otherwise-unattributed finding to this category id "
                         "(e.g. code-audit for a scope.source engagement)")
    ap.add_argument("--host-plan", action="store_true", dest="host_plan",
                    help="write <eng>/host_plan.json — a ranked HOST plan (rich hosts deep, long-tail/blocked "
                         "hosts sampled) for ORDERING the hunt (needs --engagement). ORDER + depth only — it "
                         "writes NO ledger and never skips a host; every host still owes full class coverage")
    ap.add_argument("--list", action="store_true", help="print the routing map categories")
    ap.add_argument("--selftest", action="store_true", help="internal consistency check (CI)")
    ap.add_argument("--profile", default="full", choices=list(COVERAGE_PROFILES),
                    help="--plan: coverage profile (default full; 'ctf' disables the breadth gate with an "
                         "explicit recorded operator-scope provenance for single-objective CTF runs)")
    ap.add_argument("--set-profile", dest="set_profile", default=None, choices=list(COVERAGE_PROFILES),
                    help="apply a coverage profile to an EXISTING ledger (pending -> skipped-with-reason for "
                         "'ctf'; needs --engagement). Used by the launcher for --coverage-profile")
    ap.add_argument("--signals", help="signals JSON file, or '-' for stdin (omit = none => attempt all)")
    ap.add_argument("--enablements", default=None,
                    help="--plan: comma-separated operator enablements that are PROVIDED (identity-B,oob,"
                         "browser). Passing the flag turns on the enablement gate — a routed class that "
                         "REQUIRES a missing enablement is marked blocked:needs-enablement (surface "
                         "preserved, not a false clean). identity-B is also implied by the identities:multi "
                         "signal. Omit the flag to leave the gate off (recall-safe)")
    ap.add_argument("--waive-enablements", dest="waive_enablements", default=None,
                    help="--plan: comma-separated enablements the operator explicitly WAIVES (D4). A class whose "
                         "missing enablements are ALL waived stays ROUTED (recall-safe floor — a shallow pass "
                         "still runs) annotated enablement_waived (limited-faithfulness), instead of "
                         "blocked:needs-enablement. Only meaningful when the gate is on (--enablements given)")
    ap.add_argument("--phases", default="web", help="comma-separated active phases (default: web)")
    ap.add_argument("--scope-provenance", dest="scope_provenance", default=None,
                    help="--plan: path to a ci_scope.json (an EXPLICIT operator CI diff-scope). Records "
                         "explicit_operator_scope + scope_provenance (+ baseline_engagement_ref) on the ledger "
                         "so the recall/exhaustion gates KNOW the out-of-scope classes were operator-narrowed, "
                         "never a silent recall cut")
    ap.add_argument("--engagement", help="engagement dir (plan writes the ledger here; validate reads it)")
    ap.add_argument("--strict", action="store_true", help="validate: a missing ledger is a FAIL, not a warning")
    ap.add_argument("--json", action="store_true", dest="as_json", help="machine-readable output")
    args = ap.parse_args()

    if args.selftest:
        return selftest()
    m = load_map()
    if args.list:
        cmd_list(m, args.as_json)
        return 0

    if args.plan:
        signals = _load_signals(args.signals) if args.signals else None
        phases = {p.strip() for p in args.phases.split(",") if p.strip()}
        eng_name = Path(args.engagement).name if args.engagement else ""
        enablements = resolve_enablements(args.enablements, signals)
        waived = ({t.strip() for t in str(args.waive_enablements).split(",") if t.strip()}
                  if args.waive_enablements else None)
        led = plan(m, signals, phases, eng_name, provided_enablements=enablements,
                   waived_enablements=waived, profile=args.profile)
        # EXPLICIT OPERATOR SCOPE (recall-safety): when planning from a CI diff-scope, stamp the ledger so the
        # recall/exhaustion gates know the UNCHANGED-surface skips were operator-narrowed, not a silent cut.
        if args.scope_provenance:
            ci = None
            try:
                ci = json.loads(Path(args.scope_provenance).read_text(encoding="utf-8"))
            except Exception:  # noqa: BLE001 — a minimal stamp is still written; never fail the plan
                ci = None
            stamp_scope_provenance(led, ci, artifact=str(args.scope_provenance))
        if args.engagement:
            out = Path(args.engagement)
            out.mkdir(parents=True, exist_ok=True)
            with _FileLock(out / LEDGER_NAME):  # serialize the (re-)plan write vs concurrent --mark/--close
                atomic_write(out / LEDGER_NAME, json.dumps(led, indent=2) + "\n")
            if args.as_json:
                print(json.dumps(led, indent=2))
            else:
                _print_plan_human(led)
                print(f"\nwrote {out / LEDGER_NAME}")
        else:
            print(json.dumps(led, indent=2) if args.as_json else None)
            if not args.as_json:
                _print_plan_human(led)
        return 0

    if args.set_profile:
        if not args.engagement:
            ap.error("--set-profile needs --engagement")
        eng_p = Path(args.engagement)
        lp = eng_p / LEDGER_NAME
        if not lp.is_file():
            print(f"[!] no {LEDGER_NAME} at {eng_p} (run: scripts/coverage.py --plan --engagement {eng_p})")
            return 2
        with _FileLock(lp):
            try:
                led = json.loads(lp.read_text(encoding="utf-8"))
            except Exception as e:  # noqa: BLE001
                print(f"[!] {LEDGER_NAME} unreadable: {e}")
                return 2
            apply_coverage_profile(led, args.set_profile)
            led["generated_at"] = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            atomic_write(lp, json.dumps(led, indent=2) + "\n")
        if args.as_json:
            print(json.dumps({"engagement": str(eng_p), "coverage_profile": args.set_profile}, indent=2))
        else:
            print(f"coverage profile '{args.set_profile}' applied to {lp} (pending classes skipped-with-reason; "
                  f"explicit operator scope recorded)")
        return 0

    if args.ingest_marks:
        if not args.engagement:
            ap.error("--ingest-marks needs --engagement")
        return ingest_marks(Path(args.engagement), args.as_json)

    if args.reaffirm:
        if not args.engagement:
            ap.error("--reaffirm needs --engagement")
        return reaffirm(Path(args.engagement), args.reaffirm,
                        subsurface=args.subsurface, as_json=args.as_json)

    if args.host_plan:
        if not args.engagement:
            ap.error("--host-plan needs --engagement")
        return host_plan_cmd(Path(args.engagement), args.as_json)

    if args.close:
        if not args.engagement:
            ap.error("--close needs --engagement")
        changed = close_write(Path(args.engagement), source_category=args.source_category)
        if args.as_json:
            print(json.dumps({"engagement": args.engagement, "reconciled": changed}, indent=2))
        else:
            if changed:
                print(f"close: reconciled {len(changed)} categor"
                      f"{'y' if len(changed) == 1 else 'ies'} from findings: {', '.join(map(str, changed))}")
            else:
                print("close: no coverage categories to reconcile (no ledger, or no findings matched a category)")
        return 0

    if args.mark:
        if not args.engagement:
            ap.error("--mark needs --engagement")
        if not args.status:
            ap.error("--mark needs --status (" + "|".join(sorted(_MARK_STATUSES)) + ")")
        esc = [t.strip() for t in (args.escalations or "").split(",") if t.strip()] or None
        var = [t.strip() for t in (args.variants or "").split(",") if t.strip()] or None
        bsub = [t.strip() for t in (args.blocked_subsurfaces or "").split(",") if t.strip()] or None
        return mark(Path(args.engagement), args.mark, args.status,
                    args.count, args.note, args.as_json, escalations=esc,
                    attempts=args.attempts, variants=var, depth_note=args.depth_note,
                    evidence=args.evidence, require_depth=args.require_depth,
                    blocked_subsurfaces=bsub, subsurface=args.subsurface)

    if args.validate:
        if not args.engagement:
            ap.error("--validate needs --engagement")
        ok, lines, msgs, = validate(Path(args.engagement), m, args.strict)
        if args.as_json:
            extra = {}
            try:
                _ledp = Path(args.engagement) / LEDGER_NAME
                if _ledp.is_file():
                    _led = json.loads(_ledp.read_text(encoding="utf-8"))
                    _ubc = _untested_by_category(Path(args.engagement))
                    extra = {"redrivable": redrivable_ids(_led, m, _ubc),
                             "shallow_attempted": shallow_attempted_ids(_led, m, _ubc)}
            except Exception:  # noqa: BLE001
                extra = {}
            print(json.dumps({"engagement": args.engagement, "pass": ok,
                              "messages": msgs, "summary": lines, **extra}, indent=2))
        else:
            print(f"# Coverage validation -- {args.engagement}")
            for l in lines:
                print(f"  {l}")
            for msg in msgs:
                print(f"  - {msg}")
            print(f"\n{'PASS' if ok else 'FAIL'}: coverage ledger "
                  + ("accounts for every category." if ok else "has gaps (see above)."))
        return 0 if ok else 2

    ap.error("choose one of --plan / --validate / --mark / --ingest-marks / --reaffirm / --close / "
             "--host-plan / --list / --selftest")


if __name__ == "__main__":
    sys.exit(main())
