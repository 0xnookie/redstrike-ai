#!/usr/bin/env python3
"""
model_ledger.py -- Redstrike CROSS-MODEL diversity ledger (roadmap L-H): MEASURE what the `model:` pin
ASSERTS.

THE GAP. The framework ASSERTS cross-model verification diversity with a frontmatter `model:` pin — the
`exhaustion-adversary` is pinned to a DIFFERENT model than the executors and their `*-verify` reviewers, so a
shared-model "we're done" blind spot can't pass every gate. But the ACTUALLY DISPATCHED model is recorded
NOWHERE: the completion gate only checks that a verdict artifact EXISTS, never which model produced it. When a
safeguard terminates every subagent of one model and they all silently fall back to the SAME model, cross-model
collapses to same-model — and every gate STILL passes. The `model` field in exhaustion_review.schema.json is
self-reported free text, never cross-checked against what ran.

THE FIX (this module). Each dispatched agent records the model it ACTUALLY ran on into
`runtime/model_ledger.json`. `diversity_assessment()` answers: did the exhaustion-adversary (and/or the
`*-verify` reviewers) genuinely run on a DIFFERENT model FAMILY than the executors? The completion gate
(verify_completion.py) then surfaces "cross-model diversity unavailable" as a VISIBLE warning + a recorded
deliverable FACT — never a silent same-model pass.

It is a WARNING, not a hard fail. When a safeguard blocks the alternate model, same-model is a documented
LIMITATION, not a defect — the point is to SURFACE it, not to block the engagement. The exhaustion hard-gate's
pass condition (no_gaps_found) is unchanged.

"same model family" (the exact rule diversity_assessment uses). A model string is normalized to a family
token: lowercase, then match the Anthropic family keyword present in it — `opus` / `sonnet` / `haiku` (so
`claude-opus-4-8`, `opus`, `Opus 4.8` all normalize to `opus`). A string with no family keyword (another
vendor) is normalized by stripping its version/date digits and non-letters. Two models are the SAME FAMILY iff
their normalized tokens are EQUAL. Cross-model diversity is AVAILABLE iff the exhaustion-adversary — or a
`*-verify` reviewer — ran on a family NOT used by any executor.

Stdlib only. Lock-safe append (mirrors scripts/coverage.py). Examples:
  python scripts/model_ledger.py record --engagement <dir> --role executor --category xss --model opus
  python scripts/model_ledger.py record --engagement <dir> --role exhaustion-adversary --model sonnet \\
      --agent-id exhaustion-adversary
  python scripts/model_ledger.py assess --engagement <dir> [--json]
  python scripts/model_ledger.py read   --engagement <dir> [--json]
  python scripts/model_ledger.py --selftest
"""
import argparse
import datetime
import json
import os
import re
import sys
import time
from pathlib import Path

# atomic_write: one shared helper for ledger writes (same import dance coverage.py uses, so the module loads
# whether scripts/ is on sys.path or the module is path-loaded directly by a test / validate.py).
try:
    from atomicio import atomic_write
except ImportError:  # pragma: no cover - only hit under path-based loading without scripts/ on sys.path
    import importlib.util as _ilu
    _aspec = _ilu.spec_from_file_location("atomicio", str(Path(__file__).resolve().parent / "atomicio.py"))
    _amod = _ilu.module_from_spec(_aspec)
    _aspec.loader.exec_module(_amod)
    atomic_write = _amod.atomic_write


SCHEMA_VERSION = 1
RUNTIME_DIR = "runtime"
LEDGER_NAME = "model_ledger.json"


def _load_provenance():
    """Path-load scripts/provenance.py (Ed25519 receipt signer) lazily; None on any failure."""
    try:
        import importlib.util as _pu
        p = Path(__file__).resolve().parent / "provenance.py"
        if not p.is_file():
            return None
        spec = _pu.spec_from_file_location("rs_model_ledger_provenance", str(p))
        mod = _pu.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod
    except Exception:
        return None


def _attest_entry(entry: dict):
    """A dispatcher-attestation block binding the entry body to the launcher-held Ed25519 key, or None
    when signing is unavailable (the gate then reports the entry as unattested)."""
    try:
        prov = _load_provenance()
        if prov is None:
            return None
        return prov.attest_entry(entry)
    except Exception:
        return None


def verify_ledger(engagement) -> dict:
    """Verify every entry's attestation signature. Returns {ok, total, attested, errors}."""
    prov = _load_provenance()
    entries = read(engagement).get("entries") or []
    errors = []
    attested = 0
    for i, e in enumerate(entries):
        if not isinstance(e, dict):
            continue
        ok = bool(prov is not None and prov.verify_entry(e))
        if ok:
            attested += 1
        else:
            errors.append(f"entry {i} ({e.get('role')}/{e.get('agent_id') or '-'}) not dispatcher-attested")
    return {"ok": len(entries) == attested and not errors, "total": len(entries),
            "attested": attested, "errors": errors}
# the dispatched-agent roles this ledger records (mirrors the schema enum). `other` is the catch-all.
ROLES = ("executor", "reviewer", "exhaustion-adversary", "secondary-review", "other")
# PROVENANCE tags (HONESTY): how a record's model was determined, so a ledger entry never over-claims a
# runtime-proven dispatch it didn't observe. `source` is optional + free text (these are the sanctioned
# values; an unknown one is still stored verbatim), but the console/report read it to grade confidence.
#   dispatch-explicit      — an explicit --model / ANTHROPIC_MODEL-style string the CLI really passed to the engine
#   executor-convention-pin— the no-flag default leg: the KNOWN opus executor convention, NOT an observed string
#   agent-frontmatter-pin  — inferred AT CLOSE from the producing agent's `model:` frontmatter pin (reviewer/adversary)
#   subagent-stop          — observed from a SubagentStop event (only when the event reliably carries the model)
SOURCES = ("dispatch-explicit", "executor-convention-pin", "agent-frontmatter-pin", "subagent-stop")
_FAMILY_TOKENS = ("opus", "sonnet", "haiku")
# The ANCHOR vendor: the native-Anthropic default. The all-Claude default engagement runs the executor
# (opus), the primary reviewer (sonnet) and the adversary (opus/sonnet) all on THIS vendor — different
# FAMILIES, the SAME vendor. The vendor-diversity axis (below) is NARROWER than the family axis on purpose:
# family-diversity (opus vs sonnet) is the DEFAULT cross-model guarantee; vendor-diversity (anthropic vs
# deepseek) is the NEW axis that only matters when a NON-ANCHOR vendor is in play. So every vendor rule
# NO-OPS on the default (all legs map to ANCHOR_VENDOR).
ANCHOR_VENDOR = "anthropic"


# --- concurrent-writer safety (same advisory lock pattern as coverage.py) ------------------------- #
# A wave fans out as CONCURRENT subagents that each record their dispatched model. `atomic_write` keeps a
# reader from ever seeing a torn file, but two writers that each read-then-append would still clobber each
# other. A per-file advisory lock serializes the read-modify-append so every concurrent record survives.
class _FileLock:
    """Best-effort cross-process advisory lock via an exclusive lock file (stdlib only; identical behaviour on
    Windows + Linux/WSL). Spins up to ``timeout``; a lock older than ``stale`` is treated as abandoned and
    broken; if it still can't acquire by the deadline it proceeds anyway (degraded last-write-wins) rather than
    deadlock — ``atomic_write`` keeps the file un-torn either way."""

    def __init__(self, target, *, timeout: float = 30.0, poll: float = 0.05, stale: float = 120.0):
        self._path = str(target) + ".lock"
        self._timeout, self._poll, self._stale = timeout, poll, stale
        self._held = False

    def __enter__(self):
        Path(self._path).parent.mkdir(parents=True, exist_ok=True)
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
                    return self                 # proceed un-locked rather than block the whole wave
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


def _utcnow() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def model_family(model) -> str:
    """Normalize a model string to its FAMILY token (the unit the same-model check compares). Lowercase, then
    match the Anthropic family keyword present (opus/sonnet/haiku) so every spelling of a family collapses to
    one token (`claude-opus-4-8` / `opus` / `Opus 4.8` -> `opus`). A string with no family keyword (another
    vendor) is normalized by stripping version/date digits + non-letters. '' for an empty/None model. Pure."""
    if not model:
        return ""
    s = str(model).strip().lower()
    if not s:
        return ""
    for tok in _FAMILY_TOKENS:
        if tok in s:
            return tok
    cleaned = re.sub(r"[^a-z]+", "-", re.sub(r"[0-9]+", "", s)).strip("-")
    return cleaned or s


def vendor_of(model) -> str:
    """Normalize a model string to its VENDOR token (the LOCKED taxonomy, spec §2.1). This is NARROWER
    than ``model_family``: two Anthropic FAMILIES (opus, sonnet) are the SAME vendor 'anthropic'. That is
    the whole point — family-diversity (opus-executor vs sonnet-reviewer) is the DEFAULT cross-model
    guarantee (see ``model_family`` / ``diversity_assessment``); vendor-diversity (anthropic vs deepseek)
    is the NEW axis used ONLY for non-anchor runs. Rules, applied in order:
      * ANCHOR_VENDOR ('anthropic') if the string contains 'claude' OR an Anthropic family token
        (opus/sonnet/haiku) — so the DEFAULT executor(opus)/reviewer(sonnet)/adversary(opus) ALL map to
        the anchor and every new vendor rule NO-OPS on the all-Claude default;
      * 'deepseek' if it contains 'deepseek';
      * else the slug prefix before '/' if present (e.g. 'anthropic/claude..' -> 'anthropic',
        'deepseek/deepseek-v4.1-flash' -> 'deepseek', 'openai/gpt-4o' -> 'openai');
      * else 'unknown'.
    '' for an empty/None model. Pure, None-safe; never raises."""
    if not model:
        return ""
    s = str(model).strip().lower()
    if not s:
        return ""
    if "claude" in s:
        return ANCHOR_VENDOR
    for tok in _FAMILY_TOKENS:
        if tok in s:
            return ANCHOR_VENDOR
    if "deepseek" in s:
        return "deepseek"
    if "/" in s:
        return s.split("/", 1)[0].strip() or "unknown"
    return "unknown"


def _ledger_path(engagement) -> Path:
    return Path(engagement) / RUNTIME_DIR / LEDGER_NAME


def _read_raw(path: Path):
    """Parse the ledger file, or None when absent/unreadable (a half-written ledger must never crash a read)."""
    if not path.is_file():
        return None
    try:
        d = json.loads(path.read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001
        return None
    return d if isinstance(d, dict) else None


def _empty(engagement) -> dict:
    return {"version": SCHEMA_VERSION, "engagement": Path(engagement).name, "entries": []}


def record(engagement, role, category, model, agent_id=None, ts=None, source=None, attest=False) -> dict:
    """Append ONE dispatched-agent record to runtime/model_ledger.json (lock-safe + atomic, like coverage.py).

    role     — one of ROLES (executor / reviewer / exhaustion-adversary / secondary-review / other).
    category — the vulnerability class/category the agent worked (e.g. 'xss'); None for an engagement-level
               role (exhaustion-adversary / secondary-review).
    model    — the model the agent ACTUALLY ran on (whatever the dispatcher really dispatched, NOT the pin).
    agent_id — the dispatched agent/subagent id, when known (optional).
    source   — PROVENANCE of this record (optional, HONESTY tag): HOW the model was determined, so a record
               never over-claims a runtime-proven dispatch it didn't observe. One of SOURCES — e.g.
               `dispatch-explicit` (an explicit --model/env string the CLI really passed), `executor-convention-pin`
               (the no-flag default: the KNOWN opus executor convention, not an observed dispatch string),
               `agent-frontmatter-pin` (inferred at close from the producing agent's `model:` pin), or
               `subagent-stop` (observed from a SubagentStop event). Absent on older records (back-compatible).

    Records the raw `model` AND its derived `model_family` AND its derived `vendor` (vendor_of(model),
    spec §2.1 — NARROWER than the family: opus and sonnet are the same vendor 'anthropic') so the
    console + the family- and vendor-diversity checks never recompute. The `vendor` field is additive +
    back-compatible: older records that predate it derive it on read. Returns the written entry. Raises
    ValueError on an unknown role / an empty model."""
    role = str(role or "").strip()
    if role not in ROLES:
        raise ValueError(f"invalid role {role!r}; choose one of {list(ROLES)}")
    if not str(model or "").strip():
        raise ValueError("model is required (the ACTUAL dispatched model, not the frontmatter pin)")
    entry = {
        "role": role,
        "category": (str(category).strip() if category not in (None, "") else None),
        "model": str(model).strip(),
        "model_family": model_family(model),
        "vendor": vendor_of(model),
        "ts": ts or _utcnow(),
    }
    if agent_id:
        entry["agent_id"] = str(agent_id)
    if source not in (None, ""):
        entry["source"] = str(source).strip()
    if attest:
        att = _attest_entry(entry)
        if att:
            entry["attestation"] = att
    path = _ledger_path(engagement)
    with _FileLock(path):
        led = _read_raw(path)
        if not isinstance(led, dict) or not isinstance(led.get("entries"), list):
            led = _empty(engagement)
        led["version"] = led.get("version") or SCHEMA_VERSION
        led["engagement"] = led.get("engagement") or Path(engagement).name
        led["entries"].append(entry)
        led["generated_at"] = _utcnow()
        atomic_write(path, json.dumps(led, indent=2) + "\n")
    return entry


def record_safe(engagement, role, model, category=None, agent_id=None, ts=None, source=None,
                attest=False):
    """NON-RAISING thin wrapper around ``record`` for the DISPATCH code path (Keystone A).

    The whole point of the model ledger is that it is populated for EVERY engagement without relying on the
    orchestrator prose — so it is called from the per-leg/per-shard dispatch (runloop) and from the
    interactive run path, where a raise or a slow write must NEVER break or stall a hunt. This swallows every
    exception (returns None) and SKIPS a falsy/unknown model (an un-resolvable `inherit` default is recorded
    NOWHERE rather than as a meaningless entry — the diversity gate then honestly reports 'not measured'
    instead of a fabricated family). ``source`` tags the record's provenance (see ``record``). Returns the
    written entry, or None when it skipped/failed."""
    try:
        if not str(model or "").strip():
            return None
        return record(engagement, role, category, model, agent_id=agent_id, ts=ts, source=source,
                      attest=attest)
    except Exception:  # noqa: BLE001 — a ledger write can never break the dispatch it instruments
        return None


def read(engagement) -> dict:
    """The engagement's model ledger as a dict (always with an `entries` list), or an empty skeleton when the
    file is absent/unreadable. Never raises."""
    led = _read_raw(_ledger_path(engagement))
    if not isinstance(led, dict):
        return _empty(engagement)
    if not isinstance(led.get("entries"), list):
        led["entries"] = []
    return led


def _families_by_role(entries) -> dict:
    """Collect the distinct model FAMILIES recorded per role-group, plus the latest adversary family.
    Returns {exec, reviewer, adversary} sets + latest_adversary. reviewer groups the `reviewer` and
    `secondary-review` roles (both are verification diversity). Pure."""
    exec_f, rev_f, adv_f = set(), set(), set()
    latest_adv = None
    for e in entries or []:
        if not isinstance(e, dict):
            continue
        role = str(e.get("role") or "")
        fam = e.get("model_family") or model_family(e.get("model"))
        if not fam:
            continue
        if role == "executor":
            exec_f.add(fam)
        elif role in ("reviewer", "secondary-review"):
            rev_f.add(fam)
        elif role == "exhaustion-adversary":
            adv_f.add(fam)
            latest_adv = fam
    return {"exec": exec_f, "reviewer": rev_f, "adversary": adv_f, "latest_adversary": latest_adv}


def _vendors_by_role(entries) -> dict:
    """Collect the distinct model VENDORS recorded per role-group, plus the latest adversary vendor — the
    VENDOR-granularity parallel of ``_families_by_role`` (which groups by FAMILY). Reviewer groups the
    `reviewer` and `secondary-review` roles (both are verification diversity), exactly like the family
    helper. Each record's vendor is taken from its stored `vendor` field, falling back to
    ``vendor_of(model)`` for older records that predate the field (additive / back-compatible). Pure.

    NOTE (spec §2.1): this is NARROWER than ``_families_by_role`` — the default opus executor and sonnet
    reviewer are DIFFERENT families but the SAME vendor 'anthropic', so an all-Claude ledger yields a
    single {'anthropic'} across every role-group. Vendor-diversity therefore reports unavailable on the
    default BY DESIGN, while family-diversity (the existing guarantee) stays unchanged."""
    exec_v, rev_v, adv_v = set(), set(), set()
    latest_adv = None
    for e in entries or []:
        if not isinstance(e, dict):
            continue
        role = str(e.get("role") or "")
        ven = e.get("vendor") or vendor_of(e.get("model"))
        if not ven:
            continue
        if role == "executor":
            exec_v.add(ven)
        elif role in ("reviewer", "secondary-review"):
            rev_v.add(ven)
        elif role == "exhaustion-adversary":
            adv_v.add(ven)
            latest_adv = ven
    return {"exec": exec_v, "reviewer": rev_v, "adversary": adv_v, "latest_adversary": latest_adv}


def diversity_assessment(engagement) -> dict:
    """Did the verification roles run on a DIFFERENT model family than the executors?

    Returns {executors_models, reviewers_models, adversary_model, cross_model_available, reason}:
      * executors_models / reviewers_models — the distinct families each role-group ran on (sorted).
      * adversary_model — the exhaustion-adversary's family (the latest recorded), or None.
      * cross_model_available — True iff the exhaustion-adversary OR a `*-verify` reviewer ran on a family
        NOT used by any executor (genuine cross-model diversity). False when every role shares the executors'
        family (the same-model collapse) OR no executor model was recorded (can't be measured).
      * reason — one honest sentence explaining the verdict (goes into the deliverable + the gate warning).

    Pure read; never raises (a missing/unreadable ledger yields cross_model_available=False with a reason)."""
    fams = _families_by_role(read(engagement).get("entries"))
    exec_f, rev_f, adv_f = fams["exec"], fams["reviewer"], fams["adversary"]
    adversary_model = fams["latest_adversary"]
    if not exec_f:
        reason = ("no executor model recorded in runtime/model_ledger.json - cross-model diversity cannot be "
                  "measured (the model ledger is empty or missing executor records)")
        cross = False
    else:
        adversary_diverse = bool(adv_f - exec_f)
        reviewer_diverse = bool(rev_f - exec_f)
        cross = adversary_diverse or reviewer_diverse
        if cross:
            parts = []
            if adversary_diverse:
                parts.append(f"exhaustion-adversary ran on {sorted(adv_f - exec_f)}")
            if reviewer_diverse:
                parts.append(f"a *-verify reviewer ran on {sorted(rev_f - exec_f)}")
            reason = ("cross-model diversity achieved: " + "; ".join(parts)
                      + f" - a different family than the executors {sorted(exec_f)}")
        elif not adv_f:
            reason = (f"the exhaustion-adversary's dispatched model was never recorded; executors ran on "
                      f"{sorted(exec_f)} - cross-model diversity at the adversary is unproven")
        else:
            reason = (f"every verification role ran on the SAME model family as the executors {sorted(exec_f)} "
                      f"(adversary {sorted(adv_f)}) - the model: pin did NOT yield a different dispatched model "
                      f"(e.g. a safeguard blocked the alternate model and every agent fell back to one model); "
                      f"a documented limitation, surfaced - not a silent same-model pass")
    return {
        "executors_models": sorted(exec_f),
        "reviewers_models": sorted(rev_f),
        "adversary_model": adversary_model,
        "cross_model_available": cross,
        "reason": reason,
    }


def vendor_diversity_assessment(engagement) -> dict:
    """Did a verification role run on a different VENDOR than the executors? (spec §2.1/§3)

    This is the VENDOR axis — ADDITIVE and NARROWER than ``diversity_assessment``'s FAMILY axis. Two
    Anthropic FAMILIES (opus executor vs sonnet reviewer) are the SAME vendor 'anthropic', so the all-
    Claude default reports ``cross_vendor_available=False`` BY DESIGN (same vendor — a documented
    property, not a defect). Cross-VENDOR diversity (e.g. an anthropic executor verified by a deepseek
    reviewer, or vice-versa) is the NEW axis consulted ONLY when a non-anchor vendor is in play; the
    family-based guarantee (``diversity_assessment`` / ``reviewer_cross_model``) is untouched.

    Returns {executor_vendors, reviewer_vendors, adversary_vendor, cross_vendor_available, reason}
    (shape mirrors ``diversity_assessment``):
      * executor_vendors / reviewer_vendors — the distinct vendors each role-group ran on (sorted);
        reviewer groups `reviewer` + `secondary-review`.
      * adversary_vendor — the exhaustion-adversary's vendor (the latest recorded), or None.
      * cross_vendor_available — True iff the exhaustion-adversary OR a `*-verify` reviewer ran on a
        vendor NOT used by any executor (genuine cross-vendor diversity). False when every role shares
        the executors' vendor (incl. the all-anchor default) OR no executor vendor was recorded.
      * reason — one honest sentence (goes into the deliverable + the gate warning).

    Pure read; never raises (a missing/unreadable ledger yields cross_vendor_available=False + a reason)."""
    vens = _vendors_by_role(read(engagement).get("entries"))
    exec_v, rev_v, adv_v = vens["exec"], vens["reviewer"], vens["adversary"]
    adversary_vendor = vens["latest_adversary"]
    if not exec_v:
        reason = ("no executor vendor recorded in runtime/model_ledger.json - cross-vendor diversity "
                  "cannot be measured (the model ledger is empty or missing executor records)")
        cross = False
    else:
        adversary_diverse = bool(adv_v - exec_v)
        reviewer_diverse = bool(rev_v - exec_v)
        cross = adversary_diverse or reviewer_diverse
        if cross:
            parts = []
            if adversary_diverse:
                parts.append(f"exhaustion-adversary ran on vendor {sorted(adv_v - exec_v)}")
            if reviewer_diverse:
                parts.append(f"a *-verify reviewer ran on vendor {sorted(rev_v - exec_v)}")
            reason = ("cross-vendor diversity achieved: " + "; ".join(parts)
                      + f" - a different vendor than the executors {sorted(exec_v)}")
        elif (exec_v | rev_v | adv_v) <= {ANCHOR_VENDOR}:
            reason = (f"every leg ran on the anchor vendor '{ANCHOR_VENDOR}' (the all-Claude/native "
                      f"default - the opus executor and sonnet reviewer are different FAMILIES but the "
                      f"SAME vendor) - cross-vendor diversity is unavailable BY DESIGN, not a defect; the "
                      f"family-based cross-model guarantee (diversity_assessment) still applies unchanged")
        else:
            reason = (f"every verification role ran on the SAME vendor as the executors {sorted(exec_v)} "
                      f"(reviewers {sorted(rev_v)}, adversary {sorted(adv_v)}) - cross-vendor diversity "
                      f"was NOT achieved for this non-anchor run")
    return {
        "executor_vendors": sorted(exec_v),
        "reviewer_vendors": sorted(rev_v),
        "adversary_vendor": adversary_vendor,
        "cross_vendor_available": cross,
        "reason": reason,
    }


def reviewer_cross_model(engagement) -> dict:
    """Did a REVIEWER run on a model FAMILY different from the executors? This is the SPECIFIC cross-model
    guarantee the High/Critical block (verify_completion B1) enforces, and it is NARROWER than
    diversity_assessment's `cross_model_available`.

    The designed invariant (reviewer-model-tiering.md) is that the PRIMARY `*-verify` reviewer (sonnet) runs
    a DIFFERENT family than the executor (opus) — NOT that the second reviewer does: `adversarial-verify` is
    pinned opus = the SAME family as the executor, BY DESIGN. So the High/Crit guarantee rests on the
    REVIEWER axis (the `reviewer` + `secondary-review` populations grouped by _families_by_role), and this
    helper deliberately IGNORES the exhaustion-adversary axis (which diversity_assessment folds into
    cross_model_available) — a High/Crit accept whose reviewers all collapsed to the executor family is NOT
    cross-model-verified even if the adversary happened to run on a different family.

    Returns {reviewer_diverse, measurable, executors_models, reviewers_models, reason}:
      * reviewer_diverse — True iff >=1 reviewer family is NOT among the executor families (the designed
        sonnet-primary-vs-opus-executor state). This is what must hold for a High/Crit accept to ship.
      * measurable — True iff BOTH an executor family AND a reviewer family were recorded, so the comparison
        is grounded. False means the reviewer axis (or the executor axis) is absent/unpopulated, so
        cross-model-vs-executor CANNOT BE RULED OUT (the block must fire for a High/Crit accept). When not
        measurable, reviewer_diverse is forced False (an un-grounded comparison can never assert diversity).
      * reason — one honest sentence (goes into the block/warning + the deliverable).
    Pure read; never raises."""
    fams = _families_by_role(read(engagement).get("entries"))
    exec_f, rev_f = fams["exec"], fams["reviewer"]
    executors_models, reviewers_models = sorted(exec_f), sorted(rev_f)
    measurable = bool(exec_f) and bool(rev_f)
    if not measurable:
        if not exec_f and not rev_f:
            reason = ("no executor or reviewer model recorded in runtime/model_ledger.json - a reviewer's "
                      "cross-model diversity vs the executor cannot be measured (the ledger is empty/missing)")
        elif not rev_f:
            reason = (f"no reviewer model recorded (executors ran on {executors_models}) - whether a reviewer "
                      "ran on a different family than the executor cannot be ruled out")
        else:
            reason = (f"no executor model recorded (reviewers ran on {reviewers_models}) - whether a reviewer "
                      "ran on a different family than the executor cannot be ruled out")
        return {"reviewer_diverse": False, "measurable": False,
                "executors_models": executors_models, "reviewers_models": reviewers_models, "reason": reason}
    diverse = bool(rev_f - exec_f)
    if diverse:
        reason = (f"a reviewer ran on {sorted(rev_f - exec_f)} - a different family than the executors "
                  f"{executors_models} (the designed sonnet-primary-vs-opus-executor cross-model state)")
    else:
        reason = (f"every reviewer ran on the SAME model family as the executors {executors_models} - the "
                  "primary reviewer's cross-model-vs-executor guarantee COLLAPSED (e.g. a safeguard forced "
                  "the sonnet-pinned reviewer onto the executor's model)")
    return {"reviewer_diverse": diverse, "measurable": True,
            "executors_models": executors_models, "reviewers_models": reviewers_models, "reason": reason}


# --- P2: per-finding same-vendor reviewer audit for High/Critical findings ---------------------------- #
def _entry_vendor(e: dict) -> str:
    if not isinstance(e, dict):
        return ""
    return str(e.get("vendor") or vendor_of(e.get("model")) or "")


def finding_reviewer_vendor_audit(engagement, *, reviewer="", secondary_reviewer="", category=None,
                                  finding_id=None) -> dict:
    """Per-FINDING strengthening of the cross-vendor High/Critical check (P2).

    ``vendor_diversity_assessment`` is engagement-level: one cross-vendor reviewer recorded anywhere clears
    it. That misses a High/Critical finding whose OWN reviewer(s) ran on the same non-anchor vendor as its
    executor (a different finding's anchor reviewer hid it), or whose reviewer model was never recorded.
    This resolves the ledger entries for THIS finding's reviewer name(s) and its executor category and
    answers: did this finding get a reviewer on a vendor different from its non-anchor executor?

    The default all-anchor (all-Claude) engagement is a NO-OP: when the finding's executor vendors are
    empty or only ``ANCHOR_VENDOR``, ``applicable`` is False. Pure read; never raises.

    Returns {applicable, same_vendor, unmeasured, executor_vendors, reviewer_vendors, reviewer_models,
             reason}.
    """
    out = {
        "applicable": False, "same_vendor": False, "unmeasured": False,
        "executor_vendors": [], "reviewer_vendors": [], "reviewer_models": [],
        "reason": "no non-anchor executor vendor for this finding",
    }
    try:
        led = read(engagement)
        entries = [e for e in (led.get("entries") or []) if isinstance(e, dict)]
        exec_all = [e for e in entries if str(e.get("role") or "") == "executor"]
        exec_scope = exec_all
        cat = str(category or "").strip()
        if cat:
            by_cat = [e for e in exec_all if str(e.get("category") or "") == cat]
            if by_cat:
                exec_scope = by_cat
        exec_v = {v for v in (_entry_vendor(e) for e in exec_scope) if v}
        if not exec_v:
            return out
        non_anchor = sorted(v for v in exec_v if v != ANCHOR_VENDOR)
        if not non_anchor:
            return out
        out["applicable"] = True
        out["executor_vendors"] = sorted(exec_v)
        names = {str(x).strip() for x in (reviewer, secondary_reviewer) if str(x or "").strip()}
        verif_entries = [e for e in entries if str(e.get("role") or "") in
                         ("reviewer", "secondary-review", "exhaustion-adversary")]
        selected = []
        if names:
            selected = [e for e in verif_entries if str(e.get("agent_id") or "") in names]
        if not selected and cat:
            selected = [e for e in verif_entries
                        if str(e.get("role") or "") in ("reviewer", "secondary-review")
                        and str(e.get("category") or "") == cat]
        if not selected and not names:
            selected = [e for e in verif_entries if str(e.get("role") or "") in ("reviewer", "secondary-review")]
        rev_v = {v for v in (_entry_vendor(e) for e in selected) if v}
        out["reviewer_vendors"] = sorted(rev_v)
        out["reviewer_models"] = sorted({str(e.get("model") or "") for e in selected if e.get("model")})
        if not rev_v:
            out["unmeasured"] = True
            out["reason"] = ("no reviewer model vendor recorded for this finding's reviewer "
                             f"{sorted(names) or '(unnamed)'} while its executor ran on non-anchor vendor(s) "
                             f"{non_anchor} - cross-vendor review cannot be confirmed")
        elif not (rev_v - exec_v):
            out["same_vendor"] = True
            out["reason"] = (f"this finding's reviewer(s) ran on the SAME vendor {sorted(rev_v)} as its "
                             f"non-anchor executor {sorted(exec_v)}")
        else:
            out["reason"] = (f"this finding's reviewer ran on vendor {sorted(rev_v - exec_v)}, different "
                             f"from its executor {sorted(exec_v)}")
    except Exception:  # noqa: BLE001 - an audit read must never raise
        return out
    return out


# --- routing-$ observability (Wave-2 measurement activation) ----------------------------------------- #
# The `reviewers -> sonnet` tiering (reviewer-model-tiering.md) is the findings-per-$ lever: reviewers are the
# largest agent population and were retiered to the cheaper model. But that cost saving only MATERIALIZES if
# the reviewers ACTUALLY run on the pinned (cheaper) family — the one captured ledger showed all-opus, so the
# saving never landed. These pure helpers MEASURE the realized reviewer split against the pin so a silent
# opus-fallback (cost saving lost) is a recorded, visible fact — never an assertion. Pure reads; never raise.
REVIEWER_PIN_FAMILY = "sonnet"       # the family the `*-verify` reviewers are pinned to (reviewer-model-tiering.md)
EXECUTOR_CONVENTION_FAMILY = "opus"  # executors run inherit -> opus (the cyber-safeguard keeps them on opus)


def reviewer_split(engagement, pin: str = REVIEWER_PIN_FAMILY) -> dict:
    """The realized reviewer-model split (sonnet vs opus vs …) recorded in runtime/model_ledger.json.

    Returns {by_family, total, pin, off_pin, off_pin_families, ran_opus_despite_pin, measured}:
      * by_family — {family: count} across every `reviewer` + `secondary-review` record (the verification
        population the tiering targets);
      * total — reviewer dispatches recorded;
      * off_pin — how many ran on a family OTHER than ``pin`` (the cost saving that did NOT materialize);
      * ran_opus_despite_pin — True iff a reviewer ran on the executor-convention family (opus) while pinned
        to the cheaper family (the exact `reviewers->sonnet saving never landed` regression);
      * measured — total > 0 (False ⇒ no reviewer dispatch recorded, so the split can't be measured).
    Pure; never raises."""
    by_family: dict = {}
    for e in read(engagement).get("entries") or []:
        if not isinstance(e, dict):
            continue
        if str(e.get("role") or "") not in ("reviewer", "secondary-review"):
            continue
        fam = e.get("model_family") or model_family(e.get("model"))
        if not fam:
            continue
        by_family[fam] = by_family.get(fam, 0) + 1
    total = sum(by_family.values())
    pin_fam = model_family(pin) or pin
    off = {f: n for f, n in by_family.items() if f != pin_fam}
    return {
        "by_family": dict(sorted(by_family.items())),
        "total": total,
        "pin": pin_fam,
        "off_pin": sum(off.values()),
        "off_pin_families": sorted(off),
        "ran_opus_despite_pin": (pin_fam != EXECUTOR_CONVENTION_FAMILY
                                 and by_family.get(EXECUTOR_CONVENTION_FAMILY, 0) > 0),
        "measured": total > 0,
    }


# --- A3: record reviewer / adversary model FAMILIES at close, from the agent `model:` frontmatter PIN ------
# Today only the EXECUTOR leg auto-records (runloop.record_leg_model) — the reviewer + exhaustion-adversary +
# secondary-review models are recorded NOWHERE in code, so diversity_assessment() returns
# cross_model_available=False ("the exhaustion-adversary's dispatched model was never recorded") on essentially
# every autonomous run and reviewer_split stays dark. The SubagentStop event does NOT reliably carry the
# finishing subagent's model (chain_pressure.py drains + discards the payload and derives the engagement from
# --scope, not the event), so instead of over-claiming a runtime-observed dispatch this infers each
# reviewer/adversary model DETERMINISTICALLY from the `model:` frontmatter PIN of the agent that produced each
# artifact — which IS the selection mechanism here (reviewer model = the frontmatter pin). Every such record is
# tagged source="agent-frontmatter-pin" so it never pretends to be a runtime-proven dispatch. Idempotent (a
# re-run at a later close does not duplicate) and best-effort end to end (never raises). Stdlib only.
_FRONTMATTER_MODEL_RE = re.compile(r"^\s*model\s*:\s*(.+?)\s*$", re.IGNORECASE)


def agent_model_pin(repo, agent_name):
    """The `model:` frontmatter pin of `.claude/agents/<agent_name>.md` under `repo`, or None when the file /
    pin is absent. Reads ONLY the leading `---`…`---` frontmatter block. Pure read; never raises."""
    try:
        name = str(agent_name or "").strip()
        if name.endswith(".md"):
            name = name[:-3]
        if not name:
            return None
        p = Path(repo) / ".claude" / "agents" / f"{name}.md"
        if not p.is_file():
            return None
        text = p.read_text(encoding="utf-8", errors="replace")
        lines = text.splitlines()
        if not lines or lines[0].strip() != "---":
            return None
        for ln in lines[1:]:
            if ln.strip() == "---":
                break
            m = _FRONTMATTER_MODEL_RE.match(ln)
            if m:
                val = m.group(1).strip().strip('"').strip("'")
                return val or None
    except Exception:  # noqa: BLE001
        return None
    return None


def _existing_pin_keys(engagement) -> set:
    """The (role, agent_id) keys already recorded with source='agent-frontmatter-pin' — so a re-run at a later
    close never DUPLICATES the inferred reviewer/adversary records (the executor leg records are untouched: a
    different source + per-leg agent_id)."""
    keys = set()
    for e in read(engagement).get("entries") or []:
        if isinstance(e, dict) and e.get("source") == "agent-frontmatter-pin":
            keys.add((str(e.get("role") or ""), str(e.get("agent_id") or "")))
    return keys


def _reviewer_names_and_categories(engagement) -> dict:
    """{reviewer_agent_name: category} for every reviewer that wrote a verdict FILE this engagement — the
    root vault `reviews/<id>.verdict.json` + each per-skill `*/reviews/<id>.verdict.json`. The reviewer name
    is the verdict file's `reviewer` field (e.g. 'cors-verify'); the category is that name minus '-verify'.
    One entry per DISTINCT reviewer agent (a reviewer reviews its class's findings in one dispatch — recording
    once per class is the honest per-dispatch signal, not once per finding). Pure read; never raises."""
    eng = Path(engagement)
    out: dict = {}
    vfiles = list(eng.glob("reviews/*.verdict.json")) + list(eng.glob("*/reviews/*.verdict.json"))
    for vp in vfiles:
        if vp.name.endswith(".secondary.verdict.json"):
            continue  # secondary (cross-model) verdicts are handled separately
        try:
            vd = json.loads(vp.read_text(encoding="utf-8")) or {}
        except Exception:  # noqa: BLE001
            continue
        rev = str((vd.get("reviewer") or "")).strip()
        if not rev or not rev.lower().endswith("-verify"):
            continue
        cat = rev[: -len("-verify")] if rev.lower().endswith("-verify") else None
        out.setdefault(rev, cat)
    return out


def _has_secondary_review(engagement) -> bool:
    """True iff any cross-model SECONDARY (adversarial-verify) verdict exists this engagement — a sidecar
    `reviews/<id>.secondary.verdict.json` (root or per-skill). Pure read; never raises."""
    eng = Path(engagement)
    for vp in list(eng.glob("reviews/*.secondary.verdict.json")) + \
            list(eng.glob("*/reviews/*.secondary.verdict.json")):
        try:
            vd = json.loads(vp.read_text(encoding="utf-8")) or {}
        except Exception:  # noqa: BLE001
            continue
        if vd.get("verdict"):
            return True
    return False


def record_review_models_from_pins(engagement, repo, *, source="agent-frontmatter-pin") -> list:
    """AT CLOSE: record the reviewer / exhaustion-adversary / secondary-review model FAMILIES this engagement
    actually used, inferred from each producing agent's `model:` frontmatter PIN (the honest deterministic
    fallback — the SubagentStop event does not reliably carry the subagent model). Records, idempotently:
      * one `reviewer` record per DISTINCT `<class>-verify` agent that wrote a verdict file (model = its pin,
        category = the class, agent_id = the reviewer name);
      * one `exhaustion-adversary` record when runtime/exhaustion_review.json exists (model = the
        exhaustion-adversary.md pin, agent_id = 'exhaustion-adversary');
      * one `secondary-review` record when any `*.secondary.verdict.json` exists (model = the
        adversarial-verify.md pin, agent_id = 'adversarial-verify').
    Every record is tagged ``source`` (default 'agent-frontmatter-pin') so it never over-claims a
    runtime-proven dispatch. Best-effort: returns the list of written entries; never raises."""
    written: list = []
    try:
        eng = Path(engagement)
        existing = _existing_pin_keys(eng)

        def _emit(role, model, *, category=None, agent_id):
            if not model:
                return
            if (role, str(agent_id)) in existing:
                return
            ent = record_safe(eng, role, model, category=category, agent_id=agent_id, source=source,
                              attest=True)
            if ent:
                written.append(ent)
                existing.add((role, str(agent_id)))

        # per-class reviewers (one per distinct <class>-verify that produced a verdict)
        for rev, cat in sorted(_reviewer_names_and_categories(eng).items()):
            _emit("reviewer", agent_model_pin(repo, rev), category=cat, agent_id=rev)
        # the cross-model exhaustion adversary
        if (eng / "runtime" / "exhaustion_review.json").is_file():
            _emit("exhaustion-adversary", agent_model_pin(repo, "exhaustion-adversary"),
                  agent_id="exhaustion-adversary")
        # the cross-model second (adversarial) reviewer
        if _has_secondary_review(eng):
            _emit("secondary-review", agent_model_pin(repo, "adversarial-verify"),
                  agent_id="adversarial-verify")
    except Exception:  # noqa: BLE001 — a close-time inference can never break the teardown it instruments
        return written
    return written


def selftest() -> int:
    import tempfile
    # family normalization — every spelling of a family collapses to one token
    assert model_family("claude-opus-4-8") == "opus", model_family("claude-opus-4-8")
    assert model_family("Opus 4.8") == "opus"
    assert model_family("claude-sonnet-4-5-20250101") == "sonnet"
    assert model_family("Sonnet 5.5") == "sonnet"
    assert model_family("claude-3-5-haiku-20241022") == "haiku"
    assert model_family("") == "" and model_family(None) == ""
    # vendor_of (spec §2.1) — NARROWER than model_family: opus/sonnet/claude all map to the ANCHOR vendor
    assert vendor_of("claude-opus-5-5") == "anthropic", vendor_of("claude-opus-5-5")
    assert vendor_of("opus") == "anthropic" and vendor_of("sonnet") == "anthropic"
    assert vendor_of("Opus 4.8") == "anthropic" and vendor_of("claude-3-5-haiku") == "anthropic"
    assert vendor_of("anthropic/claude-sonnet-5-5") == "anthropic"
    assert vendor_of("deepseek/deepseek-v4.1-flash") == "deepseek", vendor_of("deepseek/deepseek-v4.1-flash")
    assert vendor_of("deepseek-v4-pro") == "deepseek"
    assert vendor_of("openai/gpt-4o") == "openai"       # slug prefix before '/'
    assert vendor_of("mistral-large") == "unknown"      # no claude/family/deepseek, no slug
    assert vendor_of("") == "" and vendor_of(None) == ""
    assert ANCHOR_VENDOR == "anthropic"
    # record / read round-trip + diversity True/False
    with tempfile.TemporaryDirectory() as d:
        eng = Path(d)
        record(eng, "executor", "xss", "opus")
        record(eng, "executor", "sqli", "claude-opus-4-8")   # same family, different spelling
        record(eng, "reviewer", "xss", "opus", agent_id="xss-reflected-verify")
        led = read(eng)
        assert len(led["entries"]) == 3, led
        assert led["entries"][0]["model_family"] == "opus", led["entries"][0]
        assert led["entries"][0]["vendor"] == "anthropic", led["entries"][0]   # additive vendor field
        a = diversity_assessment(eng)
        assert a["cross_model_available"] is False, a          # all opus so far
        # vendor axis: opus executor + opus reviewer are the SAME vendor 'anthropic' -> no cross-vendor
        va0 = vendor_diversity_assessment(eng)
        assert va0["cross_vendor_available"] is False, va0
        assert va0["executor_vendors"] == ["anthropic"], va0
        assert "by design" in va0["reason"].lower(), va0
        assert a["executors_models"] == ["opus"], a
        assert a["adversary_model"] is None, a
        # reviewer_cross_model (B1): the only reviewer-axis record so far is the opus `reviewer` above (same
        # family as the executors) -> measurable, but COLLAPSED (not diverse).
        rc0 = reviewer_cross_model(eng)
        assert rc0["measurable"] is True and rc0["reviewer_diverse"] is False, rc0
        assert rc0["reviewers_models"] == ["opus"], rc0
        record(eng, "exhaustion-adversary", None, "sonnet", agent_id="exhaustion-adversary")
        a2 = diversity_assessment(eng)
        assert a2["cross_model_available"] is True, a2          # adversary on a different family
        assert a2["adversary_model"] == "sonnet", a2
        # THE INVARIANT: a sonnet adversary over opus executors is FAMILY-diverse (above) yet still the
        # SAME vendor 'anthropic' -> cross-vendor stays False (the all-Claude default, by design).
        va1 = vendor_diversity_assessment(eng)
        assert va1["cross_vendor_available"] is False, va1
        assert va1["adversary_vendor"] == "anthropic", va1
        # reviewer_cross_model STILL not diverse: the sole reviewer-axis record is the opus `reviewer` above
        # (same family as the executors) — a diverse ADVERSARY does NOT make the REVIEWER axis cross-model.
        rc1 = reviewer_cross_model(eng)
        assert rc1["measurable"] is True and rc1["reviewer_diverse"] is False, rc1
        record(eng, "reviewer", "idor", "sonnet", agent_id="idor-verify")  # a sonnet primary reviewer lands
        rc2 = reviewer_cross_model(eng)
        assert rc2["measurable"] is True and rc2["reviewer_diverse"] is True, rc2  # now cross-model vs executor
        assert rc2["executors_models"] == ["opus"] and "sonnet" in rc2["reviewers_models"], rc2
    # empty / missing ledger -> not measurable, never raises
    with tempfile.TemporaryDirectory() as d:
        a3 = diversity_assessment(Path(d))
        assert a3["cross_model_available"] is False and a3["executors_models"] == [], a3
        rc3 = reviewer_cross_model(Path(d))  # B1: empty ledger -> unmeasurable, never diverse (block fires)
        assert rc3["measurable"] is False and rc3["reviewer_diverse"] is False, rc3
        # vendor axis on an empty ledger -> unavailable + a "cannot be measured" reason, never raises
        va3 = vendor_diversity_assessment(Path(d))
        assert va3["cross_vendor_available"] is False and va3["executor_vendors"] == [], va3
        assert "cannot be measured" in va3["reason"], va3
    # cross-VENDOR available: a non-anchor (deepseek) executor verified by the anchor (anthropic) reviewer
    with tempfile.TemporaryDirectory() as d:
        eng = Path(d)
        record(eng, "executor", "xss", "deepseek/deepseek-v4.1-flash")   # a NON-anchor executor
        record(eng, "reviewer", "xss", "sonnet", agent_id="xss-reflected-verify")  # anthropic reviewer
        va4 = vendor_diversity_assessment(eng)
        assert va4["cross_vendor_available"] is True, va4
        assert va4["executor_vendors"] == ["deepseek"] and va4["reviewer_vendors"] == ["anthropic"], va4
        # back-compat: an old record WITHOUT a stored `vendor` derives it from `model` on read
        led = read(eng)
        for e in led["entries"]:
            e.pop("vendor", None)
        atomic_write(_ledger_path(eng), json.dumps(led, indent=2) + "\n")
        va5 = vendor_diversity_assessment(eng)
        assert va5["cross_vendor_available"] is True, va5      # still derived, same verdict
        assert va5["executor_vendors"] == ["deepseek"], va5
    # record_safe: non-raising, skips a falsy model, swallows a bad role
    with tempfile.TemporaryDirectory() as d:
        eng = Path(d)
        assert record_safe(eng, "executor", "") is None            # falsy model -> skip
        assert record_safe(eng, "banana", "opus") is None          # bad role -> swallowed, not raised
        assert record_safe(eng, "reviewer", "sonnet", "xss") is not None
        assert len(read(eng)["entries"]) == 1
    # reviewer_split: realized reviewer family split + off-pin / opus-despite-pin flags
    with tempfile.TemporaryDirectory() as d:
        eng = Path(d)
        assert reviewer_split(eng)["measured"] is False            # no reviewer recorded
        record(eng, "reviewer", "xss", "sonnet")
        record(eng, "reviewer", "sqli", "sonnet")
        sp = reviewer_split(eng)
        assert sp["measured"] and sp["total"] == 2 and sp["off_pin"] == 0, sp
        assert sp["ran_opus_despite_pin"] is False, sp
        record(eng, "reviewer", "idor", "opus")                    # ran opus despite the sonnet pin
        sp2 = reviewer_split(eng)
        assert sp2["off_pin"] == 1 and sp2["off_pin_families"] == ["opus"], sp2
        assert sp2["ran_opus_despite_pin"] is True, sp2
    # source provenance tag: stored when given, absent when not (back-compatible)
    with tempfile.TemporaryDirectory() as d:
        eng = Path(d)
        e1 = record(eng, "executor", "xss", "opus", source="executor-convention-pin")
        assert e1["source"] == "executor-convention-pin", e1
        e2 = record(eng, "executor", "xss", "opus")
        assert "source" not in e2, e2
    # A3: record reviewer / adversary / secondary families from agent frontmatter PINS, idempotently
    with tempfile.TemporaryDirectory() as d:
        eng = Path(d)
        # a throwaway repo whose .claude/agents carry the real-world pins (reviewers sonnet, adversary sonnet,
        # adversarial-verify opus)
        repo = eng / "_repo"
        adir = repo / ".claude" / "agents"
        adir.mkdir(parents=True)
        (adir / "cors-verify.md").write_text("---\nname: cors-verify\nmodel: sonnet\n---\nbody\n", encoding="utf-8")
        (adir / "exhaustion-adversary.md").write_text("---\nmodel: sonnet\n---\n", encoding="utf-8")
        (adir / "adversarial-verify.md").write_text("---\nmodel: opus\n---\n", encoding="utf-8")
        assert agent_model_pin(repo, "cors-verify") == "sonnet"
        assert agent_model_pin(repo, "adversarial-verify.md") == "opus"
        assert agent_model_pin(repo, "no-such-agent") is None
        # the executor already recorded on opus (the leg); then the engagement's artifacts land
        record(eng, "executor", "xss", "opus", agent_id="leg-1", source="executor-convention-pin")
        (eng / "reviews").mkdir()
        (eng / "reviews" / "RS-2026-001.verdict.json").write_text(
            json.dumps({"verdict": "accepted", "reviewer": "cors-verify"}), encoding="utf-8")
        (eng / "reviews" / "RS-2026-001.secondary.verdict.json").write_text(
            json.dumps({"verdict": "accepted", "reviewer": "adversarial-verify"}), encoding="utf-8")
        (eng / "runtime").mkdir(exist_ok=True)
        (eng / "runtime" / "exhaustion_review.json").write_text(
            json.dumps({"verdict": "no_gaps_found"}), encoding="utf-8")
        wrote = record_review_models_from_pins(eng, repo)
        roles = sorted(w["role"] for w in wrote)
        assert roles == ["exhaustion-adversary", "reviewer", "secondary-review"], wrote
        assert all(w["source"] == "agent-frontmatter-pin" for w in wrote), wrote
        # idempotent: a second close does NOT duplicate the inferred records
        wrote2 = record_review_models_from_pins(eng, repo)
        assert wrote2 == [], wrote2
        # the adversary (sonnet) now differs from the executor family (opus) -> cross-model is MEASURED True
        a = diversity_assessment(eng)
        assert a["cross_model_available"] is True, a
        assert a["adversary_model"] == "sonnet", a
        # reviewer split now shows the sonnet-pinned reviewer + the opus secondary reviewer
        sp = reviewer_split(eng)
        assert sp["measured"] and sp["by_family"].get("sonnet", 0) >= 1, sp
    print("model_ledger.py selftest: OK (family-normalize, vendor_of + vendor-diversity (anchor no-op / "
          "cross-vendor / back-compat), record/read round-trip, diversity True/False, reviewer_cross_model "
          "True/False/unmeasurable, empty-ledger safe, record_safe, reviewer_split, source-provenance, "
          "frontmatter-pin inference)")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="Redstrike cross-model diversity ledger (roadmap L-H).")
    ap.add_argument("--selftest", action="store_true", help="internal consistency check (CI)")
    sub = ap.add_subparsers(dest="cmd")

    rec = sub.add_parser("record", help="append one dispatched-agent model record")
    rec.add_argument("--engagement", required=True, help="engagement dir (ledger at <dir>/runtime/model_ledger.json)")
    rec.add_argument("--role", required=True, choices=list(ROLES), help="the dispatched agent's role")
    rec.add_argument("--category", default=None, help="vuln class/category (omit for an engagement-level role)")
    rec.add_argument("--model", required=True, help="the model the agent ACTUALLY ran on (not the pin)")
    rec.add_argument("--agent-id", dest="agent_id", default=None, help="the dispatched agent/subagent id")

    rd = sub.add_parser("read", help="print the model ledger")
    rd.add_argument("--engagement", required=True)
    rd.add_argument("--json", action="store_true", dest="as_json")

    ass = sub.add_parser("assess", help="print the cross-model diversity assessment")
    ass.add_argument("--engagement", required=True)
    ass.add_argument("--json", action="store_true", dest="as_json")

    args = ap.parse_args()
    if args.selftest:
        return selftest()
    if args.cmd == "record":
        entry = record(args.engagement, args.role, args.category, args.model, args.agent_id, attest=True)
        print(json.dumps(entry, indent=2))
        return 0
    if args.cmd == "read":
        led = read(args.engagement)
        if args.as_json:
            print(json.dumps(led, indent=2))
        else:
            print(f"# Model ledger -- {led.get('engagement') or '(unnamed)'}  ({len(led.get('entries', []))} record(s))")
            for e in led.get("entries", []):
                cat = e.get("category") or "-"
                aid = f"  [{e['agent_id']}]" if e.get("agent_id") else ""
                print(f"- {e.get('role'):<20} {cat:<18} {e.get('model')} (family={e.get('model_family')}){aid}")
        return 0
    if args.cmd == "assess":
        a = diversity_assessment(args.engagement)
        if args.as_json:
            print(json.dumps(a, indent=2))
        else:
            print(f"# Cross-model diversity -- {Path(args.engagement).name}")
            print(f"  executors : {a['executors_models']}")
            print(f"  reviewers : {a['reviewers_models']}")
            print(f"  adversary : {a['adversary_model']}")
            print(f"  cross_model_available: {a['cross_model_available']}")
            print(f"  {a['reason']}")
            sp = reviewer_split(args.engagement)
            if sp["measured"]:
                print(f"  reviewer split (pin={sp['pin']}): {sp['by_family']}"
                      + (f"  -- {sp['off_pin']} off-pin ({', '.join(sp['off_pin_families'])})"
                         if sp["off_pin"] else "  -- all on pin")
                      + ("  [reviewers ran OPUS despite the pin -- the findings-per-$ saving did NOT land]"
                         if sp["ran_opus_despite_pin"] else ""))
            else:
                print("  reviewer split: no reviewer dispatch recorded -- not measured")
        return 0
    ap.error("choose a subcommand: record / read / assess  (or --selftest)")


if __name__ == "__main__":
    sys.exit(main())
