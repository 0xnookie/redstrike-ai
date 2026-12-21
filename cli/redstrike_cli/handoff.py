"""Fresh-context handoff + explicit context-compaction policy (P1.3).

Long autonomous runs keep accumulating conversation context in one resumed engine session. P1.3 adds an
explicit, file-backed context policy:

  * ``ContextPolicy`` / ``build_context_policy`` -- mode ``resume`` (default, legacy), ``fresh`` (every
    leg starts a clean session seeded only from on-disk state) or ``auto`` (reseed when the current
    session reaches a token threshold or a leg count). Thresholds come from CLI flags / env
    (``REDSTRIKE_CONTEXT_MODE``, ``REDSTRIKE_CONTEXT_TOKEN_THRESHOLD``,
    ``REDSTRIKE_CONTEXT_RESET_EVERY``).
  * ``plan_context`` -- pure per-leg decision: {fresh, resume, reason}.
  * ``build_handoff`` / ``write_handoff`` -- a compact, deterministic summary of the engagement's
    authoritative on-disk state (coverage outstanding, accepted findings, pending chains/probes,
    budget, objective profile, optional cross-engagement prior knowledge) written to
    ``runtime/handoff.json`` + ``runtime/handoff.md`` before every leg/wave. A fresh session gets a
    short ``handoff_clause`` pointing it at those files and at the key counts -- no reliance on
    remembered prior conversation.

Stdlib only. The handoff is an ORDER/CONTEXT artifact: it never marks coverage, skips a class or
asserts a gate result.
"""
from __future__ import annotations

import datetime as _dt
import json
import os
from dataclasses import dataclass
from pathlib import Path

CONTEXT_MODES = ("resume", "fresh", "auto")
DEFAULT_TOKEN_THRESHOLD = 250_000
HANDOFF_JSON_REL = "runtime/handoff.json"
HANDOFF_MD_REL = "runtime/handoff.md"
CONTEXT_POLICY_REL = "runtime/context_policy.json"


def _utcnow() -> str:
    return _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _int(v, default=0) -> int:
    try:
        return int(v)
    except (TypeError, ValueError):
        return int(default)


@dataclass(frozen=True)
class ContextPolicy:
    mode: str = "resume"
    token_threshold: int = DEFAULT_TOKEN_THRESHOLD
    reset_every_legs: int = 0

    def to_dict(self) -> dict:
        return {"mode": self.mode, "token_threshold": int(self.token_threshold),
                "reset_every_legs": int(self.reset_every_legs)}


def build_context_policy(mode=None, token_threshold=None, reset_every_legs=None, env=None) -> ContextPolicy:
    """Resolve a ContextPolicy from explicit args / env. Unknown mode raises ValueError (CLI catches
    and fails closed to the default with a clear message)."""
    e = env if env is not None else os.environ
    m = str(mode if mode is not None else e.get("REDSTRIKE_CONTEXT_MODE", "resume")).strip().lower() or "resume"
    if m not in CONTEXT_MODES:
        raise ValueError(f"unknown context mode {m!r} (known: {', '.join(CONTEXT_MODES)})")
    tt_raw = token_threshold if token_threshold is not None else e.get(
        "REDSTRIKE_CONTEXT_TOKEN_THRESHOLD", DEFAULT_TOKEN_THRESHOLD)
    re_raw = reset_every_legs if reset_every_legs is not None else e.get(
        "REDSTRIKE_CONTEXT_RESET_EVERY", 0)
    return ContextPolicy(mode=m, token_threshold=max(0, _int(tt_raw, DEFAULT_TOKEN_THRESHOLD)),
                         reset_every_legs=max(0, _int(re_raw, 0)))


def plan_context(*, leg_index: int, session_legs: int, session_tokens: int,
                 first_resume: bool, policy: ContextPolicy) -> dict:
    """Pure per-leg fresh-context decision. Returns {fresh, resume, reason}.

    * resume: never reseed (legacy). First leg honors first_resume, later legs resume.
    * fresh: every leg starts a clean session seeded from the on-disk handoff (fresh=True, resume=False).
    * auto: leg 0 honors first_resume; a later leg reseeds when the current session has reached
      ``reset_every_legs`` legs (when >0) or ``token_threshold`` cumulative tokens (when >0)."""
    if policy.mode == "resume":
        return {"fresh": False, "resume": bool(first_resume if leg_index == 0 else True),
                "reason": "resume-mode"}
    if policy.mode == "fresh":
        return {"fresh": True, "resume": False, "reason": "fresh-mode"}
    # auto
    if leg_index == 0:
        return {"fresh": False, "resume": bool(first_resume), "reason": "first-leg"}
    if policy.reset_every_legs > 0 and session_legs >= policy.reset_every_legs:
        return {"fresh": True, "resume": False,
                "reason": f"auto: {session_legs} leg(s) on session >= reset_every_legs={policy.reset_every_legs}"}
    if policy.token_threshold > 0 and session_tokens >= policy.token_threshold:
        return {"fresh": True, "resume": False,
                "reason": f"auto: session tokens {session_tokens} >= threshold {policy.token_threshold}"}
    return {"fresh": False, "resume": True, "reason": "auto: within limits"}


# =================================================================================================
# Handoff building
# =================================================================================================
def _load_json(path: Path):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except Exception:
        return None


def _host_of(value) -> str:
    s = str(value or "").strip().lower()
    if not s:
        return ""
    if "://" in s:
        try:
            from urllib.parse import urlsplit
            s = (urlsplit(s).hostname or "").strip().lower()
        except Exception:
            s = ""
    s = s.split("/", 1)[0].split("?", 1)[0]
    if s.startswith("[") and "]" in s:
        s = s[1:s.index("]")]
    if s.count(":") == 1:
        s = s.split(":", 1)[0]
    return s


def _discover_findings(eng: Path) -> list[dict]:
    seen: set = set()
    out: list[dict] = []
    docs = []
    root = eng / "findings.json"
    if root.is_file():
        docs.append(root)
    docs.extend(sorted(eng.glob("*/findings.json")))
    cons = eng / "report" / "findings_consolidated.json"
    if cons.is_file():
        docs.append(cons)
    for p in docs:
        doc = _load_json(p)
        if isinstance(doc, list):
            items = doc
        elif isinstance(doc, dict):
            items = list(doc.get("findings") or []) + list(doc.get("attack_chains") or [])
        else:
            continue
        for f in items:
            if not isinstance(f, dict):
                continue
            fid = str(f.get("id") or "")
            if not fid or fid in seen:
                continue
            seen.add(fid)
            out.append(f)
    return out


def _is_accepted(f: dict) -> bool:
    st = str(f.get("status") or "").lower()
    if st in ("verified", "accepted", "remediated"):
        return True
    verdict = str((f.get("review") or {}).get("verdict") or "").lower()
    return verdict in ("accepted", "blocked")


def _severity_rank(sev: str) -> int:
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "informational": 5}
    return order.get(str(sev or "").lower(), 9)


def _category_label(f: dict) -> str:
    c = f.get("category")
    if isinstance(c, dict):
        for k in ("cwe", "owasp", "wstg", "id", "name"):
            if c.get(k):
                return str(c[k])
    if isinstance(c, str) and c.strip():
        return c.strip()
    for k in ("class", "vuln_class"):
        if f.get(k):
            return str(f[k])
    return ""


def build_handoff(eng_dir, *, engagement_id: str = "", leg_index: int = 1,
                  context_mode: str = "resume", fresh: bool = False, fresh_reason: str = "",
                  session_id: str | None = None, budget: dict | None = None,
                  max_items: int = 25, prior_knowledge: list | None = None) -> dict:
    """Build the compact, deterministic handoff document from the engagement's on-disk state.
    Never raises on malformed artifacts (treats them as absent)."""
    eng = Path(eng_dir)
    scope = _load_json(eng / "runtime" / "scope.json") or {}
    led = _load_json(eng / "coverage_ledger.json") or {}
    findings = _discover_findings(eng)
    accepted = [f for f in findings if _is_accepted(f)]
    accepted.sort(key=lambda f: (_severity_rank(str(f.get("severity") or "")), str(f.get("id") or "")))

    counts = {"pending": 0, "attempted": 0, "blocked": 0, "skipped": 0, "n/a": 0, "pipeline": 0}
    outstanding = []
    cats = led.get("categories") if isinstance(led, dict) else []
    if not isinstance(cats, list):
        cats = []
    if isinstance(cats, list):
        for c in cats:
            if not isinstance(c, dict):
                continue
            st = str(c.get("status") or "").lower()
            if st == "na":
                st = "n/a"
            if st in counts:
                counts[st] += 1
            if st in ("pending", "blocked") and len(outstanding) < max_items:
                outstanding.append({"id": str(c.get("id") or c.get("name") or "?"), "status": st,
                                    "findings_count": _int(c.get("findings_count"), 0)})
    chain_pending = _load_json(eng / "runtime" / "chain-pending.json") or {}
    chain_n = _int(chain_pending.get("count") if isinstance(chain_pending, dict) else None, 0)
    if isinstance(chain_pending, dict) and not chain_n and isinstance(chain_pending.get("pending"), list):
        chain_n = len(chain_pending["pending"])
    probe = _load_json(eng / "runtime" / "probe_journal_active.json")
    probe_n = len(probe) if isinstance(probe, list) else (len(probe.get("groups") or []) if isinstance(probe, dict) else 0)

    recent = []
    for f in accepted[:max_items]:
        recent.append({
            "id": str(f.get("id") or ""),
            "severity": str(f.get("severity") or ""),
            "title": str(f.get("title") or "")[:160],
            "host": _host_of(f.get("asset") or f.get("host") or f.get("url") or ""),
            "category": _category_label(f),
        })
    budget = dict(budget or {})
    doc = {
        "version": 1,
        "generated_at": _utcnow(),
        "engagement": str(engagement_id or eng.name),
        "context": {
            "mode": str(context_mode or "resume"),
            "leg": int(leg_index),
            "fresh": bool(fresh),
            "fresh_reason": str(fresh_reason or ""),
            "session_id": session_id,
        },
        "objective": {
            "coverage_profile": str((led.get("coverage_profile") if isinstance(led, dict) else "") or
                                    scope.get("coverage_profile") or "full"),
            "mission": str(scope.get("mission") or ""),
            "coverage_profile_source": "ledger" if isinstance(led, dict) and led.get("coverage_profile") else (
                "scope" if scope.get("coverage_profile") else "default"),
        },
        "coverage": {
            "total": len(cats) if isinstance(cats, list) else 0,
            **counts,
            "outstanding": outstanding,
            "outstanding_total": sum(1 for c in cats if isinstance(c, dict)
                                     and str(c.get("status") or "").lower() in ("pending", "blocked")),
            "more_outstanding": max(0, sum(1 for c in cats if isinstance(c, dict)
                                            and str(c.get("status") or "").lower() in ("pending", "blocked"))
                                    - len(outstanding)),
        },
        "findings": {
            "total": len(findings),
            "accepted": len(accepted),
            "recent_accepted": recent,
        },
        "pending_work": {
            "chain_pending": chain_n,
            "probe_journal_groups": probe_n,
            "last_run": _last_run_summary(eng),
        },
        "budget": budget,
    }
    if prior_knowledge:
        doc["prior_knowledge"] = list(prior_knowledge)[:max_items]
    return doc


def _last_run_summary(eng: Path) -> dict:
    diag = _load_json(eng / "runtime" / "diagnostics.json")
    runs = diag.get("runs") if isinstance(diag, dict) else None
    if not isinstance(runs, list) or not runs:
        return {}
    last = runs[-1]
    if not isinstance(last, dict):
        return {}
    return {"outcome": last.get("outcome"), "loop_reason": last.get("loop_reason"),
            "findings_count": last.get("findings_count"), "degraded_reason": last.get("degraded_reason")}


def render_markdown(h: dict) -> str:
    """Human/agent-readable compact handoff (the markdown twin of handoff.json)."""
    ctx = h.get("context") or {}
    obj = h.get("objective") or {}
    cov = h.get("coverage") or {}
    fnd = h.get("findings") or {}
    pw = h.get("pending_work") or {}
    budget = h.get("budget") or {}
    lines = [
        f"# Handoff -- {h.get('engagement')}",
        "",
        f"- generated: {h.get('generated_at')}",
        f"- context: mode={ctx.get('mode')} leg={ctx.get('leg')} fresh={ctx.get('fresh')} "
        f"reason={ctx.get('fresh_reason') or '-'}",
        f"- objective: coverage_profile={obj.get('coverage_profile')} mission={obj.get('mission') or '-'}",
        f"- budget: spent=${budget.get('spent_usd', 0)} remaining=${budget.get('remaining_usd', '-')} "
        f"reserve=${budget.get('reserve_usd', '-')} wrap_up={budget.get('wrap_up', False)}",
        "",
        "## Coverage",
        "",
        f"total={cov.get('total', 0)} attempted={cov.get('attempted', 0)} pending={cov.get('pending', 0)} "
        f"blocked={cov.get('blocked', 0)} skipped={cov.get('skipped', 0)} n/a={cov.get('n/a', 0)}",
        "",
    ]
    outstanding = cov.get("outstanding") or []
    if outstanding:
        lines.append("Outstanding (pending/blocked) categories:")
        for c in outstanding:
            lines.append(f"- `{c.get('id')}` [{c.get('status')}] findings={c.get('findings_count', 0)}")
        if cov.get("more_outstanding"):
            lines.append(f"- ...and {cov.get('more_outstanding')} more (see coverage_ledger.json)")
        lines.append("")
    lines += ["## Findings", "",
              f"accepted={fnd.get('accepted', 0)} total={fnd.get('total', 0)}", ""]
    for f in fnd.get("recent_accepted") or []:
        lines.append(f"- `{f.get('id')}` [{f.get('severity')}] {f.get('title')} ({f.get('host') or '-'})")
    if fnd.get("recent_accepted"):
        lines.append("")
    lines += ["## Pending work", "",
              f"- chain_pending: {pw.get('chain_pending', 0)}",
              f"- probe_journal_groups: {pw.get('probe_journal_groups', 0)}"]
    last = pw.get("last_run") or {}
    if last:
        lines.append(f"- last_run: outcome={last.get('outcome')} loop_reason={last.get('loop_reason')} "
                     f"findings={last.get('findings_count')}")
    prior = h.get("prior_knowledge") or []
    if prior:
        lines += ["", "## Prior cross-engagement knowledge (read-only context; re-verify here)", ""]
        for k in prior:
            lines.append(f"- `{k.get('host')}` {k.get('category') or ''} [{k.get('severity') or ''}] "
                         f"{k.get('title') or ''} (from {k.get('engagement_id')}; status={k.get('status')})")
    lines += [
        "",
        "> This handoff is a compact summary of on-disk state only. The ledgers, findings.json, evidence",
        "> vault and scope.yaml remain authoritative; re-read them and continue from outstanding work.",
        "",
    ]
    return "\n".join(lines)


def handoff_clause(h: dict, max_outstanding: int = 10) -> str:
    """Short prompt clause for a FRESH session: point at the handoff files + key counts, warn that this
    context contains no prior conversation, and preserve all scope/approval gates."""
    ctx = h.get("context") or {}
    cov = h.get("coverage") or {}
    fnd = h.get("findings") or {}
    budget = h.get("budget") or {}
    outs = [str(c.get("id")) for c in (cov.get("outstanding") or [])[:max_outstanding]]
    reason = ctx.get("fresh_reason") or "fresh context"
    more = cov.get("more_outstanding") or 0
    out_txt = ", ".join(outs) + (f" (+{more} more)" if more else "") if outs else "(none parseable)"
    return (
        f" FRESH CONTEXT HANDOFF ({reason}): this is a NEW session seeded ONLY from the engagement state on "
        f"disk -- do NOT rely on remembered prior conversation. Before acting, read `{HANDOFF_JSON_REL}` and "
        f"`{HANDOFF_MD_REL}`. Authoritative snapshot: coverage attempted={cov.get('attempted', 0)} "
        f"pending={cov.get('pending', 0)} blocked={cov.get('blocked', 0)} "
        f"(outstanding: {out_txt}); accepted findings={fnd.get('accepted', 0)}; "
        f"chain_pending={(h.get('pending_work') or {}).get('chain_pending', 0)}; "
        f"budget remaining=${budget.get('remaining_usd', '-')}. Re-read the ledgers/findings/evidence on "
        f"disk and continue the outstanding work in order; the scope gate, approval gates and completion "
        f"gates are unchanged."
    )


def write_handoff(eng_dir, handoff: dict, *, policy: ContextPolicy | None = None) -> dict:
    """Write runtime/handoff.json + runtime/handoff.md (atomic) and, when a policy is given,
    runtime/context_policy.json. Returns the relative paths written. Never raises."""
    out = {}
    try:
        rt = Path(eng_dir) / "runtime"
        rt.mkdir(parents=True, exist_ok=True)
        for rel, text in ((HANDOFF_JSON_REL, json.dumps(handoff, indent=2) + "\n"),
                          (HANDOFF_MD_REL, render_markdown(handoff))):
            p = Path(eng_dir) / rel
            tmp = p.with_name(p.name + ".tmp")
            tmp.write_text(text, encoding="utf-8")
            os.replace(tmp, p)
            out[rel] = rel
        if isinstance(policy, ContextPolicy):
            pp = Path(eng_dir) / CONTEXT_POLICY_REL
            pdoc = {"policy": policy.to_dict(), "updated_at": _utcnow(),
                    "handoff": {"json": HANDOFF_JSON_REL, "markdown": HANDOFF_MD_REL}}
            tmp = pp.with_name(pp.name + ".tmp")
            tmp.write_text(json.dumps(pdoc, indent=2) + "\n", encoding="utf-8")
            os.replace(tmp, pp)
            out[CONTEXT_POLICY_REL] = CONTEXT_POLICY_REL
    except Exception:
        pass
    return out
