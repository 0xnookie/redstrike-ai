"""Cost / budget guardrails + per-leg cost attribution (P1.2).

Pure, stdlib-only helpers the autonomous loop uses to turn a single global ``--max-budget-usd``
into a bounded spending plan and a measured cost breakdown:

  * ``BudgetPolicy`` -- optional per-task (per-leg/shard) cap and a protected reserve band. When
    nothing is configured the legacy behaviour is byte-identical (each leg is capped at the
    remaining global budget and the existing BUDGET-WALL landing clause still fires in the final
    reserve band). When ``--task-budget-usd`` and/or ``--reserve-usd`` are set, each leg is capped
    at ``min(task_budget, remaining - reserve)`` so a single leg cannot burn the landing reserve;
    once remaining falls into the reserve band the loop enters FORCED WRAP-UP (the leg gets the
    remaining reserve to persist findings + write the report, with the BUDGET WALL clause in the
    prompt).
  * ``attribute_costs(legs, findings)`` -- sums the measured per-leg cost + token telemetry into a
    deterministic breakdown by model, shard, role and leg kind, plus mean cost-per-finding. Written
    to ``runtime/cost_attribution.json`` and attached to the diagnostics run record.
"""
from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path


def _f(v, default=0.0) -> float:
    try:
        return float(v)
    except (TypeError, ValueError):
        return float(default)


def _i(v, default=0) -> int:
    try:
        return int(v)
    except (TypeError, ValueError):
        return int(default)


@dataclass(frozen=True)
class BudgetPolicy:
    max_budget_usd: float = 0.0
    task_budget_usd: float | None = None
    reserve_usd: float = 0.0
    floor: float = 0.25
    enforce_reserve: bool = False     # True when the operator opted into task budget / reserve controls

    def remaining_fraction(self, remaining) -> float:
        total = _f(self.max_budget_usd)
        if total <= 0:
            return 0.0
        try:
            return max(0.0, min(1.0, _f(remaining) / total))
        except Exception:
            return 0.0

    def wrap_up(self, remaining) -> bool:
        """True when the remaining global budget has fallen into the protected reserve band (or the
        legacy BUDGET_RESERVE_FRAC band when no explicit policy was set). Drives the forced
        wrap-up / BUDGET-WALL landing clause."""
        rem = _f(remaining)
        if rem <= 0 or _f(self.max_budget_usd) <= 0:
            return False
        return rem <= _f(self.reserve_usd)

    def leg_budget(self, remaining) -> float:
        """The ``--max-budget-usd`` passed to the next leg/shard.

        Legacy default (no task budget, no explicit reserve): the full remaining budget (floored
        at BUDGET_FLOOR) -- unchanged. Opt-in policy: keep the reserve untouched while not in
        wrap-up, cap a leg at ``task_budget_usd``; in the reserve band grant what is left for the
        final landing leg (a wrap-up leg still cannot go below the floor)."""
        rem = _f(remaining)
        floor = _f(self.floor, 0.25)
        if rem <= floor:
            return floor
        if not self.enforce_reserve:
            if self.task_budget_usd and self.task_budget_usd > 0:
                return max(min(rem, _f(self.task_budget_usd)), floor)
            return rem
        reserve = max(0.0, _f(self.reserve_usd))
        if self.wrap_up(rem):
            return max(rem, floor)              # final landing leg may spend the reserve
        spendable = max(rem - reserve, 0.0)
        if self.task_budget_usd and self.task_budget_usd > 0:
            spendable = min(spendable, _f(self.task_budget_usd))
        return max(min(spendable, rem), floor)

    def wave_budget(self, remaining, n_active: int = 1) -> float:
        """The budget pool available to a concurrent pool wave (before partitioning across shards).
        Legacy default: the full remaining budget. Opt-in policy: remaining minus the reserve while
        outside wrap-up; the full remaining budget inside the wrap-up band."""
        rem = _f(remaining)
        floor = _f(self.floor, 0.25)
        if rem <= floor:
            return floor
        if not self.enforce_reserve or self.wrap_up(rem):
            return max(rem, floor)
        return max(rem - max(0.0, _f(self.reserve_usd)), floor)

    def clamp_shard(self, slice_budget) -> float:
        """Apply the per-shard (task) cap to a wave slice, keeping the floor."""
        b = _f(slice_budget)
        floor = _f(self.floor, 0.25)
        if self.task_budget_usd and self.task_budget_usd > 0:
            b = min(b, _f(self.task_budget_usd))
        return max(b, floor)

    def to_dict(self) -> dict:
        return {
            "max_budget_usd": round(_f(self.max_budget_usd), 6),
            "task_budget_usd": (round(_f(self.task_budget_usd), 6)
                                if self.task_budget_usd is not None else None),
            "reserve_usd": round(_f(self.reserve_usd), 6),
            "floor_usd": round(_f(self.floor), 6),
            "enforce_reserve": bool(self.enforce_reserve),
        }


def build_policy(max_budget_usd, *, task_budget_usd=None, reserve_usd=None,
                 floor: float = 0.25, reserve_frac: float = 0.12) -> BudgetPolicy:
    """Build a BudgetPolicy from CLI/env inputs. Pure.

    ``task_budget_usd`` is an explicit per-leg/shard cap; ``reserve_usd`` is an explicit reserve
    kept for the final wrap-up leg. When either is set the policy ENFORCES the reserve (default
    reserve = max(2*floor, reserve_frac*max_budget) if no explicit reserve was supplied). When
    neither is set the policy carries the legacy reserve band for the BUDGET-WALL clause while
    leaving leg budgets byte-identical to before."""
    total = max(0.0, _f(max_budget_usd))
    floor = max(0.0, _f(floor, 0.25))
    task = None
    if task_budget_usd is not None and _f(task_budget_usd) > 0:
        task = _f(task_budget_usd)
    explicit = (task is not None) or (reserve_usd is not None)
    if reserve_usd is not None:
        reserve = max(0.0, _f(reserve_usd))
    else:
        reserve = max(2 * floor, max(0.0, _f(reserve_frac, 0.12)) * total)
    if total > 0:
        reserve = min(reserve, total)
    if total <= 0:
        explicit = False
    return BudgetPolicy(max_budget_usd=total, task_budget_usd=task, reserve_usd=reserve,
                        floor=floor, enforce_reserve=bool(explicit))


# =================================================================================================
# Cost attribution
# =================================================================================================
_EMPTY_BUCKET = {"cost_usd": 0.0, "tokens_in": 0, "tokens_out": 0, "legs": 0}


def _add_bucket(d: dict, key: str, leg: dict) -> None:
    k = str(key if key not in (None, "") else "unknown")
    b = d.setdefault(k, dict(_EMPTY_BUCKET))
    b["cost_usd"] = round(_f(b.get("cost_usd")) + _f(leg.get("cost")), 6)
    b["tokens_in"] = _i(b.get("tokens_in")) + _i(leg.get("tokens_in"))
    b["tokens_out"] = _i(b.get("tokens_out")) + _i(leg.get("tokens_out"))
    b["legs"] = _i(b.get("legs")) + 1


def attribute_costs(legs, *, findings: int = 0) -> dict:
    """Deterministic cost + token attribution over per-leg records (diagnostics.leg_record shape).
    Returns total cost/tokens, per-model / per-shard / per-role / per-kind breakdowns, and
    mean cost per finding (None when there is no spend or no finding). Pure; never raises."""
    out = {
        "total_cost_usd": 0.0,
        "tokens_in": 0,
        "tokens_out": 0,
        "legs": 0,
        "findings": _i(findings),
        "cost_per_finding_usd": None,
        "by_model": {},
        "by_shard": {},
        "by_role": {},
        "by_kind": {},
    }
    if not isinstance(legs, list):
        return out
    for leg in legs:
        if not isinstance(leg, dict):
            continue
        out["legs"] += 1
        out["total_cost_usd"] = round(out["total_cost_usd"] + _f(leg.get("cost")), 6)
        out["tokens_in"] += _i(leg.get("tokens_in"))
        out["tokens_out"] += _i(leg.get("tokens_out"))
        _add_bucket(out["by_model"], leg.get("model") or "unknown", leg)
        if leg.get("shard") is not None:
            _add_bucket(out["by_shard"], f"shard-{leg.get('shard')}", leg)
        _add_bucket(out["by_role"], leg.get("role") or "executor", leg)
        _add_bucket(out["by_kind"], leg.get("kind") or "unknown", leg)
    for key in ("by_model", "by_shard", "by_role", "by_kind"):
        out[key] = {k: out[key][k] for k in sorted(out[key])}
    if out["findings"] > 0 and out["total_cost_usd"] > 0:
        out["cost_per_finding_usd"] = round(out["total_cost_usd"] / out["findings"], 6)
    return out


def write_cost_attribution(eng_dir, attribution: dict, *, policy: BudgetPolicy | None = None,
                           reason: str = "", spent: float | None = None) -> Path | None:
    """Best-effort persist ``runtime/cost_attribution.json`` for the console/operator. Never raises."""
    try:
        eng = Path(eng_dir)
        rt = eng / "runtime"
        rt.mkdir(parents=True, exist_ok=True)
        doc = {
            "tool": "costguard.write_cost_attribution",
            "policy": policy.to_dict() if isinstance(policy, BudgetPolicy) else None,
            "stop_reason": str(reason or ""),
            "spent_usd": (round(_f(spent), 6) if spent is not None else None),
            "remaining_usd": (round(max(0.0, _f(policy.max_budget_usd) - _f(spent)), 6)
                              if (policy is not None and spent is not None) else None),
            "attribution": attribution,
        }
        out = rt / "cost_attribution.json"
        tmp = rt / "cost_attribution.json.tmp"
        tmp.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
        os.replace(tmp, out)
        return out
    except Exception:
        return None
