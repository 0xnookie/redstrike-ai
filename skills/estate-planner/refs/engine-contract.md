# `estate_plan.json` — the consumed contract (match EXACTLY)

The autonomous resume loop consumes `estate_plan.json` to decide, ACROSS the estate, **which objective to
pursue, which path to walk toward it, and which host×class to hunt next** to advance that objective. The
estate-planner sits one altitude ABOVE the strategist: the strategist's `hunt_plan.json` orders ONE target's
class loop; the estate-planner's `estate_plan.json` orders work across many hosts + an AD domain + services and
ties it to operator objectives.

## What the consumer reads

| Concept | Where it reads it | Meaning |
|---|---|---|
| **objectives** | `objectives[]` (`{id, label, node, kind?, priority?}`) | the operator goals the plan drives toward (domain-admin, a crown-jewel host, a data store) |
| **graph** | `nodes[]` + `edges[]` | the estate attack graph — assets/credentials/privileges/reached states, and the `confirmed`/`candidate` transitions between them |
| **paths** | `paths[]` (`{objective, edges[], rank, status, confidence?, impact?}`) | the ranked objective-reachable routes; `rank` ascending (1 = best), `edges[]` IS the evidence chain |
| **next action** | `next_actions[]` (`{rank, host?, class, objective?, advances_edge?, depth_hint?}`) | the ordered cross-host queue — `rank` ascending (1 = hunt next); `class` is an ALREADY-ROUTED category |

## HOW it is actually wired (the real consumer)

The consumer is the resume loop's **continue-prompt estate-ordering overlay** in `cli/redstrike_cli/runloop.py`
— symmetric to the way `order_outstanding` consumes the strategist's `hunt_plan.json`. It is a pure ORDER
overlay layered ON TOP of the hunt_plan ranking; coverage.py stays the SOLE ledger owner (the plan writes no
ledger). Each resume leg:

1. `order_outstanding(...)` first ranks the OUTSTANDING coverage categories by `hunt_plan` rank (per target).
2. `order_outstanding_by_estate(outstanding, read_estate_plan(eng_dir))` then **lifts the host×class named by
   `next_actions[]` to the FRONT** of that already-ordered wave, in ascending estate `rank` (rank 1 hunted
   next), matching an estate `class` to a coverage category by exact id or the same hyphen-family fallback
   (estate `xss` covers `xss-reflected`). Every class the plan does NOT name keeps its normal priority AFTER
   the estate-named ones — nothing is dropped.
3. `_estate_focus_clause(eng_dir)` renders the `next_actions[]` into the continue-prompt as an explicit
   ESTATE-ORDERING + OBJECTIVE directive (a sibling of `_strategist_clause` / `host_focus_clause`), naming the
   host, the objective each move advances, the candidate edge it would confirm, and its depth hint.

```python
# cli/redstrike_cli/runloop.py — the REAL consumer (continue-prompt estate-ordering overlay)
outstanding = order_outstanding(outstanding_categories(ledger), read_hunt_plan(eng_dir))  # hunt_plan rank
outstanding = order_outstanding_by_estate(outstanding, read_estate_plan(eng_dir))         # estate to the FRONT
# ... and the prompt carries _estate_focus_clause(eng_dir): the ranked host×class moves + objective each
# advances, restating the ORDER + floor + approval invariants below so the engine can't read it as license.
```

An absent/empty `estate_plan.json` makes both the overlay and the clause no-ops — the wave is byte-for-byte the
normal hunt_plan-ordered, floor-safe loop.

## The CONFIRMED-vs-CANDIDATE edge rule (the load-bearing invariant)

- A **`confirmed`** edge is SOLID: `edges[i].status == "confirmed"` and `edges[i].evidence` resolves to real
  engagement state — reviewer-ACCEPTED `finding_ids` (RS-YYYY-NNN), accepted `chain_ids`, and/or evidenced
  `ad_paths`. The consumer may treat a confirmed edge as a walkable step.
- A **`candidate`** edge is a HYPOTHESIS: `edges[i].status == "candidate"`, no `evidence`, and a
  `candidate_for` naming the class whose hunt would confirm it. The consumer treats it as a hunt target, NOT
  a walkable step. There is no third status — an unproven edge is a candidate, full stop.
- A **`path`** is `confirmed` only if EVERY one of its edges is confirmed; any candidate leg makes the path
  `candidate`. A path's status is never stronger than its weakest edge. The next-action queue exists to
  convert the top paths' candidate legs into confirmed ones by routing the right host×class next.

## The estate-planner's obligations

- Every `confirmed` edge CITES real, already-accepted evidence — never a fabricated or hypothesised id.
- Every unproven transition is a `candidate` edge (marked `candidate_for`), never silently drawn as solid.
- `next_actions[].class` is always an ALREADY-ROUTED class; the queue re-ORDERS it, never skips or adds a
  coverage obligation, never lowers a floor (a `depth_hint` only ADDS effort above the escalation ladder),
  and never authorizes an exploit (the executor + its `*-verify` reviewer + the approval gate own that).
- `ledger_owner` stays `"coverage.py"` — the plan writes no ledger.

## Degraded / missing plan

If `estate_plan.json` is absent or stale, the engagement simply proceeds without cross-host objective
ordering — each target runs its normal strategist-ordered, floor-safe class loop. That is recall-safe: every
class is still routed and still owes the full ladder; the estate plan only optimizes ORDER + OBJECTIVE
pursuit on top of that floor, and can never cause a silent miss or move an attacker forward by itself.
