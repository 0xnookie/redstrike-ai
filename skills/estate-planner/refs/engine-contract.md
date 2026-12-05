# `estate_plan.json` — the consumed contract (match EXACTLY)

The operator and the orchestrator (and, below it, the per-target `strategist`) consume `estate_plan.json` to
decide, ACROSS the estate, **which objective to pursue, which path to walk toward it, and which host×class to
hunt next** to advance that objective. The estate-planner sits one altitude ABOVE the strategist: the
strategist's `hunt_plan.json` orders ONE target's class loop; the estate-planner's `estate_plan.json` orders
work across many hosts + an AD domain + services and ties it to operator objectives.

## What the consumer reads

| Concept | Where it reads it | Meaning |
|---|---|---|
| **objectives** | `objectives[]` (`{id, label, node, kind?, priority?}`) | the operator goals the plan drives toward (domain-admin, a crown-jewel host, a data store) |
| **graph** | `nodes[]` + `edges[]` | the estate attack graph — assets/credentials/privileges/reached states, and the `confirmed`/`candidate` transitions between them |
| **paths** | `paths[]` (`{objective, edges[], rank, status, confidence?, impact?}`) | the ranked objective-reachable routes; `rank` ascending (1 = best), `edges[]` IS the evidence chain |
| **next action** | `next_actions[]` (`{rank, host?, class, objective?, advances_edge?, depth_hint?}`) | the ordered cross-host queue — `rank` ascending (1 = hunt next); `class` is an ALREADY-ROUTED category |

```python
# walk the top objective's best proven-or-hypothesised path, then hunt what confirms its first gap
plan = json.load(open("estate_plan.json"))
for a in sorted(plan.get("next_actions", []), key=lambda e: e["rank"]):   # cross-host order
    host  = a.get("host")                 # where to hunt (optional)
    klass = a["class"]                    # which ROUTED class to run next
    obj   = a.get("objective")            # which objective it advances
    edge  = a.get("advances_edge")        # the candidate edge it would CONFIRM
    hint  = a.get("depth_hint", "floor")  # floor/standard/deep — floor-or-ABOVE only
```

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
