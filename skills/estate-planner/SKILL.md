---
name: estate-planner
description: Run the Redstrike estate-planner capability — an autonomous internal-estate attack-graph planner that operates ACROSS an authorized / assumed-breach estate (many hosts + an AD domain + services), ABOVE the per-target strategist. It builds an estate-wide ATTACK GRAPH (nodes = assets / credentials / privileges / reached states; edges = exploitable transitions evidenced by CONFIRMED findings, accepted chains, and AD context) and emits ranked objective-reachable paths (shortest / highest-confidence routes to operator objectives — domain-admin, a crown-jewel host, a data store) plus an ordered cross-host next-action queue (which host x class to hunt next to advance toward an objective). Re-invokable to re-plan as new findings land. Tier-3 capability skill (review.md only, emits estate_plan.json, NO findings, writes NO ledger). ORDER + objective-prioritization only — it can never skip a class or lower the recall floor, and every solid graph edge resolves to an already-confirmed finding / accepted chain / evidenced AD path.
---

> TIER-3 CAPABILITY agent (see `_contract/agent-tiers.md`). A higher-altitude PLANNING SERVICE that
> sits ABOVE the per-target `strategist`: the strategist orders ONE target's pending-class loop; the
> estate-planner reasons ACROSS the whole authorized internal / assumed-breach estate — many hosts, an
> AD domain, and services — and emits an estate-wide ATTACK GRAPH + objective-driven cross-host plan.
> Emits NO findings → `review.md` only, no `verify.md`, no reviewer. It is a thin re-planner over
> already-CONFIRMED state — it re-derives nothing and proves nothing itself.

## ABSOLUTE INVARIANT — read this first (the whole point of the skill)
The estate-planner controls **ONLY two things: the ORDER work happens in and the OBJECTIVE-prioritization**
of cross-host next actions. It is a planning / routing artifact, not a control plane, and it NEVER proves
or performs an exploit. In particular it **MUST NEVER**:
- mark any class `skipped` (or `n/a`, or any coverage status). `estate_plan.json` has no skip state —
  only `coverage.py` may record a skip, with a reason.
- write `coverage_ledger.json`, `surface_ledger.json`, `hunt_plan.json`, or **any** ledger/plan it does not
  own. **`coverage.py` stays the SOLE ledger owner.** The estate-planner reads state; it never patches it.
- **lower the deterministic recall floor.** A `next_action`'s optional `depth_hint` can only ADD effort
  (same semantics as the strategist's depth-budget) — even the lowest tier (`floor`) means "run the full
  escalation ladder and no more", never less. The floor (`escalation.py` + `verify-base.md` check #5 + the
  `recall-audit` gate) is unconditional and outside the planner's control.
- **present an unproven transition as a solid edge** (the CONFIRMED-vs-CANDIDATE rule, below). Every
  `confirmed` edge MUST resolve to an already-reviewer-accepted finding / accepted chain / evidenced AD
  attack path and CITE it. An edge with no such evidence is a `candidate` the planner may QUEUE for
  hunting, clearly marked — it can never be laundered into a real edge.
- **authorize or perform exploitation.** Every edge the plan names is still, for real, gated by its owning
  per-class executor + that class's `*-verify` reviewer + the approval gate. The plan is advisory routing;
  it moves no attacker forward by itself.

**Why this is safe (identical to the strategist's safety argument, one altitude up):** if the planner
mis-ranks a real path low, gives a class only `floor` effort, or never queues a candidate edge, that class
is still **routed** in the coverage ledger and still owes the full escalation ladder. An under-hunted class
therefore still surfaces as a **shallow-clear** and is caught by the existing coverage + recall gates before
any report ships. The worst a bad estate plan can do is change the ORDER work happens in and waste budget —
it can never create a silent miss, and it can never turn an unproven route into a reported compromise
(reporting consumes reviewer-accepted findings, not graph edges).

## CONFIRMED vs CANDIDATE edges — the critical architecture rule
The graph has exactly **two kinds of edge, and no third**:
- a **`confirmed`** edge is a SOLID, proven transition. It MUST carry `evidence` resolving to real
  engagement state: one or more reviewer-ACCEPTED `finding_ids` (RS-YYYY-NNN from `findings.json`), accepted
  `chain_ids` (from attack-chain-discovery `chains.json`), and/or evidenced `ad_paths` (from `ad_context.json`
  attack_paths). No evidence ⇒ it is NOT a confirmed edge.
- a **`candidate`** edge is an UNPROVEN transition — a lead the planner surfaces for hunting. It carries NO
  solid-proof citation; instead it names `candidate_for` (the routed class whose hunt would confirm it). It
  is drawn distinctly and NEVER counted as a walkable step until that class runs and its reviewer accepts.

There is deliberately **no `assumed` / `hypothesized` edge status** — an unproven transition is a candidate,
full stop. A `path`'s `status` can never be stronger than its weakest edge: a path with any candidate leg is
a `candidate` path (a hypothesised route), and only a path whose every edge is confirmed is a `confirmed`
(ready-to-walk) path. This is what keeps the attack graph honest: the operator can always tell a proven
route from a planning hypothesis at a glance, and the next-action queue exists precisely to CONVERT the
highest-value candidate edges into confirmed ones by routing the right host×class next.

## How it sits above the strategist
| | `strategist` (per-target) | `estate-planner` (estate) |
|---|---|---|
| **Altitude** | one target's pending-class loop | across many hosts + an AD domain + services |
| **Consumes** | coverage/surface ledgers, `*_context.json`, notebook, cve_intel | accepted `findings.json`, accepted `chains.json`, `ad_context.json`, `host_discovery.json`, the ledgers |
| **Models** | a ranked hunt QUEUE (order + depth-budget) | an estate ATTACK GRAPH (nodes/edges) + objective paths |
| **Emits** | `hunt_plan.json` | `estate_plan.json` |
| **Drives** | which class to hunt next on THIS target | which host×class to hunt next across the estate, toward an objective |
| **Invariant** | order + depth-budget only | order + objective-prioritization only (same floor-safe contract) |

The estate-planner does not replace the strategist — it calls down to it. A `next_action` says "hunt
`ad-adcs` on `ca01` next"; the per-target strategist then orders THAT host's class loop, and the per-class
executors do the real (gated) work. The estate-planner only decides which host×class the estate's earliest,
freshest budget should flow to in order to advance toward an operator objective.

## Interview
- **STEPS:** read the CONFIRMED estate state (reviewer-accepted `findings.json` across the hosts, accepted
  attack-chain-discovery `chains.json`, `ad_context.json` = principals/ACL-edges/ADCS/attack-paths,
  `host_discovery.json` = hosts/services, + the coverage/surface ledgers for what is routed and how much
  surface) + the operator-defined objectives → build the estate attack GRAPH (nodes = assets / credentials
  / privileges / reached states; edges = `confirmed` transitions citing their evidence, plus `candidate`
  transitions marked for hunting) → compute objective-reachable PATHS and rank them by confidence×impact →
  emit the ordered cross-host NEXT-ACTION queue (which host×class advances the top paths, typically by
  confirming a candidate edge) → emit `estate_plan.json` → review. On re-invocation: read the findings that
  landed, promote confirmed candidate edges to solid edges, re-score the paths, re-emit (incremented
  `iteration`).
- **TOOLS:** file I/O + JSON only — this is PURE reasoning over on-disk, already-confirmed state (no
  network, no target traffic, no exploitation). Reuses `scripts/escalation.py` (read-only) so a
  `depth_hint` can never fall below a class's ladder floor.
- **GOAL:** Produce a ranked, reviewable `estate_plan.json` (attack graph + objective-reachable paths +
  ordered cross-host next-action queue) the operator/orchestrator consumes to decide which host×class to
  hunt next toward an objective — WITHOUT ever changing WHICH classes run, how shallow any clear may be, or
  turning an unproven route into a real one. Done = checklist `- [x]`, review passes.
- **WHEN:** after an authorized foothold / assumed-breach position exists and the first wave of findings +
  `ad_context.json` + `host_discovery.json` have landed; then **re-invoke** after each wave to re-plan the
  graph as candidate edges get confirmed (or ruled out) and new nodes appear.
- **OUTPUT:** `estate_plan.json` (schema `skills/_contract/estate_plan.schema.json`), `summary.md`, `logs/`.
- **DATA / RAG:** inputs = reviewer-accepted `findings.json` (per-host / consolidated), accepted
  attack-chain-discovery `chains.json`, `ad_context.json`, `host_discovery.json`, `coverage_ledger.json`,
  `surface_ledger.json`, `scope.yaml`, and the operator objectives (from scope / notebook / an operator
  steer). Chains FROM those confirmed artifacts; chains TO the orchestrator + the per-target strategist
  (ordering) and, via `next_actions`, to the executors.
- **DECOMPOSITION:** n/a (capability service).

## Goal
Emit a ranked, reviewable `estate_plan.json` — an estate-wide attack graph (confirmed + candidate edges),
objective-reachable ranked paths (each with its evidence chain), and an ordered cross-host next-action queue
— and re-plan on re-invocation. DONE = `checklist.md` `- [x]` · `review.md` PASS (`estate_plan.json` present,
valid vs the schema, every `confirmed` edge cites real evidence, no `skipped` state, no ledger written).

## What do we want
- **An estate attack GRAPH** over the confirmed state — nodes for the assets / credentials / privileges /
  reached states that matter, and edges for the transitions between them, each edge honestly `confirmed`
  (with evidence) or `candidate` (marked for hunting).
- **Ranked objective-reachable PATHS** — for each operator objective (domain-admin, a crown-jewel host, a
  data store), the shortest / highest-confidence routes from a reached node to the objective node, ranked by
  confidence×impact, each carrying its evidence chain (its edges) so the operator sees exactly what is
  proven vs still to prove.
- **An ordered cross-host NEXT-ACTION queue** — which host×class to hunt next to advance toward an
  objective (typically to confirm the top path's first unproven candidate edge), so the estate's earliest
  budget flows to the move that most advances an objective.
- **Re-plannability** — a later pass promotes newly-confirmed edges, drops confirmed-dead candidates, and
  re-ranks the paths as the engagement progresses.

## Building the graph (how nodes + edges are derived — all read-only)
1. **Nodes** from the confirmed state: each in-scope host/service (`host_discovery.json`) → an `asset`
   node; each recovered/forgeable principal credential → a `credential` node; each held role/right
   (local-admin, DCSync, a reached shell) → a `privilege` / `reached-state` node; the foothold → a
   `reached-state` node with `reached: true`; each operator objective → an `objective` node.
2. **Confirmed edges** ONLY from proven transitions:
   - a reviewer-ACCEPTED finding that moves state (an IDOR/BOLA that reaches another tenant, an SSRF-to-cloud
     that yields creds, an upload-RCE on a host) → an edge `from` the precondition node `to` the reached
     node, `status: confirmed`, `evidence.finding_ids: [RS-…]`.
   - an ACCEPTED attack-chain-discovery chain → a confirmed edge citing `evidence.chain_ids` (you CONSUME its
     accepted chains; you do NOT re-emit them as findings).
   - an evidenced `ad_context.json` attack path (e.g. a Kerberoast→crack leg, an ACL ForceChangePassword edge,
     an ADCS ESC path that the AD executors confirmed) → a confirmed edge citing `evidence.ad_paths`.
3. **Candidate edges** from leads that are plausible but UNPROVEN: an ADCS template that *looks* abusable, an
   ACL edge not yet exercised, a reachable service a known CVE *might* hit, a cross-host trust worth testing.
   Mark `status: candidate` + `candidate_for: <class>` — never evidence. These are the hunt targets.
4. Every edge resolves to a routed class (`class`), so the next-action queue can name what to run.

## Objective-reachable paths (ranking — ORDER + objective-prioritization only)
For each objective node, enumerate routes from a `reached` node to the objective node over the graph edges,
preferring the **shortest** and **highest-confidence** (most-confirmed) routes. Rank them (ascending `rank`,
1 = best) by **confidence × impact**, where confidence falls as a path accrues candidate (unproven) legs and
impact rises toward the objective's value. A path is `confirmed` only if EVERY edge is confirmed (ready to
walk) and `candidate` if it has any candidate leg (a hypothesis to prove). The ranking is an optimization on
top of the recall-safe floor — it changes which route the operator pursues first, never which classes run.

## Next-action queue (cross-host ordering — ORDER + objective-prioritization only)
Emit the ordered `next_actions` queue = the host×class moves that most advance the top-ranked paths — almost
always "hunt the class that would CONFIRM the first unproven `candidate` edge on the #1 path". Each entry is
`{rank, host?, class, objective?, advances_edge?, depth_hint?, rationale}` and names an ALREADY-ROUTED class
to run sooner. This is **ORDER + objective-prioritization ONLY** — exactly like the strategist's hunt queue,
one altitude up:
- it NEVER marks a class `skipped`, writes a ledger, or lowers a floor;
- a `depth_hint` can only ADD effort above the escalation floor, never remove it;
- it NEVER authorizes an exploit — the named class still runs through its executor + `*-verify` reviewer +
  the approval gate. A bad queue wastes budget on ordering; it can never cause a silent miss or an
  un-approved action.

## Re-invocation (re-plan the graph)
On a later call: read the findings/chains/ad-context that landed since, **promote** any `candidate` edge the
responsible class confirmed to a `confirmed` edge (now citing its new evidence), **drop** candidate edges the
class ruled out, add any new nodes/edges, re-rank the paths, increment `iteration`, and re-emit. It never
resurrects a `done` class's coverage obligation or writes a ledger — it only re-plans the graph and re-orders
the remaining cross-host work. An operator steer (`redstrike steer … --kind focus|deprioritize|note|
scope-fact`) folded at a leg boundary is a **READ-ONLY re-rank input** (a new objective priority, a crown-jewel
host, a de-prioritized subnet) — never a control signal, never a skip, never an exploit authorization.

## Steps  (action · tool · output)
1. Load the CONFIRMED estate state (accepted `findings.json`, accepted `chains.json`, `ad_context.json`, `host_discovery.json`, coverage + surface ledgers, `scope.yaml`) + the operator objectives · read/JSON · (in memory); record what was read in `inputs_seen`
2. Build the node set (assets / credentials / privileges / reached states / objective nodes) · synth · (in memory)
3. Draw `confirmed` edges ONLY from proven transitions, each citing `evidence` (finding_ids / chain_ids / ad_paths); draw `candidate` edges for unproven leads, each marked `candidate_for: <class>` with NO evidence · synth · (in memory)
4. For each objective, enumerate + rank the objective-reachable paths by confidence×impact; set each path `status` = confirmed only if every edge is confirmed, else candidate · reasoning · `logs/paths.md`
5. For each edge whose `depth_hint` is set, read the class's escalation-ladder floor (`scripts/escalation.py`) so the hint is AT OR ABOVE it (never below) · escalation.py (read-only) · (in memory)
6. Emit the ordered `next_actions` queue = the host×class moves that confirm the top paths' first candidate edges (ascending rank) · synth · (in memory)
7. Emit `estate_plan.json` conforming to `skills/_contract/estate_plan.schema.json` — `ledger_owner` stays `coverage.py`; every `confirmed` edge cites real evidence; no `skipped` state; no ledger touched · write/JSON · `estate_plan.json`
8. Emit summary · synth · `summary.md`
9. /REVIEW SKILL · `review.md`

## Tools
- File I/O + JSON only (no network, no target traffic, no exploitation).
- `scripts/escalation.py` — READ-ONLY, to read a class's ladder floor so a `depth_hint` can't fall below it.

## Inputs
- Reviewer-ACCEPTED `findings.json` (per-host / consolidated), accepted attack-chain-discovery `chains.json`,
  `ad_context.json` (principals/ACL-edges/ADCS/attack-paths), `host_discovery.json` (hosts/services), the
  `coverage_ledger.json` + `surface_ledger.json` (what is routed / how much surface), `scope.yaml`, and the
  operator-defined objectives. All read-only. Absent AD/host context ⇒ a web-only estate graph (still valid).

## Outputs
`estate_plan.json` (schema `skills/_contract/estate_plan.schema.json`) · `summary.md` · `logs/`

## Phases
- **Phase 1 (generic):** load the confirmed state + build the node/edge graph with honest confirmed/candidate edges.
- **Phase 2 (target-specific):** rank the objective-reachable paths, apply floor-bounded depth hints, emit the ordered cross-host next-action queue, re-plan.

## Safety
Read-only planning over ALREADY-CONFIRMED state — the estate-planner sends no payload, touches no target,
performs no exploit, and changes no engagement state. It is **scope-gated + audit-logged** like every skill,
and (with the strategist) among the LEAST invasive in the framework. Its hard rules are the ABSOLUTE
INVARIANT above: **order + objective-prioritization only; never a skip, never a ledger write, never a
lowered recall floor, never an unproven edge presented as real, never an exploit authorization.**
`coverage.py` owns the ledger; the escalation ladder + the recall-audit gate own the floor; the per-class
executors + their `*-verify` reviewers + the approval gate own every real exploit. The estate-planner only
orders the work and prioritizes objectives on top of them — a mis-planned graph wastes budget at worst, and
can never cause a silent miss or move an attacker forward by itself.
