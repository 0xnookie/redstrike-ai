# Estate-planner / attack-graph planner — completion ledger
# `- [ ]` = NOT done, MUST be re-run · `- [x]` = done.

## Load state (CONFIRMED only)
- [ ] reviewer-accepted findings.json read (per-host / consolidated) — the confirmed state-moving findings
- [ ] accepted attack-chain-discovery chains.json read (composed chains consumed, NOT re-emitted)
- [ ] ad_context.json read (principals / ACL edges / ADCS / attack paths) — or noted absent
- [ ] host_discovery.json read (hosts / services) — or noted absent
- [ ] coverage_ledger.json + surface_ledger.json read (what is routed / how much surface)
- [ ] scope.yaml + the operator objectives read; inputs_seen recorded

## Build the graph
- [ ] nodes built (assets / credentials / privileges / reached states / objective nodes)
- [ ] every `confirmed` edge CITES real evidence (finding_ids RS-YYYY-NNN / chain_ids / ad_paths)
- [ ] every unproven transition is a `candidate` edge marked `candidate_for: <class>` (NO evidence) — never a solid edge
- [ ] each edge maps to a routed class

## Objective paths + next actions
- [ ] each objective has its reachable paths enumerated + ranked by confidence x impact
- [ ] each path `status` = confirmed ONLY if every edge is confirmed, else candidate (never stronger than its weakest edge)
- [ ] any edge/action `depth_hint` read AT OR ABOVE its escalation-ladder floor (escalation.py) — never below
- [ ] next_actions queue emitted (ordered host x class moves that advance the top paths)

## Invariant check
- [ ] NO class marked skipped/n/a (estate_plan has no skip state)
- [ ] NO ledger written (coverage_ledger.json / surface_ledger.json / hunt_plan.json untouched; ledger_owner stays coverage.py)
- [ ] NO depth hint lowers the recall floor (every hint is floor-or-above)
- [ ] NO exploit authorized (real exploitation stays gated by the per-class executors + reviewers + approval gate)

## Emit
- [ ] estate_plan.json (valid vs skills/_contract/estate_plan.schema.json)
- [ ] summary.md
- [ ] logs/ populated
- [ ] /REVIEW SKILL passes
