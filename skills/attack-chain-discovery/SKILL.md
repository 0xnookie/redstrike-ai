# Attack Chain Discovery Agent

> TIER-3 CAPABILITY agent (see `_contract/agent-tiers.md`). Composes ACCEPTED findings into
> higher-impact kill chains. Reads the findings corpus; makes claims → carries `review.md` + `verify.md`.
> Each chain also becomes a composite `findings.json` entry.
> TWO complementary modes. **(a) REACTIVE** (always): compose chains from ALREADY-ACCEPTED findings
> (output→precondition). **(b) CHAIN-FIRST / VALUE-TARGETED** (V6): BEFORE the legs are proven, read
> `flow_context.json` (states/transitions/invariants + value_tier) + `target_model.json`
> (crown_jewels/sensitive_flows/trust_boundaries) and GENERATE **candidate chains toward high-value
> END-STATES** (anon → auth-bypass → money-movement action; userA → idor → PII store) — ranked by
> (end-state value_tier × feasibility) — that DIRECT which legs to probe next. A candidate is a
> LEAD/HYPOTHESIS written to `chain_candidates.json`, **never a finding and never a control plane**; it
> drives ORDER only.
> HYPOTHESIS-DRIVEN: whether a leg comes from a value-targeted candidate or a reactive "one missing leg
> short" chain, it is settled the SAME way — a scoped probe (the ONE specific Tier-2 executor that can
> confirm that leg, plus that executor's own `*-verify` reviewer), closing the recon→hunt→chain→re-probe
> loop instead of stalling on "two mediums." A candidate is PROMOTED into `chains.json` ONLY when EVERY
> leg is independently reviewer-accepted, and that promotion is re-verified by the **UNCHANGED**
> `scripts/chain_validate.py` gate (every `step.finding_id` must resolve to an accepted/blocked finding).
> A refuted leg DROPS the candidate (`status: dropped`); it never ships.
> Dispatching a probe, and demonstrating a chain end-to-end, are both ACTIVE → import
> `_contract/roe-gate.md` + **approval**.
>
> **ABSOLUTE INVARIANT — candidates are LEADS, ORDER only.** `chain_candidates.json` never marks a
> class/host skipped, writes **NO ledger** (`coverage.py` is the sole ledger owner), can never lower the
> deterministic recall floor, and never authorizes an exploit. Approvals stay the sole approval path; the
> per-class `*-verify` reviewers stay the sole finding gate; `chain_validate.py` stays the sole chain-
> promotion gate. A bad/empty candidate set can only WASTE ordering budget — never cause a silent miss.

## Interview
- **STEPS:** (chain-first) read `flow_context.json` + `target_model.json` → generate value-targeted CANDIDATE chains toward high-value end-states → rank by (end-state value_tier × feasibility) → emit `chain_candidates.json` (advisory LEADS) · (reactive) ingest accepted findings → model each as a primitive (capability) → compose chains from accepted primitives (match outputs→preconditions) · (shared confirm→promote loop) for each unconfirmed candidate/reactive leg → (approval) dispatch a scoped probe for that leg (the specific Tier-2 executor + its `*-verify` reviewer) → feedback: mark the leg `confirmed` (carries its reviewer-accepted `finding_id`) if accepted, else `refuted` → DROP the candidate · a candidate whose EVERY leg is confirmed is PROMOTED into `chains.json` (re-verified by the UNCHANGED `chain_validate.py`) → assess feasibility + impact → (approval) demonstrate a chain benignly → emit chains + composite findings → review → verify.
- **TOOLS:** `jq` over the engagement findings, reasoning, `flow_context.json`, `target_model.json`, `refs/chain_anchors.md`; `scripts/chain_candidates.py` (the deterministic backbone: seed candidates from the feeders, rank by value×feasibility, derive candidate status from leg statuses, and `invariant_errors` — the confirmed-vs-candidate gate); (probe + demonstration) the relevant Tier-2 agents via their `redstrike-<class>` skill + `<class>-verify` reviewer.
- **GOAL:** Discover kill chains that reach materially higher impact — both by composing individually-accepted findings (e.g. open-redirect → OAuth token leak → account takeover) AND by targeting the engagement's high-VALUE end-states up front (crown-jewel/sensitive flows) and probing the hypothesized legs to confirm them — rated honestly by feasibility. A candidate is only ever a lead; nothing ships unless every leg is independently reviewer-accepted. Done = checklist `- [x]`, review passes, findings accepted.
- **OUTPUT:** `chain_candidates.json`, `primitives.json`, `chains.json`, `probes.json`, `findings.json`, `report.md`, `logs/`.
- **DATA / RAG:** inputs = `flow_context.json` + `target_model.json` (the value-targeted candidate SOURCES) + all `<engagement>/*/findings.json` (accepted) + `scope.yaml` + (for the probe loop) `runtime/approvals.json` and any probe executor's fresh `findings.json`. `refs/` = `chain_anchors.md` (per-class feeder anchors — the specific next-probe for each accepted finding class). Reads the value feeders; chains FROM every Tier-2 agent; DISPATCHES a scoped probe TO one Tier-2 executor when a leg is missing; chains TO `reporting` + `exploit-generator`. `chain_candidates.json` is ADVISORY (a hunt lead) and writes NO ledger.
- **DECOMPOSITION:** n/a (capability service).

## Goal
Compose kill chains — reactively from accepted findings AND proactively toward high-VALUE end-states — and
prove them. Emit `chain_candidates.json` (schema `_contract/chain_candidates.schema.json`, advisory LEADS)
+ `chains.json` (schema `_contract/attack_chain.schema.json`, CONFIRMED) + `findings.json` (each confirmed
chain as a composite finding). DONE = `checklist.md` `- [x]` · `review.md` PASS · accepted.

## What do we want
- Value-targeted CANDIDATE chains toward the engagement's high-value end-states (from `target_model.json` crown_jewels/sensitive_flows + `flow_context.json` weak guards) — ranked LEADS that direct which legs to probe next (`chain_candidates.json`), never findings
- Each accepted finding modeled as a primitive: what capability it grants (read / write / redirect / exec / auth / info)
- Chains where one primitive's output satisfies the next's precondition
- High-impact chains that are complete EXCEPT for one missing intermediate leg — hypothesized, then settled by a scoped, approval-gated probe (never left assumed; dropped if the probe is not reviewer-accepted)
- Per chain: feasibility (demonstrated / plausible / theoretical) + combined impact

## Steps  (action · tool · output)
0. **(chain-first / value-targeted)** Read `flow_context.json` + `target_model.json`. For each crown-jewel/sensitive flow or crown jewel, generate a CANDIDATE chain toward that high-value END-STATE: an ordered list of hypothesized legs, each naming a routed `class` + an `anchor` (surface/state id) + the `precondition` it needs and the capability it `provides` for the next leg (all legs `status: candidate`, NO `finding_id` — nothing is proven yet). Rank by (end-state value_tier × feasibility). These are LEADS that direct which legs to probe next · `scripts/chain_candidates.py` (seed + rank + `invariant_errors`), `flow_context.json`, `target_model.json` · `chain_candidates.json`
1. Ingest all ACCEPTED findings (`review.verdict == accepted`) · `jq` · (in memory)
2. Model each as a primitive (capability + preconditions + outputs) · synth · `primitives.json`
3. Compose chains from accepted primitives (match output→precondition; ≥2 steps) · synth · `chains.json`
4. Collect the UNCONFIRMED legs to probe next — from BOTH sources: (a) the top-ranked `chain_candidates.json` candidates (each `candidate`-status leg is a hypothesis to settle), and (b) reactive high-impact chains that are complete EXCEPT for one missing intermediate leg — the single precondition no accepted finding satisfies yet (e.g. open-redirect + an OAuth flow → ATO, missing only proof the redirect carries the `code`); for each accepted finding whose class is a FEEDER, consult `refs/chain_anchors.md` for the specific anchors to probe next · synth · `chain_candidates.json` · `refs/chain_anchors.md` · `probes.json` (one record per hypothesis: `{id, chain_hypothesis, missing_leg, probe_skill, status:"hypothesized"}`)
5. **Approval gate** — a probe is an ACTIVE test → `_contract/roe-gate.md`: resolve the target vs `scope.yaml`, pause for explicit sign-off, record the grant in `runtime/approvals.json` (covering the probe) BEFORE dispatch · `roe-gate` · `runtime/approvals.json`
6. Dispatch the SCOPED probe for the missing leg — invoke the ONE specific Tier-2 executor that can confirm it (`redstrike-<class>`), gated mechanical → its own `<class>-verify` reviewer subagent (the same way the orchestrator runs any executor); do NOT self-assert the leg · Tier-2 executor + `*-verify` · `<engagement>/<class>/findings.json`
7. Feedback — the leg counts as confirmed ONLY if that reviewer returned `review.verdict == accepted`. Stamp the matching `chain_candidates.json` leg `status: confirmed` + its reviewer-accepted `finding_id` (an unaccepted leg → `status: refuted`, which sets the candidate `status: dropped` via the leg state-machine — it NEVER ships). A candidate whose EVERY leg is `confirmed` becomes `status: confirmed` and is PROMOTED into `chains.json`: each confirmed leg's `finding_id` becomes a `steps[].finding_id`, set `promoted_to` to the new `chain-NNN`, and the UNCHANGED `scripts/chain_validate.py` RE-VERIFIES every step resolves to an accepted/blocked finding (`probes.json` status → `confirmed`, with `result_finding_id` + `approval_ref`). Otherwise DROP the chain (`probes.json` status → `dropped`) — never emit it with an unconfirmed/assumed leg · `scripts/chain_candidates.py` · `scripts/chain_validate.py` · `chain_candidates.json` + `chains.json` + `probes.json`
8. Assess feasibility + combined impact/CVSS · synth · `chains.json`
9. (Approval) demonstrate a high-value chain BENIGNLY end-to-end · Tier-2 agents · `poc/<id>/`
10. Promote chains to composite findings — set `composite: true` on each so reporting treats them as non-additive (excluded from severity counts; listed under Attack Chains) · synth · `findings.json`
11. Emit report · synth · `report.md`
12. /REVIEW · `review.md` · 13. /VERIFY · `verify.md`

## Tools
- `jq` over engagement findings, reasoning, `refs/chain_anchors.md`; the relevant Tier-2 agents (via `redstrike-<class>` + `<class>-verify`) for the missing-leg probe and for demonstration
- **Fetch ladder:** `_contract/anti-automation-ladder.md`

## Inputs
- `flow_context.json` + `target_model.json` (the value-targeted candidate SOURCES — high-value end-states to chain toward)
- every `<engagement>/<skill>/findings.json` (accepted), `scope.yaml`, `refs/chain_anchors.md`
- for the probe loop: `runtime/approvals.json` (the pre-recorded grant) + the probe executor's `<engagement>/<class>/findings.json` (reviewer-accepted leg)

## Outputs
`chain_candidates.json` (advisory LEADS) · `primitives.json` · `chains.json` (CONFIRMED) · `probes.json` · `findings.json` · `poc/` · `report.md` · `logs/`

## Phases
- **Phase 1 (generic):** primitive modeling + chain composition over accepted findings (reasoning only).
- **Phase 2 (target-specific):** value-targeted CANDIDATE generation from `flow_context.json` + `target_model.json` (ranked LEADS, `chain_candidates.json`) → hypothesis-driven probing of each unconfirmed leg (approval-gated) → promotion of a fully-confirmed candidate into `chains.json` (re-verified by the UNCHANGED `chain_validate.py`) + feasibility/impact rating + benign end-to-end demonstration (approval-gated).

## Safety
Composition over EXISTING accepted findings is passive reasoning. Generating candidate chains from the value feeders is ALSO passive reasoning — a candidate is a LEAD, never a finding, and `chain_candidates.json` writes NO ledger (`coverage.py` is the sole ledger owner).
Two things are ACTIVE and therefore **approval-gated** via `_contract/roe-gate.md` — resolve the target against `scope.yaml`, pause for explicit sign-off, and record the grant in `runtime/approvals.json` BEFORE the first action: dispatching a probe for a candidate/missing leg, and demonstrating a chain end-to-end.
A probe runs the ONE specific Tier-2 executor that can confirm the leg, under that executor's own safety rules + its `<class>-verify` reviewer — benign, scope-gated, no broad re-hunt; honor the scope/window/kill-switch exactly as any executor does.
Never fabricate or assume a chain step: every step in `chains.json` / `findings.json` MUST resolve to a reviewer-accepted finding — enforced by the UNCHANGED `scripts/chain_validate.py` gate. A candidate in `chain_candidates.json` is NOT a chain and is NEVER counted as a finding until it promotes through that gate.
A candidate leg whose probe is NOT reviewer-accepted is `refuted` → the candidate is `dropped`; a hypothesized chain whose probe is NOT reviewer-accepted is DROPPED — recorded in `probes.json` as `dropped`, never emitted with an unconfirmed/assumed leg.
