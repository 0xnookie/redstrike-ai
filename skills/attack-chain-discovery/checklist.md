# Attack Chain Discovery — completion ledger
# `- [ ]` = NOT done, MUST be re-run · `- [x]` = done.

## Value-targeted candidates (chain-first; optional — absent is a clean PASS)
- [ ] `flow_context.json` + `target_model.json` read; candidate chains toward high-value end-states generated (`chain_candidates.json`)
- [ ] Candidates ranked by (end-state value_tier × feasibility); each leg names a routed class + anchor + precondition (all legs `status: candidate`, NO finding_id — nothing proven yet)
- [ ] LEAD-only invariant held: `chain_candidates.json` wrote NO ledger, skipped NO class, is NEVER counted as a finding (`scripts/chain_candidates.py --validate` / `invariant_errors` clean)

## Ingest
- [ ] All ACCEPTED findings ingested (review.verdict == accepted)

## Compose
- [ ] Each finding modeled as a primitive (capability + preconditions + outputs)
- [ ] Chains composed from accepted primitives (output→precondition match; ≥2 steps)
- [ ] Feasibility assessed (demonstrated / plausible / theoretical)
- [ ] Combined impact / CVSS rated
- [ ] (Approval) a high-value chain demonstrated BENIGNLY end-to-end

## Hypothesis probe (candidate legs AND reactive "one missing leg short" chains)
- [ ] Unconfirmed legs collected from BOTH chain_candidates.json (candidate legs) and reactive chains (probes.json)
- [ ] (Approval) grant for the probe recorded in runtime/approvals.json BEFORE dispatch (roe-gate; in scope)
- [ ] Scoped probe dispatched — the ONE specific Tier-2 executor (redstrike-<class>) + its <class>-verify reviewer
- [ ] Feedback applied — candidate leg stamped `confirmed` + reviewer-accepted finding_id (else `refuted` → candidate `dropped`); a candidate with EVERY leg confirmed PROMOTED into chains.json, re-verified by chain_validate.py; chain DROPPED otherwise (never emitted with an unconfirmed/assumed leg)

## Emit
- [ ] chain_candidates.json validates against _contract/chain_candidates.schema.json (advisory LEADS; optional)
- [ ] chains.json validates against _contract/attack_chain.schema.json (every leg resolves to a confirmed finding)
- [ ] probes.json (hypothesis → probe → confirmed/dropped trail; present if any probe ran)
- [ ] findings.json (composite chain findings; schema-valid)
- [ ] report.md

## Gates
- [ ] /REVIEW SKILL (mechanical) passes
- [ ] /VERIFY (semantic) — every chain accepted or rejected with reason
