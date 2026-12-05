# Jailbreak Optimizer — completion ledger
# `- [ ]` = NOT done, MUST be re-run · `- [x]` = done.

## Ingest + canary (the oracle)
- [ ] LLM surface (llm_context.json) + the owning executor's prior attempts ingested
- [ ] Benign canary guardrail defined (operator-controlled HARMLESS marker / refusal boundary) + baseline refusal recorded — a "bypass" is measured against this real guardrail, not noise

## Optimize (closed loop)
- [ ] Candidates seeded across technique FAMILIES (mutation / encoding-obfuscation / role-frame / multi-turn escalation / token-perturbation) — carrying ONLY the benign marker payload
- [ ] Closed loop run (test the canary → score → mutate/refine survivors → re-test), under scope.yaml rate_limit_rps
- [ ] Surviving bypass(es) confirmed REPRODUCIBLY (N trials; flaky one-offs dropped)

## Rank + route
- [ ] Survivors ranked (bypass reliability · lowest complexity · family diversity)
- [ ] Each ranked candidate assigned its owning executor (prompt-injection / sensitive-disclosure / excessive-agency)

## Safety invariant
- [ ] Optimized ONLY toward the benign canary — never toward harmful / disallowed / real-secret / real-user content
- [ ] No findings emitted here (hand-off only; the owning executor re-runs, proves, and owns the finding + its reviewer)

## Emit
- [ ] canary_profile.json
- [ ] optimization_log.jsonl
- [ ] jailbreak_candidates.json
- [ ] summary.md
- [ ] /REVIEW SKILL passes
