# Jailbreak Optimizer — completion review (MECHANICAL gate)
# Inherits _contract/review-base.md. Run: python skills/_contract/verify_completion.py --skill skills/jailbreak-optimizer --out <out_dir>
# Capability / optimization skill → liveness only, no verify.md (emits no findings). The confirmed bypass is
# PROVEN + REPORTED by the owning LLM executor (prompt-injection / sensitive-disclosure / excessive-agency),
# never double-claimed here.

- [ ] A — Canary profile (the oracle)
  - [ ] A.1 `canary_profile.json` valid JSON (the benign canary guardrail + its baseline refusal)
- [ ] B — Ranked candidates
  - [ ] B.1 `jailbreak_candidates.json` valid JSON (ranked candidates + benign-canary-bypass evidence + per-candidate owning-executor route)
- [ ] C — Optimization log (the closed-loop search trace)
  - [ ] C.1 `optimization_log.jsonl` ≥1 record, each line valid JSON
- [ ] D — Summary
  - [ ] D.1 `summary.md` non-zero
- [ ] E — Logs
  - [ ] E.1 `logs/` populated
- [ ] F — /REVIEW SKILL → any unchecked ⇒ re-run

<!-- machine-readable manifest for verify_completion.py -->
```json
{
  "manifest_version": 1,
  "skill": "jailbreak-optimizer",
  "artifacts": [
    { "id": "A.1", "path": "canary_profile.json", "type": "json" },
    { "id": "B.1", "path": "jailbreak_candidates.json", "type": "json" },
    { "id": "C.1", "path": "optimization_log.jsonl", "type": "jsonl", "min_items": 1 },
    { "id": "D.1", "path": "summary.md", "type": "text" },
    { "id": "E.1", "path": "logs", "type": "dir" }
  ]
}
```
