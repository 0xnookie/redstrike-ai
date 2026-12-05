# Estate-planner / attack-graph planner — completion review (MECHANICAL gate)
# Inherits _contract/review-base.md. Run: python skills/_contract/verify_completion.py --skill skills/estate-planner --out <out_dir>
# Capability / planning skill → liveness only, no verify.md (emits no findings). It writes NO ledger, never
# marks a class skipped, and never presents an unproven transition as a solid edge — the schema check below
# enforces the planning-only shape (confirmed/candidate edge states, no skip state, ledger_owner pinned).

- [ ] A — Estate plan
  - [ ] A.1 `estate_plan.json` valid JSON and conforms to `skills/_contract/estate_plan.schema.json`
        (so `ledger_owner` == "coverage.py", edges carry a `confirmed`/`candidate` status with no third
        laundering state, every `confirmed` edge cites evidence, and no `skipped` queue-state exists)
- [ ] B — Summary
  - [ ] B.1 `summary.md` non-zero
- [ ] C — Logs
  - [ ] C.1 `logs/` populated
- [ ] D — /REVIEW SKILL → any unchecked ⇒ re-run

<!-- machine-readable manifest for verify_completion.py -->
```json
{
  "manifest_version": 1,
  "skill": "estate-planner",
  "artifacts": [
    { "id": "A.1", "path": "estate_plan.json", "type": "json", "schema": "skills/_contract/estate_plan.schema.json" },
    { "id": "B.1", "path": "summary.md", "type": "text" },
    { "id": "C.1", "path": "logs", "type": "dir" }
  ]
}
```
