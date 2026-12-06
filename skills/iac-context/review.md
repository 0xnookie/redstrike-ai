# IaC Context — completion review (MECHANICAL gate)
# Inherits _contract/review-base.md. Run: python skills/_contract/verify_completion.py --skill skills/iac-context --out <out_dir>
# White-box recon feeder → liveness only, no verify.md (candidate paths are proven by the routed executors).

- [ ] A — Candidates
  - [ ] A.1 `iac_findings.jsonl` each line valid JSON (may be empty when the IaC is clean)
- [ ] B — Context
  - [ ] B.1 `iac_context.json` valid JSON, non-empty
- [ ] C — Summary
  - [ ] C.1 `summary.md` non-zero
- [ ] D — Logs
  - [ ] D.1 `logs/` populated
- [ ] E — /REVIEW SKILL → any unchecked ⇒ re-run

<!-- machine-readable manifest for verify_completion.py -->
```json
{
  "manifest_version": 1,
  "skill": "iac-context",
  "artifacts": [
    { "id": "A.1", "path": "iac_findings.jsonl", "type": "jsonl", "allow_empty": true },
    { "id": "B.1", "path": "iac_context.json", "type": "json", "schema": "skills/_contract/iac_context.schema.json" },
    { "id": "C.1", "path": "summary.md", "type": "text" },
    { "id": "D.1", "path": "logs", "type": "dir" }
  ]
}
```
