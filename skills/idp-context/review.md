# IdP Context — completion review (MECHANICAL gate)
# Inherits _contract/review-base.md. Run: python skills/_contract/verify_completion.py --skill skills/idp-context --out <out_dir>
# Recon feeder → liveness only, no verify.md.

- [ ] A — Tenants
  - [ ] A.1 `tenants.json` valid JSON
- [ ] B — Endpoints
  - [ ] B.1 `endpoints.json` valid JSON
- [ ] C — Context
  - [ ] C.1 `idp_context.json` valid JSON, non-empty
- [ ] D — Summary
  - [ ] D.1 `summary.md` non-zero
- [ ] E — Logs
  - [ ] E.1 `logs/` populated
- [ ] F — /REVIEW SKILL → any unchecked ⇒ re-run

<!-- machine-readable manifest for verify_completion.py -->
```json
{
  "manifest_version": 1,
  "skill": "idp-context",
  "artifacts": [
    { "id": "A.1", "path": "tenants.json", "type": "json" },
    { "id": "B.1", "path": "endpoints.json", "type": "json", "allow_empty_array": true },
    { "id": "C.1", "path": "idp_context.json", "type": "json", "schema": "skills/_contract/idp_context.schema.json" },
    { "id": "D.1", "path": "summary.md", "type": "text" },
    { "id": "E.1", "path": "logs", "type": "dir" }
  ]
}
```
