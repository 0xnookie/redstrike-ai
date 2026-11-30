# Microsoft Entra ID IdP Agent — completion review (MECHANICAL gate)
# Inherits _contract/review-base.md. Run: python skills/_contract/verify_completion.py --skill skills/idp-entra --out <out_dir>
# Liveness only. Empty idp_map/findings (hardened tenant, no misconfig) is a PASS.

- [ ] A — Tenant
  - [ ] A.1 `tenant.json` valid JSON
- [ ] B — Surface
  - [ ] B.1 `surface.json` valid JSON
- [ ] C — Map
  - [ ] C.1 `idp_map.json` valid JSON (empty array → PASS)
- [ ] D — Findings
  - [ ] D.1 `findings.json` valid JSON (empty array → PASS)
- [ ] E — Report
  - [ ] E.1 `report.md` non-zero
- [ ] F — Logs
  - [ ] F.1 `logs/` populated
- [ ] G — /REVIEW SKILL → any unchecked ⇒ re-run

<!-- machine-readable manifest for verify_completion.py -->
```json
{
  "manifest_version": 1,
  "skill": "idp-entra",
  "artifacts": [
    { "id": "A.1", "path": "tenant.json", "type": "json" },
    { "id": "B.1", "path": "surface.json", "type": "json" },
    { "id": "C.1", "path": "idp_map.json", "type": "json", "allow_empty_array": true },
    { "id": "D.1", "path": "findings.json", "type": "json", "allow_empty_array": true, "schema": "skills/_contract/finding.schema.json" },
    { "id": "E.1", "path": "report.md", "type": "text" },
    { "id": "F.1", "path": "logs", "type": "dir" }
  ]
}
```
