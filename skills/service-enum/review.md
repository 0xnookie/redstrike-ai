# Service Enumeration — completion review (MECHANICAL gate)
# Inherits _contract/review-base.md. Run: python skills/_contract/verify_completion.py --skill skills/service-enum --out <out_dir>
# Recon feeder → liveness only, no verify.md.

- [ ] A — Service inventory
  - [ ] A.1 `services.json` valid JSON — the deep non-web service inventory. A pure-web target emits it with
        `skipped:true` + a reason and an empty `services` array (allowed); otherwise one record per
        interrogated service (`host`+`port`+`service` required, plus the probe result + `signals`/`routes`).
- [ ] B — Routed leads
  - [ ] B.1 `service_leads.json` valid JSON — one record per actionable service, each naming the owning
        executor (`exposed-surface`/`credential-access`/`ad-initial-access`/`ldap-injection`/`nosql-injection`).
        Empty array allowed only when `services.json` is skipped or every service was a bare auth-door with no
        anon exposure (then the credential-access doors still appear as leads).
- [ ] C — Source provenance
  - [ ] C.1 `source_provenance.json` present — per-probe execution declaration (`{service, host, port, ran,
        tool, result, blocker?}`); a service that neither ran nor recorded a blocker is a false green.
- [ ] D — Summary
  - [ ] D.1 `summary.md` non-zero (inventory summary + any tool-degradation / skip note)
- [ ] E — Logs
  - [ ] E.1 `logs/` populated
- [ ] F — /REVIEW SKILL → any unchecked ⇒ re-run

<!-- machine-readable manifest for verify_completion.py -->
```json
{
  "manifest_version": 1,
  "skill": "service-enum",
  "artifacts": [
    { "id": "A.1", "path": "services.json", "type": "json" },
    { "id": "B.1", "path": "service_leads.json", "type": "json", "allow_empty_array": true },
    { "id": "C.1", "path": "source_provenance.json", "type": "json", "required": false, "schema": "skills/_contract/recon_depth.schema.json" },
    { "id": "D.1", "path": "summary.md", "type": "text" },
    { "id": "E.1", "path": "logs", "type": "dir" }
  ]
}
```
