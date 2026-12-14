# Host Discovery — completion review (MECHANICAL gate)
# Inherits _contract/review-base.md. Run: python skills/_contract/verify_completion.py --skill skills/host-discovery --out <out_dir>
# Recon feeder → liveness only, no verify.md.

- [ ] A — Subdomains
  - [ ] A.1 `subdomains.txt` non-zero
- [ ] B — Hosts
  - [ ] B.1 `hosts.json` valid JSON, non-empty
- [ ] C — Consolidated
  - [ ] C.1 `host_discovery.json` valid JSON, non-empty
  - [ ] C.2 `dangling_dns.json` present — the dangling-DNS triage (emits `asset:dangling-dns` when a
        takeover candidate is surfaced, so `subdomain-takeover` is routed not skipped)
- [ ] D — Summary
  - [ ] D.1 `summary.md` non-zero
- [ ] E — Logs
  - [ ] E.1 `logs/` populated
- [ ] F — Source provenance + reconciliation
  - [ ] F.1 `source_provenance.json` present — the per-SOURCE execution-provenance declaration
        (`{ "host_discovery": { subdomain_enum | dns_resolve | http_probe | port_scan:
        { ran, tool, result_count, args_fingerprint, blocker? } }, "apex_registered": bool }`). A brute-force
        source (subdomain_enum) ran:true MUST carry args_fingerprint (wordlist_size + resolver_count), and a
        registered apex with 0 resolved subs is a false green — recall_audit.source_provenance_gaps +
        verify_completion._recon_source_errors HARD-fail it. Also: every enumerated subdomain (`subdomains` ∪
        osint) must land in EXACTLY ONE bucket — live (`live_hosts`), `out_of_scope` (ownership), or non-live
        with a reason — or _subdomain_reconciliation_errors HARD-fails the orphan.
- [ ] G — /REVIEW SKILL → any unchecked ⇒ re-run

<!-- machine-readable manifest for verify_completion.py -->
```json
{
  "manifest_version": 1,
  "skill": "host-discovery",
  "artifacts": [
    { "id": "A.1", "path": "subdomains.txt", "type": "text" },
    { "id": "B.1", "path": "hosts.json", "type": "json" },
    { "id": "C.1", "path": "host_discovery.json", "type": "json", "schema": "skills/_contract/host_discovery.schema.json" },
    { "id": "C.2", "path": "dangling_dns.json", "type": "json", "required": false },
    { "id": "D.1", "path": "summary.md", "type": "text" },
    { "id": "E.1", "path": "logs", "type": "dir" },
    { "id": "F.1", "path": "source_provenance.json", "type": "json", "required": false, "schema": "skills/_contract/recon_depth.schema.json" }
  ]
}
```
