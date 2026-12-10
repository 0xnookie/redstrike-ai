# BOLA / BFLA — completion ledger
# `- [ ]` = NOT done, MUST be re-run · `- [x]` = done.

## Ingest
- [ ] Endpoints + ≥2 identities ingested from api_context.json
- [ ] Two TEST accounts/objects prepared (A, B — both yours)
- [ ] Approval obtained for BFLA (RoE)

## Test (scope-gated, test accounts)
- [ ] BOLA: A accessed B's object id
- [ ] BOLA (chained disclosure): ids harvested at an endpoint that leaks them (listing / search / export = endpoint A), then replayed at a DIFFERENT endpoint (B) that performs the sensitive action but lacks its own ownership check
- [ ] BOLA (state/workflow confusion): authz retried against objects in a non-standard STATE (archived / deactivated / soft-deleted / draft / expired) where the ownership / access check is often skipped or stale
- [ ] BFLA: low-priv A called a privileged operation
- [ ] Excessive data exposure (returned fields vs needed)
- [ ] Mass assignment (role / isAdmin / verified)
- [ ] Impact assessed + CVSS rated

## Emit
- [ ] findings.json (schema-valid)
- [ ] poc/ per finding
- [ ] report.md
- [ ] curl_commands.sh

## Gates
- [ ] /REVIEW SKILL (mechanical) passes
- [ ] /VERIFY (semantic) — every finding accepted or rejected with reason
