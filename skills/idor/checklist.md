# IDOR — completion ledger
# `- [ ]` = NOT done, MUST be re-run · `- [x]` = done.

## Ingest
- [ ] Object refs + ≥2 identities ingested from authz_context.json
- [ ] Two TEST accounts/resources prepared (A, B — both yours)

## Test (scope-gated, test accounts)
- [ ] As A, requested B's object id
- [ ] Cross-owner access confirmed (B's data returned / resource modified)
- [ ] Id enumeration tested (sequential)
- [ ] Chained-disclosure IDOR tested — ids harvested at an endpoint that leaks them (listing / search / export = endpoint A), then replayed at a DIFFERENT endpoint (B) performing the sensitive action with no own ownership check
- [ ] State/workflow-confusion tested — access retried against B's objects in a non-standard STATE (archived / deactivated / soft-deleted / draft / expired) where the ownership check is often skipped or stale
- [ ] Client-Side Path Traversal considered — a CSPT `../` in a client-built request path can reach an object-scoped endpoint with the VICTIM's session (authz/data impact); see ../csrf/refs/client_side_path_traversal.md
- [ ] Mass-assignment tested (owner_id / role / is_admin / verified / balance)
- [ ] Impact assessed + CVSS rated

## Emit
- [ ] findings.json (schema-valid)
- [ ] poc/ per finding (A session + B id → B data)
- [ ] report.md
- [ ] curl_commands.sh

## Gates
- [ ] /REVIEW SKILL (mechanical) passes
- [ ] /VERIFY (semantic) — every finding accepted or rejected with reason
