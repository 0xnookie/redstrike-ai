# AuthZ Context — completion ledger
# `- [ ]` = NOT done, MUST be re-run · `- [x]` = done.

## Identities
- [ ] ≥2 identities loaded from auth.env (roles noted; +admin if available)

## Map
- [ ] Object references enumerated (id param + id type + owner-scoped?)
  - [ ] Id-leaking endpoints (listing / search / export = endpoint A) mapped separately from the sensitive-action endpoints (B) that consume those ids — flag A→B pairs where B re-uses an id with no own ownership check (chained-disclosure BOLA candidate)
  - [ ] Object-refs reachable in a non-standard STATE (archived / deactivated / soft-deleted / draft / expired) enumerated separately — the state where the ownership / access check is often skipped or stale (state/workflow-confusion BOLA candidate)
- [ ] Role → endpoint matrix built (crawled as each identity)
  - [ ] who reaches which endpoint recorded
- [ ] Mass-assignable params identified (client-settable vs server-managed)

## Emit
- [ ] authz_context.json validates against _contract/authz_context.schema.json
- [ ] summary.md
- [ ] /REVIEW SKILL passes
