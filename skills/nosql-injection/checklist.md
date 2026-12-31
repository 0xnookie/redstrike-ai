# NoSQL Injection — completion ledger
# `- [ ]` = NOT done, MUST be re-run · `- [x]` = done.

## Ingest
- [ ] Params + NoSQL backend fingerprinted
- [ ] Approval obtained (RoE — data access)

## Inject (scope-gated, benign)
- [ ] Injection tested across ALL carriers + content-type pivot (query/body-JSON/form-array-bracket/cookie/header; send JSON to a form endpoint to reach operator injection) per `_contract/injection-surfaces.md`, not only GET
- [ ] Operator injection in auth ($ne/$gt via JSON + PHP array bracket)
- [ ] Operator injection in queries ($gt/$regex/$in)
- [ ] Syntax injection + $where JS injection
- [ ] Blind ($where sleep / $regex boolean) — minimal, short sleeps
- [ ] Confirmed (auth bypass / differential) benignly
- [ ] CVSS rated

## Emit
- [ ] findings.json (schema-valid)
- [ ] poc/ per finding
- [ ] report.md
- [ ] curl_commands.sh

## Gates
- [ ] /REVIEW SKILL (mechanical) passes
- [ ] /VERIFY (semantic) — every finding accepted or rejected with reason
