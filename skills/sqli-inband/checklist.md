# In-Band SQLi — completion ledger
# `- [ ]` = NOT done, MUST be re-run · `- [x]` = done.

## Ingest
- [ ] In-band points ingested from sqli_context.json
- [ ] Approval obtained (RoE — data access)

## Confirm (read-only)
- [ ] Injection point tested across ALL carriers it can arrive on — query/body/JSON field/path id/cookie/header (`X-Forwarded-For` etc.)/stored — per `_contract/injection-surfaces.md`, not only the GET param (a clean GET probe is NOT a clean point)
- [ ] Query context broken out
- [ ] Injection confirmed via error or union (benign marker: version())
- [ ] Column count/types mapped (union)
- [ ] MINIMAL proof extracted (db name/version/one benign row — no PII)
- [ ] CVSS rated

## Emit
- [ ] findings.json (schema-valid)
- [ ] poc/ per finding (request + extracted marker)
- [ ] report.md
- [ ] curl_commands.sh

## Gates
- [ ] /REVIEW SKILL (mechanical) passes
- [ ] /VERIFY (semantic) — every finding accepted or rejected with reason
