# Command Injection — completion ledger
# `- [ ]` = NOT done, MUST be re-run · `- [x]` = done.

## Ingest
- [ ] Command sinks ingested from injection_context.json
- [ ] Approval obtained (RoE — RCE class)

## Confirm (benign)
- [ ] Sink tested across ALL carriers it can arrive on (query/body/JSON/path/upload filename/header — `User-Agent`·`Referer`·`X-Forwarded-For` into log/shell tools) per `_contract/injection-surfaces.md`, not only GET
- [ ] Execution confirmed via OOB (;curl http://OOB/) or timing (;sleep 5)
- [ ] OOB callback correlated (token → sink)
- [ ] OS + injection context identified (direct / argument / blind)
- [ ] Shell-LESS argument/flag injection probed where no metachar fires (inject a leading `-`/`--` flag, watch for its side effect — see injection_payloads.md "Argument / flag injection"); a clean shell-metachar result is NOT a clear if the sink spawns a binary with user input as an argv token
- [ ] Benign impact proof (e.g. whoami → OOB) — if approved
- [ ] CVSS rated

## Emit
- [ ] findings.json (schema-valid)
- [ ] poc/ per finding (payload + callback/timing evidence)
- [ ] report.md
- [ ] curl_commands.sh

## Gates
- [ ] /REVIEW SKILL (mechanical) passes  [empty callbacks.jsonl is a valid liveness PASS]
- [ ] /VERIFY (semantic) — every finding accepted or rejected with reason
