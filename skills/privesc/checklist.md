# Privilege Escalation — completion ledger
# `- [ ]` = NOT done, MUST be re-run · `- [x]` = done.

## Ingest
- [ ] Role matrix + identities ingested from authz_context.json
- [ ] Approval obtained (RoE — admin actions)
- [ ] Low-priv TEST account prepared

## Test (scope-gated)
- [ ] Higher-role endpoints invoked as low-priv A
- [ ] Privileged action execution confirmed (state change / admin data)
- [ ] Forced-browsing (hidden admin paths) tested
- [ ] Method / role-param tampering tested
- [ ] Stale authorization tested: a capability minted while authorized (session / token / grant / role) still performs the action AFTER the entitlement is removed — staff-removal / ownership-transfer / token-revoke / role-or-plan downgrade / deactivation (access re-checked, not grant-time-only)
- [ ] Impact assessed + CVSS rated

## Emit
- [ ] findings.json (schema-valid)
- [ ] poc/ per finding (A performs admin-only action)
- [ ] report.md
- [ ] curl_commands.sh

## Gates
- [ ] /REVIEW SKILL (mechanical) passes
- [ ] /VERIFY (semantic) — every finding accepted or rejected with reason
