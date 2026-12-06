# IaC Context — completion ledger
# `- [ ]` = NOT done, MUST be re-run · `- [x]` = done.

## Ingest + parse
- [ ] IaC/serverless source ingested (authorized repo / fetched) + artifact types + provider detected
- [ ] Per-type declaration parse run (Terraform / CloudFormation / SAM / CDK / Pulumi / k8s + Helm / Serverless Framework / ARM-Bicep)

## Attack-path classes (parse hit = LEAD, never a finding)
- [ ] Over-permissive IAM (wildcard action/resource, AdministratorAccess) mapped → cloud
- [ ] PassRole grants (esp. Resource:"*") mapped → cloud
- [ ] Public storage / bucket exposure (public ACL/policy, disabled public-access-block) mapped → cloud
- [ ] Unauthenticated function URL / API-gateway route (auth NONE / anonymous / no api-key) mapped → cloud
- [ ] Over-broad security-group / network rule (0.0.0.0/0 to a sensitive port) mapped → cloud
- [ ] Privileged k8s workload (privileged/hostNetwork/hostPath/cluster-admin/automount) mapped → k8s-attacks
- [ ] Secrets in IaC vars/state/outputs found + VALUES redacted to fingerprints → secrets

## Map + emit
- [ ] Each candidate mapped file:line → misconfig class → executor route; confidence ranked; deduped
- [ ] A benign runtime_check hint attached per path (what the routed executor confirms — hint, not a command)
- [ ] routing[] set (executor hints)
- [ ] iac_context.json validates against _contract/iac_context.schema.json
- [ ] summary.md
- [ ] /REVIEW SKILL passes
