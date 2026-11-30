# gRPC (reflection enum · metadata trust · transcoding gateway) — completion ledger
# `- [ ]` = NOT done, MUST be re-run · `- [x]` = done.

## Ingest
- [ ] API/endpoint surface ingested from api-context (api_context.json) + js-analysis (gRPC-Web stubs, `application/grpc` endpoints, transcoding routes)
- [ ] gRPC fingerprinted (HTTP/2 `content-type: application/grpc`/`grpc-web`, `grpc-status`/`grpc-message` trailers)
- [ ] Approval obtained (RoE — active HTTP/2 streams; state-changing RPCs perform real actions) + ≥2 tester identities confirmed for RPC-authz

## Enumerate (scope-gated, benign)
- [ ] Server reflection attempted (`ServerReflection` list/describe) — services/methods/messages recorded if enabled
- [ ] If reflection OFF: proto/method brute from gRPC-Web stubs + common-method dictionary + any `.proto` in source
- [ ] Edge-vs-backend trust model mapped (which metadata the edge should strip/set: `x-forwarded-*`, identity, `authorization`, `x-internal-*`)
- [ ] Baseline recorded: an authenticated RPC + an unauthenticated RPC

## Probe (benign, tester identities only)
- [ ] Metadata trust bypass: add a client-supplied header the edge should strip (`x-forwarded-user`/`x-internal-*`/forged identity) → authorization differential observed
- [ ] Authz / IDOR over RPC: second identity invokes a method with identity A's object id → cross-identity read/change by before/after state
- [ ] Transcoding-gateway auth-skip: reach a gRPC method via REST/JSON transcoding that skips a gRPC auth interceptor
- [ ] Missing auth: unauthenticated stream executes a privileged RPC
- [ ] `grpc://` cleartext check (sensitive data over a non-TLS channel)
- [ ] A REAL break proven benignly — disclosed-and-reached service / metadata authz differential / before-after state / privileged unauth RPC / transcoding auth-skip / cleartext — not a bare reflection response
- [ ] Any downstream-detonating field (SQL/cmd/template/SSRF/deser) routed to its owning class, not double-claimed
- [ ] Any carried secret redacted to a fingerprint; any test record reverted
- [ ] CVSS rated

## Emit
- [ ] findings.json (schema-valid)
- [ ] poc/ per finding (the reflection/RPC exchange + the break evidence: authz differential / before-after state / disclosed service / OOB)
- [ ] report.md

## Gates
- [ ] /REVIEW SKILL (mechanical) passes  [empty callbacks.jsonl is a valid liveness PASS]
- [ ] /VERIFY (semantic) — every finding accepted or rejected with reason
