# gRPC Agent  (gRPC / gRPC-Web — reflection enum · metadata trust · transcoding gateway)

> ATOMIC single agent — the gRPC (HTTP/2 `application/grpc`, `application/grpc-web`, and JSON-transcoding
> gateway) attack surface. Server-reflection service enumeration (and proto/method brute when reflection is
> off), **metadata / edge-vs-backend trust bypass** (the edge should strip client-supplied `x-forwarded-*` /
> identity / auth metadata the backend then trusts), authz/IDOR over RPC calls, and the REST↔gRPC
> **transcoding gateway** that can skip gRPC-level auth interceptors. Consumes `api-context` (the mapped API
> surface) + `js-analysis` (gRPC-Web client stubs / endpoints).
> ACTIVE (opens HTTP/2 streams + sends RPCs), findings-producing → imports `_contract/roe-gate.md` + **approval**. Carries `review.md` + `verify.md`.

## De-dup boundary (what this skill OWNS vs hands off)
- **OWNS — the gRPC transport/trust surface proven as a REAL break:** (a) **server-reflection /
  method enumeration** that discloses an unintended/internal service or method set; (b) **metadata trust
  bypass** — a client-supplied metadata header the EDGE should strip (`x-forwarded-for` / `x-forwarded-user`
  / `x-internal-*` / an identity/`authorization` the gateway should own) is TRUSTED by the backend, shown by
  a before/after authorization differential; (c) **authz / IDOR over RPC** — an RPC carrying another
  identity's object id or a privileged method invoked without the role, shown by before/after state; (d)
  **transcoding-gateway bypass** — reaching a gRPC method via the REST/JSON transcoding (grpc-gateway / Envoy
  `google.api.http`) that skips a gRPC-level auth interceptor; (e) **missing transport auth / `grpc://`
  cleartext** — an unauthenticated stream executes a privileged RPC, or sensitive data in cleartext (no TLS).
- **HANDS OFF:** a field value that **detonates downstream** routes to the OWNING class — a field reaching a
  SQL backend → `sqli-*`; a field reaching an OS command → `command-injection`; a field reaching a template →
  `ssti`; a server-side fetch from an RPC arg → `ssrf-*`; a deserialization sink → `deserialization`. This
  skill proves the RPC REACHES the sink / the trust or authz break; the downstream detonation is **confirmed
  by the owning class, not double-claimed here**. TLS/cipher on the HTTP/2 channel → `tls-attacks`; bare
  token forgery (JWT in `authorization` metadata) → `jwt`/`oauth` (it counts HERE only as the vehicle for the
  gRPC break). A grpc-transcoded JSON endpoint that is really just a REST API object-authz issue → `bola-bfla`.
- A gRPC endpoint that merely **responds to reflection / completes a handshake** is RECON, NOT a finding —
  this skill must show a real break (unintended service disclosed + reached / metadata trust bypass by authz
  differential / authz-IDOR by state differential / transcoding auth-skip / missing-auth privileged RPC / cleartext).

## Interview
- **STEPS:** ingest the API/endpoint surface from `api-context` + `js-analysis` (gRPC-Web stubs, `application/grpc` endpoints, `.proto`/transcoding routes) → fingerprint gRPC (HTTP/2 `content-type`, `grpc-status` trailers, gRPC-Web) → enumerate via server-reflection (services/methods/messages), else proto/method brute from stubs/dictionary → map the edge-vs-backend trust model (which metadata the edge should strip) → test metadata trust bypass (send a header the edge should strip, observe an authz differential) → authz/IDOR over RPC with a second identity → transcoding-gateway auth-skip → missing-auth / cleartext → confirm a REAL break benignly (before/after authz-or-state differential / disclosed-and-reached service) → route any downstream detonation to the owning class → rate → emit → review → verify.
- **TOOLS:** `grpcurl` (reflection `list`/`describe`, benign `invoke`), `grpc_cli`, a gRPC-Web client / `curl --http2` (for transcoding + metadata probes), interceptor (HTTP/2 frame view), OOB (`interactsh`), `jq`, `refs/grpc.md`; hand SQL/cmd/template/SSRF RPC fields to `sqli-*`/`command-injection`/`ssti`/`ssrf-*`, TLS to `tls-attacks`, token mechanics to `jwt`/`oauth`.
- **GOAL:** Confirm a gRPC break — an unintended reflected service disclosed + reached, a metadata edge-trust bypass shown by an authz differential, an authz/IDOR over RPC shown by before/after state, a transcoding-gateway auth-skip, a missing-auth privileged RPC, or cleartext — proven benignly. Done = checklist `- [x]`, review passes, findings accepted + approved.
- **OUTPUT:** `grpc_tests.jsonl`, `callbacks.jsonl`, `findings.json`, `poc/`, `report.md`, `logs/`.
- **DATA / RAG:** inputs = `api-context/api_context.json` (the mapped API/endpoint + object/role surface) + `js-analysis/out/<site>/findings/{endpoints,apis}.jsonl` (gRPC-Web stubs, `application/grpc` endpoints, transcoding routes) + `scope.yaml` (`oob.collaborator` + ≥2 tester identities for RPC-authz). `refs/` = `grpc.md`. Chains FROM `api-context`/`js-analysis`; chains TO `reporting` (+ `sqli-*`/`command-injection`/`ssti`/`ssrf-*`/`deserialization` for a downstream-detonating field, `bola-bfla` for a pure REST-object-authz transcoded endpoint).
- **DECOMPOSITION:** n/a (atomic).

## Goal
Prove a gRPC break, benignly: an unintended reflected service disclosed + reached, a metadata edge-trust
bypass shown by an authorization differential, an authz/IDOR over RPC shown by before/after state, a
transcoding-gateway auth-skip, a missing-auth privileged RPC, or cleartext — not a bare reflection response.
Emit `findings.json` (`_contract/finding.schema.json`).
DONE = `checklist.md` `- [x]` · `review.md` PASS · accepted + approved.

## What do we want
- The gRPC service/method inventory: from **server reflection** (`grpc.reflection.v1.ServerReflection` /
  `v1alpha`) if enabled, else **proto/method brute** from gRPC-Web client stubs + a method dictionary + any
  `.proto` in source
- The **edge-vs-backend trust model**: which metadata the EDGE (Envoy / API gateway / ingress) is responsible
  for STRIPPING or SETTING (`x-forwarded-*`, `x-forwarded-user`, `x-internal-*`, an identity/`authorization`)
  — and whether the backend TRUSTS a client-supplied copy the edge failed to strip (the trust bypass)
- A REAL break: an unintended service disclosed via reflection AND reached; a metadata trust bypass shown by
  an authorization differential; an authz/IDOR over RPC with before/after state; a transcoding-gateway call
  that skips a gRPC auth interceptor; an unauthenticated privileged RPC; or cleartext (no TLS)
- Benign proof — the authz/state differential, or the disclosed-and-reached service — NOT a bare reflection
  response, NOT the executor's assertion; any secret the RPCs carry redacted; a downstream detonation routed
  to its owning class

## Steps  (action · tool · output)
1. Ingest the API/endpoint surface (`api-context` object/role map + `js-analysis` gRPC-Web stubs / `application/grpc` endpoints / transcoding routes) + fingerprint gRPC (HTTP/2 `content-type: application/grpc(-web)`, `grpc-status`/`grpc-message` trailers) · `jq` + `curl --http2` · (into tests)
2. Enumerate — server reflection (`grpcurl -plaintext <host> list` / `describe`); if reflection is OFF, brute methods from the gRPC-Web stubs + a common-method dictionary + any `.proto` · `grpcurl`/`grpc_cli` · `grpc_tests.jsonl`
3. Map the edge-vs-backend trust model: which metadata the edge should strip/set; capture a baseline authenticated RPC + an unauthenticated one · interceptor · `grpc_tests.jsonl`
4. Metadata trust bypass: resend a call adding a client-supplied metadata header the edge should have stripped (`x-forwarded-user: admin`, `x-internal-auth: true`, a forged identity) and observe an **authorization differential** (benign READ / status change) · `grpcurl -H` · `grpc_tests.jsonl`
5. Authz / IDOR over RPC: with a second identity, invoke a method referencing identity A's object id; check cross-identity read/change (before/after) · `grpcurl` (two identities) · `grpc_tests.jsonl`
6. Transcoding-gateway auth-skip: reach a gRPC method via the REST/JSON transcoding (`curl --http2`/HTTP/1.1 JSON) that skips a gRPC auth interceptor; observe reach · `curl` · `grpc_tests.jsonl`
7. Missing auth / cleartext: invoke a privileged RPC WITHOUT credentials; confirm `grpc://` cleartext carries sensitive data (benign capture) · `grpcurl -plaintext` · `grpc_tests.jsonl`
8. Confirm a REAL break benignly (authz/state differential / disclosed-and-reached service / privileged unauth RPC / cleartext); route any downstream field detonation to the owning class · synth + OOB · `poc/<id>/`, `callbacks.jsonl`
9. Rate (CVSS) + write finding · synth · `findings.json`
10. Emit report · synth · `report.md`
11. /REVIEW · `review.md` · 12. /VERIFY · `verify.md`

## Tools
- `grpcurl` (reflection `list`/`describe`, benign `invoke`), `grpc_cli`, a gRPC-Web client / `curl --http2` (transcoding + metadata probes), interceptor (HTTP/2 frame view), OOB (`interactsh-client`), `jq`, `refs/grpc.md`
- browser-gated / stateful RPC writes: `_contract/browser-session.md` (login → navigate → action; benign markers; revert)
- hand off: RPC field reaching SQL → `sqli-*`; OS-command field → `command-injection`; template field → `ssti`; server-side fetch from an arg → `ssrf-*`; deserialization sink → `deserialization`; TLS on the HTTP/2 channel → `tls-attacks`; bare token forgery → `jwt`/`oauth`; a pure REST-object-authz transcoded endpoint → `bola-bfla`
- **Fetch ladder:** `_contract/anti-automation-ladder.md`

## Inputs
- `api-context/api_context.json` (the mapped API/endpoint surface + object-id / role map — reuse it, do NOT re-enumerate from scratch)
- `js-analysis/out/<site>/findings/{endpoints,apis}.jsonl` (gRPC-Web client stubs, `application/grpc` endpoints, transcoding routes — consume its output)
- `scope.yaml` (`oob.collaborator` + ≥2 tester identities for RPC-authz), `refs/grpc.md`

## Outputs
`grpc_tests.jsonl` · `callbacks.jsonl` · `findings.json` · `poc/` · `report.md` · `logs/`

## Phases
- **Phase 1 (generic):** gRPC fingerprint + reflection/method enumeration (or brute) + edge-vs-backend trust-model mapping + the metadata / missing-auth / cleartext probe set.
- **Phase 2 (target-specific):** metadata edge-trust bypass + authz/IDOR-over-RPC (two identities) + transcoding-gateway auth-skip + benign before/after confirmation + downstream routing + rating (approval-gated).

## Safety
Opening an HTTP/2 stream and invoking RPCs is an **active** test; a state-changing RPC performs REAL actions —
**approval-gated**; confirm with BENIGN effects only (a benign READ RPC for a trust/authz bypass, a benign
marker / no-op RPC, a benign test record reverted after). Metadata-bypass and authz tests are driven against
the tester's OWN identities (never a real user's); use TEST accounts + benign markers only, and record/revert
any test record created (`cleanup.md`). Do NOT run RPC-flood / oversized-message / reflection-storm **DoS**. A
downstream-detonating field (SQL/cmd/template/SSRF/deser) is handed to its owning class — don't weaponize it
here; real exploitation is deferred to `exploit-generator` (approval-gated). TLS → `tls-attacks`; token
mechanics → `jwt`/`oauth`; a pure REST-object-authz transcoded endpoint → `bola-bfla`. Redact any secret the
RPCs carry to a fingerprint. An HTTP/2 stream that resets / a sudden block is a HALT-and-FLAG signal
(`_contract/anti-automation-ladder.md`) — never fake a client to beat it. Kill switch; scope to authorized
gRPC endpoints; rate-limit; audit-log. A gRPC service with reflection off, strict edge metadata stripping,
per-RPC authz, and TLS is a valid finding-free outcome.
