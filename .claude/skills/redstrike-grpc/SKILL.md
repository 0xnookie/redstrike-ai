---
name: redstrike-grpc
description: Run the Redstrike gRPC agent (executor) — the gRPC / gRPC-Web / JSON-transcoding attack surface. Server-reflection service enumeration (and proto/method brute when reflection is off), metadata / edge-vs-backend trust bypass (a client-supplied header the edge should strip that the backend trusts), authz/IDOR over RPC, transcoding-gateway auth-skip, missing transport auth, and grpc:// cleartext — consuming api-context (the mapped API surface) + js-analysis (gRPC-Web stubs), proven benignly by a disclosed-and-reached service or a before/after authz/state differential (a downstream-detonating field routes to its owning class), then gate and hand off to the grpc-verify reviewer agent.
---

Run the Redstrike **grpc** agent (canonical spec: `skills/grpc/`). ATOMIC single agent — the gRPC
(HTTP/2 `application/grpc`, `application/grpc-web`, JSON-transcoding gateway) transport/trust surface.

1. **Scope + approval:** honor `skills/_contract/roe-gate.md` + `scope.yaml`. ACTIVE (opens HTTP/2 streams +
   invokes RPCs) + **approval-gated** (a state-changing RPC performs real actions) → scope-gate every request,
   honor `rate_limit_rps`/`no_dos`, confirm ≥2 tester identities for RPC-authz. **Benign confirmation only** —
   a benign READ RPC for a trust/authz bypass, a benign marker / no-op, a benign test record reverted after;
   drive metadata/authz tests against the tester's OWN identities. No RPC-flood / oversized-message /
   reflection-storm DoS.
2. **Execute:** follow `skills/grpc/SKILL.md`; consume `api-context/api_context.json` (the mapped API/endpoint
   + object/role surface — reuse it) + `skills/js-analysis` outputs (`findings/{endpoints,apis}.jsonl` —
   gRPC-Web client stubs, `application/grpc` endpoints, transcoding routes); work `skills/grpc/checklist.md`;
   `refs/grpc.md` for the fingerprint/enumeration/trust-bypass recipe. Write outputs to `<engagement>/grpc/` —
   `grpc_tests.jsonl`, `callbacks.jsonl`, and `findings.json` (schema-valid) for a disclosed-and-reached
   service / metadata edge-trust bypass / authz-IDOR over RPC / transcoding auth-skip / missing-auth RPC /
   cleartext, plus `poc/` per finding.
3. **Coverage:** copy your filled checklist into `<engagement>/grpc/checklist.md`.
4. **Mechanical gate:** `python skills/_contract/verify_completion.py --skill skills/grpc --out <engagement>/grpc` → fix + re-run until exit 0.
5. **Reviewer:** launch the `grpc-verify` subagent on `<engagement>/grpc`. Only `accepted` findings flow to
   reporting / `redstrike-exploit-generator`. De-dupe + route: a field reaching SQL → `sqli-*`, an OS-command
   field → `command-injection`, a template field → `ssti`, a server-side fetch from an arg → `ssrf-*`, a
   deserialization sink → `deserialization`, TLS on the HTTP/2 channel → `tls-attacks`, bare token forgery →
   `jwt`/`oauth`, a pure REST-object-authz transcoded endpoint → `bola-bfla`.
