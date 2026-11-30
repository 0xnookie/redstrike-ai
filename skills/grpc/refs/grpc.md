# gRPC security (reflection enum · metadata edge-trust · authz over RPC · transcoding gateway · cleartext)

The gRPC surface. gRPC rides **HTTP/2** with `content-type: application/grpc` (binary protobuf framing) or
`application/grpc-web` (browser clients over HTTP/1.1+2), and often sits behind an **edge** (Envoy / an API
gateway / an ingress) that terminates TLS, authenticates, and transcodes REST↔gRPC. Its security model
differs from ordinary REST in decisive ways: methods are addressed by a `:path` of `/package.Service/Method`
(not guessable like REST paths unless **server reflection** is on), identity/authorization usually travels in
**metadata** (HTTP/2 headers) the EDGE is responsible for setting/stripping, and the backend frequently
TRUSTS that metadata. Where `api-context` maps the API surface and `js-analysis` extracts gRPC-Web client
stubs, this skill EXERCISES the gRPC transport/trust surface.

## Prime directive — a REAL break is the proof; a reflection response is NOT a finding
A gRPC endpoint that merely answers reflection or completes a handshake is RECON. The finding exists only when
a real break is proven benignly: an **unintended/internal service disclosed AND reached**, a **metadata
edge-trust bypass** shown by an authorization differential, an **authz/IDOR over RPC** shown by a before/after
state differential, a **transcoding-gateway auth-skip**, a **missing-auth privileged RPC**, or **`grpc://`
cleartext** of sensitive data. Keep every probe benign — a READ RPC, a benign marker / no-op for state tests,
TEST accounts only; never flood / oversize messages or storm reflection (DoS).

## Ingest (from api-context + js-analysis)
- `api-context/api_context.json` — the mapped API/endpoint surface + the object-id (BOLA) / required-role
  (BFLA) map. **Reuse it; do not re-enumerate from scratch.**
- `js-analysis/out/<site>/findings/{endpoints,apis}.jsonl` — gRPC-Web **client stubs** (the generated
  `*_pb.js` / `*_grpc_web_pb.js` name the services + methods even when server reflection is OFF),
  `application/grpc` endpoints, and grpc-gateway / transcoding routes.
- `scope.yaml` — `oob.collaborator` and ≥2 tester identities (for authz/IDOR over RPC).

## 1. Fingerprint + enumerate
**Fingerprint:** HTTP/2 with `content-type: application/grpc` / `application/grpc-web(+proto|+json)`; the
`grpc-status` / `grpc-message` **trailers**; `TE: trailers`; ALPN `h2`. A `grpc-status: 12` (UNIMPLEMENTED) on
a guessed method confirms a live gRPC server even without reflection.
**Server reflection (primary enumeration).** If `grpc.reflection.v1.ServerReflection` (or the older
`v1alpha`) is enabled, it lists every service + method + message schema:
```
grpcurl -plaintext <host>:<port> list                 # services
grpcurl -plaintext <host>:<port> describe <Service>   # methods + messages
```
Reflection enabled in prod is itself an information exposure when it reveals **internal/admin** services not
meant to be public — a finding only once such a service is also **reached** (a benign method answers).
**Proto/method brute (reflection off).** When reflection is disabled, recover the service/method names from
the gRPC-Web client stubs (`js-analysis`), any `.proto` in source, the OpenAPI/transcoding spec, or a
common-method dictionary (`List`, `Get`, `GetAll`, `Create`, `Delete`, `Admin*`, `Internal*`), then invoke to
confirm (`grpc-status: 12` = method absent; `0`/`7`/`16` = present).

## 2. Metadata / edge-vs-backend trust bypass — the primary high-value break
In a typical deployment the **edge** (Envoy / gateway / ingress) authenticates the client and injects trusted
metadata (`x-forwarded-user`, `x-user-id`, `x-internal-auth`, a signed identity), and is responsible for
**stripping** any client-supplied copy of those headers. If the edge fails to strip them — or the backend is
reachable directly, behind the edge — a client can **forge** the identity the backend trusts:
```
# benign READ, forging the identity metadata the edge should own + strip
grpcurl -plaintext -H 'x-forwarded-user: admin' -H 'x-internal-auth: true' \
  -d '{}' <host>:<port> admin.AdminService/GetSettings
```
**Proof of effect:** the **same RPC** is authorized **only when** the client-supplied metadata is present (an
authorization differential: `PERMISSION_DENIED` without, a benign READ with) — and the edge was supposed to
strip it. Decisive: the trust boundary is the edge, and the backend trusts an unstripped client header. This
is the gRPC analog of HTTP header-trust bypass; drive it against the tester's OWN identities.

## 3. Authz / IDOR over RPC (two identities)
With identity B's credentials, invoke a method referencing identity A's object id; check a cross-identity
read/change with a before/after state differential:
```
grpcurl -H "$B_AUTH" -d '{"order_id":"<A order id>"}' <host> orders.OrderService/GetOrder   # does B read A's order?
grpcurl -H "$B_AUTH" -d '{"user":"B","role":"ADMIN"}' <host> admin.UserService/SetRole      # privilege-tamper honored?
```
**Proof of effect:** B reads/changes A's resource (before/after state), or the privilege tamper takes effect —
because per-RPC authz is missing. A pure object-authz issue with no gRPC-specific trust angle may route to
`bola-bfla`; the gRPC transport/trust break stays here.

## 4. Transcoding-gateway auth-skip
grpc-gateway / Envoy **JSON transcoding** (`google.api.http` annotations) exposes gRPC methods as REST:
```
curl --http2 -s https://app.target/v1/admin/users            # REST → gRPC admin.UserService/ListUsers
curl -s -X POST https://app.target/v1/orders -d '{...}'      # transcoded unary call
```
**Proof of effect:** a gRPC method is reached via the REST transcoding that **skips a gRPC-level auth
interceptor** (the interceptor runs on native gRPC calls but the transcoding path misconfigures it, or vice
versa) — the same method is denied on the native path but allowed on the transcoded one (or unauthenticated).

## 5. Missing auth / `grpc://` cleartext
Invoke a privileged RPC WITHOUT credentials (`grpcurl -plaintext` with no auth metadata); an unauthenticated
privileged RPC that answers is a finding (a bare `UNIMPLEMENTED`/`UNAUTHENTICATED` is not). If the channel is
`grpc://` / `h2c` (cleartext, no TLS), confirm sensitive data traverses it in cleartext (benign capture).
Transport cipher weaknesses on the TLS channel are `tls-attacks`, not this class.

## 6. Confirm + rate (benign)
Confirmation = a REAL break reproduced (≥2) with the authz/state differential / disclosed-and-reached service
/ OOB recorded into `poc/<id>/`, secrets redacted. Rate by impact:
- **metadata edge-trust bypass to a privileged method / authz-IDOR over RPC / transcoding auth-skip /
  missing-auth privileged RPC** → **High** (Critical when it chains to ATO or mass data access — coordinate
  the downstream leg).
- **reflection disclosure of an unintended-and-reached internal service** → **Medium/High** by what it exposes.
- **`grpc://` cleartext of sensitive data** → **Medium**; cleartext with nothing sensitive → **Low**.
- **a field reaching a sink** → rate to the sink demonstrated, and route the detonation to its owning class.

## De-dup — hand these OFF (don't re-report)
| Observation | Owner |
|---|---|
| RPC field reaching a SQL backend | `sqli-*` |
| RPC field reaching an OS command | `command-injection` |
| RPC field reaching a server-side template | `ssti` |
| Server-side fetch from an RPC argument | `ssrf-*` |
| Deserialization sink reached via an RPC | `deserialization` |
| TLS/cipher/cert weakness on the HTTP/2 channel | `tls-attacks` |
| Bare handshake-token forgery (JWT in `authorization` metadata) on its own | `jwt` / `oauth` |
| Pure REST-object-authz on a transcoded endpoint (no gRPC trust break) | `bola-bfla` |
THIS skill keeps the **gRPC transport/trust break** itself: reflection/method disclosure (+ reach), metadata
edge-trust bypass, authz/IDOR over RPC, transcoding auth-skip, missing transport auth, `grpc://` cleartext,
and proving an RPC reaches an injection sink.

## Cleanup
TEST accounts + benign markers only; drive metadata/authz tests against the tester's OWN identities; revert
any test record a state-changing RPC created and record it in `cleanup.md`. No RPC-flood / oversized-message /
reflection-storm DoS. Redact any secret the RPCs carry to a fingerprint and delete captured copies that hold a
real secret.
