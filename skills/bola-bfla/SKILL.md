# BOLA / BFLA Agent

> Variant of the API family (sibling: `graphql`). Consumes `api_context.json` endpoints with
> `variant_hint: bola-bfla`. API object/function-level authz + excessive data + mass assignment.
> ACTIVE + findings-producing → imports `_contract/roe-gate.md` + **approval** (BFLA). Carries `review.md` + `verify.md`.

## Interview
- **STEPS:** ingest endpoints + identities → BOLA (swap object id across identities) → BFLA (low-priv calls privileged op) → excessive-data (compare returned vs needed fields) → mass-assignment (extra privileged fields) → rate → emit → review → verify.
- **TOOLS:** multi-session interceptor, `api-context/refs/api_techniques.md`, `refs/auth_detection_oracles.md`, request-diff.
- **GOAL:** Confirm API authorization/exposure flaws (BOLA/BFLA/excessive data/mass assignment) with two test identities. Done = checklist `- [x]`, review passes, findings accepted.
- **OUTPUT:** `api_tests.jsonl`, `findings.json`, `poc/`, `report.md`, `curl_commands.sh`, `logs/`.
- **DATA / RAG:** inputs = `api_context.json` (endpoints, object params, roles, fields) + `auth.env` (≥2 identities) + `scope.yaml`. `refs/` = `api-context/refs/` + `refs/auth_detection_oracles.md` (framework auth-enforced-vs-absent by error-type divergence: Apollo / DRF / ASP.NET / Envoy-gRPC). Chains FROM `api-context`; cross-refs `idor`/`privesc`. Chains TO `reporting`.
- **DECOMPOSITION:** this IS the REST object/function-authz variant (GraphQL → `graphql`).

## Goal
Prove API authz/exposure flaws. Emit `findings.json` (`_contract/finding.schema.json`).
DONE = `checklist.md` `- [x]` · `review.md` PASS · accepted.

## Steps  (action · tool · output)
1. Ingest endpoints + identities, then run the framework auth-detection oracles (no-auth vs fake-auth error-type divergence: `401`/`403` = enforced, backend/queryset/null-deref error = auth never checked) to tabulate which operations are un-gated · `jq api_context.json` + `refs/auth_detection_oracles.md` · (into tests)
2. BOLA: as identity A, access B's object id (path/body) · multi-session interceptor · `api_tests.jsonl` — if the write is a **non-replayable server action** (see note), source + replay from `proxy-context/http_history.json` with the object id swapped
3. BFLA: as low-priv A, call a privileged operation (method+path/override) · interceptor · `api_tests.jsonl`
4. Excessive data: compare returned fields vs what's needed (PII/internal flags) · request-diff · `api_tests.jsonl`
5. Mass assignment: send `role`/`isAdmin`/`verified` to create/update · refs · `api_tests.jsonl`
6. Capture PoC · interceptor · `poc/<id>/`
7. Rate (CVSS) + write finding · synth · `findings.json`
8. Emit report + curl · synth · `report.md`, `curl_commands.sh`
9. /REVIEW · `review.md` · 10. /VERIFY · `verify.md`

**Non-replayable server-action writes.** When the object-id swap / privileged op rides a Next.js / RSC
**server action** (a POST with a `Next-Action` header + a bound-state `multipart/form-data` body — a
constructed request returns a 500 `digest`, so it is **not** curl-/interceptor-buildable from scratch),
**source the request from `proxy-context/http_history.json`** — captured one time via browser-through-proxy
(`_contract/proxy.md` §4a) — and **replay it with the object id swapped** across identities (BFLA: replay the
captured privileged action as the low-priv identity), instead of synthesizing the request. The bound-state
part stays untouched so the server accepts the replay. `scripts/replay_server_action.py` extracts the entry +
marks the id-swap slot. First invoke the `browser-exploit` capability (`skills/browser-exploit/`,
`_contract/browser-session.md`, approval-gated) to drive the authed BOLA/BFLA write autonomously
(login→navigate→action) — the capture tampers the object id / replays the privileged action as the low-priv
identity; it hands back the proven finding (under this class) + a replay-faithful capture — de-dupe against
this candidate. Degrade to a human capture only if no browser driver is available.

**Replay-before-blocked (MANDATORY — never `blocked` while a captured session sits unused).** Before you
may hand a BOLA/BFLA candidate back as `blocked: needs-browser` / `needs-server-action` / `needs-oob`, you
MUST FIRST auto-attempt confirmation from any captured session. Call `scripts/replay_server_action.py` →
`confirm_via_captured_session(...)` against `proxy-context/http_history.json` (the capture the live
`session_state` in `hunt_plan.json` points at); it BENIGNLY replays the captured server action with only
the object id swapped to account B's (BFLA: replay the captured privileged action as the low-priv identity)
and reads the before/after state for a confirm / not-confirmed / unavailable verdict
(`… --confirm --swap <id-field>=<B-id> --before "<state>" --after "<state>"`; exit 0/3/4):
- `confirmed` (A's session returned B's object / the privileged op executed) → EMIT the finding (still
  subject to the per-finding cvss + evidence_score gates in `verify.md`), NOT blocked.
- `not-confirmed` → the finding stays a CANDIDATE (never auto-accepted); you MAY then mark it blocked.
- `unavailable` (no captured session / no server-action entry) → ONLY THEN mark `blocked`, naming the
  specific missing item (e.g. `browser-declined` + "no captured session to replay"). The replay
  confirmation stays BENIGN (id-swap + state readback); destructive exploitation stays approval-gated.

## Tools
- multi-session interceptor, request-diff, `api-context/refs/api_techniques.md`, `refs/auth_detection_oracles.md` (framework auth-enforced-vs-absent oracles → where to spend a two-identity test)
- **Fetch ladder:** `_contract/anti-automation-ladder.md`

## Inputs
- `api_context.json` (endpoints, object params, roles, fields), `auth.env` (≥2 identities), `scope.yaml`

## Outputs
`api_tests.jsonl` · `findings.json` · `poc/` · `report.md` · `curl_commands.sh` · `logs/`

## Phases
- **Phase 1 (generic):** BOLA + excessive-data across identities.
- **Phase 2 (target-specific):** BFLA + mass-assignment + rating (approval-gated).

## Safety
TWO TEST accounts (never real-user data); BFLA privileged actions **approval-gated** + benign/reversible;
scope-gate; audit-log. Overlaps `idor`/`privesc` — de-dupe at reporting.
