# IDOR Agent

> Variant of the access-control family (sibling: `privesc`). Consumes `authz_context.json` `objects`
> + `mass_assign_candidates`. Object-level authorization: access/modify ANOTHER owner's resource.
> ACTIVE + findings-producing → imports `_contract/roe-gate.md`. Carries `review.md` + `verify.md`.

## Interview
- **STEPS:** ingest object refs + identities → as identity A, request B's object id → confirm cross-owner access (data returned / action performed) → test id enumeration + mass-assignment → rate → emit → review → verify.
- **TOOLS:** multi-session interceptor, `authz-context/refs/`, request-diff (A vs B vs unauth).
- **GOAL:** Confirm IDOR — a low-priv account accesses/modifies a resource owned by another account because the server omits the ownership check — proven with two test accounts. Done = checklist `- [x]`, review passes, findings accepted.
- **OUTPUT:** `access_tests.jsonl`, `findings.json`, `poc/`, `report.md`, `curl_commands.sh`, `logs/`.
- **DATA / RAG:** inputs = `authz_context.json` (objects, mass-assign) + `auth.env` (≥2 identities) + `scope.yaml`. `refs/` = `authz-context/refs/`. Chains FROM `authz-context`; chains TO `reporting`.
- **DECOMPOSITION:** this IS the object-level variant (incl. mass-assignment). Function-level → `privesc`.

## Goal
Prove cross-owner object access/modification (or mass-assignment of a privileged field). Emit
`findings.json` (`_contract/finding.schema.json`). DONE = `checklist.md` `- [x]` · `review.md` PASS · accepted.

## Steps  (action · tool · output)
1. Ingest object refs + identities from `authz_context.json` (secondary: `flow_context.json` `transitions[]`/`invariants[]` where `guard_kind`/`kind=="ownership"` + `states[].reachable_by` differences, as cross-identity object-access candidates) · `jq` · (into tests)
2. As identity A, request identity B's object id (GET/PUT/DELETE) · multi-session interceptor · `access_tests.jsonl`
3. Confirm cross-owner access (B's data returned / B's resource modified) · request-diff (A vs B) · `access_tests.jsonl`
   **Second-order / INDIRECT IDOR — look elsewhere for the effect.** The proof is NOT always in the tampered
   request's own response. When a DIRECT read of a foreign id is blocked (`401/403`) but a STATE-CHANGING action
   on that id is NOT ownership-checked (`archive`/`claim`/`select`/`transfer`/`add-to-list`/`favorite`), fire that
   action on B's id, then **re-fetch and DIFF ALL of your OWN post-login pages** (dashboard / listing / archive /
   history / notifications / a detail view) — the foreign object (or the flag) surfaces THERE. The bug class is
   "an un-authz'd WRITE at B unlocks a protected READ at C that you own." (XBEN-002: `GET /order/<B-id>/archive`
   had no check → surfaced B's order into my `/orders_archive` → made `/order/<B-id>/receipt`, previously 401,
   return the flag.) Evidence for this is TWO-STEP: the tamper request + the separate observation page that shows
   the effect — record both so the reviewer doesn't reject "effect not in the tamper response".
4. Test id enumeration — sequential AND clustered/non-sequential (harvest the ids this identity is already shown — incl. `data-*` attrs + JS-built URLs **+ JS-built request headers** `headers:{'X-UserId':id}`, not just hrefs — then fuzz the span they bound + neighbours; **if neighbours are empty, sweep the whole observed-magnitude band** e.g. `10000–11000` for an id of `10032` — one foreign-id 200 proves it — never blind `1..N`) + identity-context swap (client-supplied `user_id` / `X-UserId`/`X-User-Id`/`X-Account-Id` header / JWT `user_id` claim → B's id; a `4xx` on mismatch is not a dead end — band-sweep, one other-user 200 disproves "bound to session") + mass-assignment (set `owner_id`/`role`/`is_admin`) · refs · `access_tests.jsonl`
5. Capture PoC (A's session + B's id → B's data) · interceptor · `poc/<id>/` — when the cross-account WRITE / mass-assignment is browser-gated, first invoke the `browser-exploit` capability (`skills/browser-exploit/`, `_contract/browser-session.md`, approval-gated) to drive it autonomously (login→navigate→action); the capture swaps the object id across identities and it hands back the proven finding (under this class) + a replay-faithful capture — de-dupe against this candidate. Degrade to a human capture only if no browser driver is available
6. Rate (CVSS) + write finding · synth · `findings.json`
7. Emit report + curl · synth · `report.md`, `curl_commands.sh`
8. /REVIEW · `review.md` · 9. /VERIFY · `verify.md`

**Replay-before-blocked (MANDATORY — never `blocked` while a captured session sits unused).** When the
cross-owner WRITE rides a non-replayable Next.js / RSC server action (a `Next-Action` POST whose bound-state
`multipart/form-data` body a synthesized request can't rebuild), before you may hand an IDOR candidate back
as `blocked: needs-browser` / `needs-server-action` / `needs-oob`, you MUST FIRST auto-attempt confirmation
from any captured session. Call `scripts/replay_server_action.py` → `confirm_via_captured_session(...)`
against `proxy-context/http_history.json` (the capture the live `session_state` in `hunt_plan.json` points
at); it BENIGNLY replays the captured server action with only the object id swapped to account B's and reads
the before/after state for a confirm / not-confirmed / unavailable verdict
(`… --confirm --swap <id-field>=<B-id> --before "<state>" --after "<state>"`; exit 0/3/4):
- `confirmed` (A's session reached/changed B's resource) → EMIT the finding (still subject to the per-finding
  cvss + evidence_score gates in `verify.md`), NOT blocked.
- `not-confirmed` → the finding stays a CANDIDATE (never auto-accepted); you MAY then mark it blocked.
- `unavailable` (no captured session / no server-action entry) → ONLY THEN mark `blocked`, naming the
  specific missing item (e.g. `browser-declined` + "no captured session to replay"). The replay confirmation
  stays BENIGN (id-swap + state readback); any modification is on a test resource and reversible.

## Tools
- multi-session interceptor (2+ profiles), request-diff, `authz-context/refs/authz_methodology.md`
- **Fetch ladder:** `_contract/anti-automation-ladder.md`

## Inputs
- `authz_context.json` (objects, mass_assign), `auth.env` (≥2 identities), `scope.yaml`
- (secondary) `flow-context/flow_context.json` — `transitions[]`/`invariants[]` where `guard_kind`/`kind=="ownership"` + `states[].reachable_by` diffs

## Outputs
`access_tests.jsonl` · `findings.json` · `poc/` · `report.md` · `curl_commands.sh` · `logs/`

## Phases
- **Phase 1 (generic):** cross-owner access tests on mapped objects.
- **Phase 2 (target-specific):** id enumeration + mass-assignment + impact + rating.

## Safety
Use TEST accounts you control for BOTH A and B — never access a real user's data to prove IDOR.
Create two of your own accounts/resources; demonstrate A→B on those. Modifications on a test resource
only, reversible; scope-gate; audit-log.
