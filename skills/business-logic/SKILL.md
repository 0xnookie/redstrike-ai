# Business Logic Agent

> ATOMIC single agent (no feeder) — BESPOKE. Not a payload scanner: it models the app's intended
> workflow + invariants and finds where they can be violated for impact (price/quantity tampering,
> race conditions, workflow-step skipping, quota abuse, state-machine jumps).
> ACTIVE + findings-producing → imports `_contract/roe-gate.md`. Carries `review.md` + `verify.md`.

## Interview
- **STEPS:** model workflows + invariants → enumerate assumptions/invariants → design targeted abuse tests per invariant → execute → confirm the invariant broke with impact → rate → emit → review → verify.
- **TOOLS:** interceptor (Caido/mitmproxy) to replay/alter flows, turbo-intruder (race conditions), `js-analysis/out/<site>/analysis/site-summary.md` for intended behavior; human-in-the-loop reasoning.
- **GOAL:** Find business-logic flaws — violations of the app's intended invariants that yield real impact (money, access, data, quota) — each reproducible. The tests are DERIVED per app, not from a payload list. Done = checklist `- [x]`, review passes, findings accepted.
- **OUTPUT:** `workflow_model.md`, `invariants.json`, `abuse_tests.jsonl`, `findings.json`, `poc/`, `report.md`, `logs/`.
- **DATA / RAG:** inputs = `js-analysis/out/<site>/analysis/site-summary.md` + `findings/{endpoints,params,apis}.jsonl` + `flow-context/flow_context.json`, `auth.env` (multi-role), `scope.yaml`. `refs/` = `logic_flaw_patterns.md`. Chains FROM `js-analysis` + `flow-context`; chains TO `reporting`. Overlaps access-control/IDOR (coordinate).
- **DECOMPOSITION:** n/a (atomic, bespoke).

## Goal
Model the intended workflow, then break its invariants for impact. Emit `findings.json`
(`_contract/finding.schema.json`).
DONE = `checklist.md` all `- [x]` · `review.md` PASS · every finding accepted.

## What do we want
- The app's key workflows (checkout, signup, transfer, upgrade, redemption) and their STATE machines
- The invariants each assumes (price integrity, ownership, ordering, quantity ≥ 0, one-time use, role gates)
- Targeted tests that violate each invariant; confirmed impact when one breaks

## Steps  (action · tool · output)
1. Ingest the modeled state machine from `flow_context.json` (states/transitions/flows), then extend it (site-summary + crawling the flow) · synth · `workflow_model.md`
2. Enumerate invariants/assumptions per workflow (seed from `flow_context.json` `invariants[] where route=="business-logic"`) · `refs/logic_flaw_patterns.md` · `invariants.json`
3. Design abuse tests per invariant (tamper, reorder, replay, race, skip step, negative/overflow; treat `flows[].enforced_order==false` as the step-skip surface) · synth · (into tests)
4. Execute abuse tests (interceptor / turbo-intruder for races) · tools · `abuse_tests.jsonl` — if the workflow step is a **non-replayable server action** (flagged by `flow_context.json` `actions[].non_replayable`; see note), source + replay from `proxy-context/http_history.json` with the one field tampered
5. Confirm the invariant broke WITH impact (money/access/data) · synth · `poc/<id>/`
6. Rate (CVSS, business impact) + write finding · synth · `findings.json`
7. Emit report · synth · `report.md`
8. /REVIEW · `review.md` · 9. /VERIFY · `verify.md`

**Non-replayable server-action writes.** When a workflow step is a Next.js / RSC **server action** (a POST
with a `Next-Action` header + a bound-state `multipart/form-data` body — a synthesized request returns a 500
`digest`, so the flow is **not** replayable from scratch), drive it once in a browser through the proxy and
**source the request from `proxy-context/http_history.json`** (`_contract/proxy.md` §4a), then **replay it
with the single field under test tampered** (price / quantity / state / step / coupon), leaving the
bound-state part intact so the server accepts it — instead of hand-building the altered flow.
`scripts/replay_server_action.py` extracts the entry + marks the tamper slot. First invoke the
`browser-exploit` capability (`skills/browser-exploit/`, `_contract/browser-session.md`, approval-gated) to
drive that multi-step flow autonomously (login→navigate→action) — the capture tampers price / quantity /
state / step; it hands back the proven finding (under this class) + a replay-faithful capture — de-dupe
against this candidate. Degrade to a human capture only if no browser driver is available.

**Replay-before-blocked (MANDATORY — never `blocked` while a captured session sits unused).** Before you
may hand a business-logic candidate back as `blocked: needs-browser` / `needs-server-action` / `needs-oob`,
you MUST FIRST auto-attempt confirmation from any captured session. Call `scripts/replay_server_action.py`
→ `confirm_via_captured_session(...)` against `proxy-context/http_history.json` (the capture the live
`session_state` in `hunt_plan.json` points at); it BENIGNLY replays the captured workflow server-action with
only the one invariant field under test tampered (a benign price / quantity / state / coupon value marker)
and reads the before/after state for a confirm / not-confirmed / unavailable verdict
(`… --confirm --inject <field>=<benign-value> --before "<state>" --after "<state>"`; exit 0/3/4):
- `confirmed` (the invariant broke with impact) → EMIT the finding (still subject to the per-finding cvss +
  evidence_score gates in `verify.md`), NOT blocked.
- `not-confirmed` → the finding stays a CANDIDATE (never auto-accepted); you MAY then mark it blocked.
- `unavailable` (no captured session / no server-action entry) → ONLY THEN mark `blocked`, naming the
  specific missing item (e.g. `browser-declined` + "no captured session to replay"). The replay
  confirmation stays BENIGN (benign value marker / state readback); destructive exploitation stays approval-gated.

## Tools
- **Model/execute:** interceptor (Caido / mitmproxy), turbo-intruder (race/TOCTOU), multi-role `auth.env`
- **Intended behavior:** `js-analysis/out/<site>/analysis/site-summary.md`, `findings/apis.jsonl`
- **Fetch ladder:** `_contract/anti-automation-ladder.md`

## Inputs
- `js-analysis/out/<site>/`: `analysis/site-summary.md`, `findings/{endpoints,params,apis}.jsonl`
- `flow-context/flow_context.json`: the modeled state machine + `invariants[] where route=="business-logic"` + `flows[].enforced_order` + `actions[].non_replayable`
- `auth.env` (multiple roles/accounts), `scope.yaml`, `refs/logic_flaw_patterns.md`

## Outputs
`workflow_model.md` · `invariants.json` · `abuse_tests.jsonl` · `findings.json` · `poc/` · `report.md` · `logs/`

## Phases
- **Phase 1 (generic):** model workflows + invariants (understand intended behavior).
- **Phase 2 (target-specific):** per-invariant abuse tests + impact confirmation + rating.

## Safety
Abuse tests touch real workflows (orders, payments, quotas) — use **test accounts**; keep changes
reversible; never complete real purchases or move real funds; race tests can create duplicate state,
so clean up. Scope-gate; approval for anything touching payment/production state; audit-log.
