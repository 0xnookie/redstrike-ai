# IDOR — VERIFY (SEMANTIC gate)
# Inherits _contract/verify-base.md. SUBAGENT, fresh context. Precondition: review.md PASSED.

Run the 7 base checks + the IDOR gauntlet. Confirmed = identity A obtained/changed identity B's
resource because the ownership check is missing. Re-run A's session against B's id.

## IDOR false-positive gauntlet (base check #3)
- [ ] **Cross-OWNER, two identities.** The PoC shows account A (its session/token) accessing or
      modifying a resource owned by a DIFFERENT account B — evidenced with both identities. Accessing
      your OWN resource, or shared/public data, is not IDOR.
- [ ] **Ownership check genuinely missing.** The server returned B's data to A (not a 403/empty) — a
      real authorization gap, not a resource that is intentionally shared.
- [ ] **Data is B's, confirmed.** The returned data demonstrably belongs to B (a value only B's
      resource has), not a coincidental same-shaped response.
- [ ] **Mass-assignment (if claimed) took effect.** The privileged field the client set actually
      changed server state (e.g. `role` became admin) — verified by reading it back.
- [ ] **Object vs function (reclassify).** If this is really function-level (any low-priv can call an
      admin op, not a specific user's object), reclassify to `privesc`; an API object/function-authz bug
      belongs to `bola-bfla`.
- [ ] **Cross-skill dup (flag, don't merge).** The same authz gap may also be reported by `privesc` or
      `bola-bfla`. You can't see sibling findings, so DON'T drop it — if it looks like the same bug, note it
      in `review.notes` for reporting to merge.
- [ ] **Test accounts; reversible; scope.** Both A and B are tester-controlled; any modification was
      on a test resource and reversible; in scope.

## Replay-before-blocked gate (a `blocked: needs-browser/server-action/OOB` verdict requires a prior captured-session replay)
A `blocked` verdict whose reason is `needs-browser` / `needs-server-action` / `needs-oob` is valid ONLY if the
executor FIRST auto-attempted the captured-session replay (`scripts/replay_server_action.py` →
`confirm_via_captured_session` against `proxy-context/http_history.json`) and it returned `unavailable` (no
captured session) or `not-confirmed`. If a captured session existed — a `proxy-context/http_history.json`
`exchanges[]` server-action entry, or `hunt_plan.json session_state.status == "live"` — and the replay was
never attempted, BOUNCE the verdict `needs-evidence` ("attempt the captured-session replay first"); it may NOT
read `blocked` while a captured session sits unused (the recorded output-loss pattern). A `not-confirmed`
replay leaves the finding a CANDIDATE — never `accepted`; the benign id-swap / state readback that confirms it
is never a destructive action. This gate ADDS to, and never relaxes, the per-finding cvss + evidence_score
floors below.

## CVSS integrity
Horizontal access to another user's data → High (`C:H`); write/account-takeover via mass-assignment →
Critical. Rate by what A could actually do to B's data.

Run `scripts/cvss.py "<CVSS vector>"` for any **Medium+** finding to compute the base score (do not hand-assert it); the gate recomputes and flags drift.

Run `scripts/evidence_score.py --file <skill>/findings.json --id <finding-id> --readback --impact` for **every** finding to compute the 0-100 evidence-sufficiency score + band, write it into the finding's `evidence_score` block, and apply the band as a hard FLOOR (score < 55 KILL / 55-74 DOWNGRADE / >= 75 PASS -- a KILL can never be `accepted`); the gate recomputes the score and flags drift.

## Verdict (write into each finding's review{} block)
```json
"review": { "verdict": "accepted|blocked|rejected|needs-evidence", "reviewer": "idor-verify",
  "rubric": {"evidence":"pass","reproducibility":"pass","fp_gauntlet":"pass","cvss":"pass","coverage":"pass","scope":"pass"},
  "false_positive_checks": ["A's token + GET /api/orders/{B_id} returned B's order (B-only address); 200 not 403; both test accounts"],
  "scope_ok": true, "notes": "test accounts A/B; no real-user data accessed" }
```
- `accepted` → `status: verified` → reporting. `rejected`/`needs-evidence` → bounce + re-run.
