# Authentication Bypass — VERIFY (SEMANTIC gate)
# Inherits _contract/verify-base.md. SUBAGENT, fresh context. Precondition: review.md PASSED.

Run the 7 base checks + the auth-bypass gauntlet. Confirmed = an authenticated/privileged state (or a
required step) was reached WITHOUT completing the intended auth. Re-run the bypass.

## Auth-bypass false-positive gauntlet (base check #3)
- [ ] **Protected state reached without valid auth.** The PoC shows access to an authenticated/
      post-2FA/privileged resource WITHOUT valid credentials or without completing the required step —
      evidenced (authed content / action succeeded). A normal successful login is not a bypass.
- [ ] **The bypass is the cause.** The specific technique (forced-browse, flag tamper, 2FA skip,
      fixation, reset flaw) is what granted access, reproducibly — not a misconfigured test.
- [ ] **Not a client-only illusion.** A flipped client-side flag must result in SERVER-granted access
      (the server actually served protected data/performed the action), not just a UI change.
- [ ] **A validation-shaped 400/422 is NOT a bypass — disprove it with a minimal WELL-FORMED body.** A
      malformed/injection payload that returns `400`/`422` (or a parser/validation error) is the SANITISER
      rejecting the input, often read as "the auth check never ran → bypass". Re-send the SAME request with a
      minimal WELL-FORMED body: if the server now returns `401`/`403`, that PROVES auth sits BEHIND the
      sanitiser — the 400 was input validation, not an auth gap, and the finding is a false positive. Only a
      well-formed, validly-parsed request that reaches a protected state WITHOUT valid auth is a real bypass.
      (Layer ordering: sanitiser → auth means a pre-auth 400 says nothing about auth.) Reject if the
      well-formed re-send yields 401/403.
- [ ] **Benign + no real-user impact.** Test account; no real brute-force / lockouts; reset/MFA done
      on tester-controlled accounts; approved.
- [ ] **In scope.**

## CVSS integrity
Full auth bypass / 2FA bypass → High/Critical. Rate by what the bypass grants. Justify from evidence.

Run `scripts/cvss.py "<CVSS vector>"` for any **Medium+** finding to compute the base score (do not hand-assert it); the gate recomputes and flags drift.

Run `scripts/evidence_score.py --file <skill>/findings.json --id <finding-id> --readback --impact` for **every** finding to compute the 0-100 evidence-sufficiency score + band, write it into the finding's `evidence_score` block, and apply the band as a hard FLOOR (score < 55 KILL / 55-74 DOWNGRADE / >= 75 PASS -- a KILL can never be `accepted`); the gate recomputes the score and flags drift.

## Verdict (write into each finding's review{} block)
```json
"review": { "verdict": "accepted|blocked|rejected|needs-evidence", "reviewer": "auth-bypass-verify",
  "rubric": {"evidence":"pass","reproducibility":"pass","fp_gauntlet":"pass","cvss":"pass","coverage":"pass","scope":"pass"},
  "false_positive_checks": ["POST /verify-2fa skipped; GET /dashboard after step-1 login returned authed content; server-granted; test account"],
  "scope_ok": true, "notes": "no brute-force; test account; approved" }
```
- `accepted` → `status: verified` → reporting. `rejected`/`needs-evidence` → bounce + re-run.
