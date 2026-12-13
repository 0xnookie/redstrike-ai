# Open Redirect — VERIFY (SEMANTIC gate)
# Inherits _contract/verify-base.md. SUBAGENT, fresh context. Precondition: review.md PASSED.

Run the 7 base checks + the open-redirect gauntlet. Confirmed = the redirect lands on an
attacker-controlled EXTERNAL origin — re-run with curl/browser and inspect where it lands.

## Open-redirect false-positive gauntlet (base check #3)
- [ ] **External + attacker-controlled destination.** The redirect goes to an origin YOU control
      (server 3xx `Location`, or a client-side `location`/`meta` redirect), evidenced in `poc/`.
      A same-site or relative redirect is not a finding.
- [ ] **Allowlist genuinely bypassed.** If the app validates the destination, the PoC shows the
      actual bypass (`//evil`, `target.com.evil`, `@`, `\`, CRLF, unicode) — not a payload the
      allowlist would have caught.
- [ ] **Impact rated honestly.** Open redirect ALONE is Low. Elevate ONLY with a demonstrated chain:
      OAuth/SSO token leak (redirect carries the code/token to your host), SSRF (server-side fetch of
      the param), or `javascript:`→XSS (client-side sink). No chain demonstrated ⇒ keep it Low.
- [ ] **Not a self-only / unreachable path.** Delivery = victim opens the crafted link (valid).
- [ ] **In scope.**

## Negative-verdict discipline (catch the false NEGATIVE, not just the false positive)
An empty `findings.json` is a PASS only if the dismissal was earned. Before accepting "no open redirect":
- [ ] Every URL-valued / reflected candidate that returned **no `Location` header** has a browser/DOM
      result in `logs/` — a `curl -I`-only NOT_VULN on a param reflected into the body/JS is INVALID
      (the sink is likely `window.location.*`). Bounce for a `chrome-devtools-mcp` check.
- [ ] No templated route (`/x/{seg}`) was dismissed from a single synthetic segment value — the REAL
      crawl segment values were tested with the redirect param.

## CVSS integrity
Baseline open redirect ~`AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:N/A:N` (Low). Any High/Critical requires the
chained-impact evidence (token theft shown, SSRF reaching internal, XSS executing). Reject inflation.

Run `scripts/cvss.py "<CVSS vector>"` for any **Medium+** finding to compute the base score (do not hand-assert it); the gate recomputes and flags drift.

Run `scripts/evidence_score.py --file <skill>/findings.json --id <finding-id> --readback --impact` for **every** finding to compute the 0-100 evidence-sufficiency score + band, write it into the finding's `evidence_score` block, and apply the band as a hard FLOOR (score < 55 KILL / 55-74 DOWNGRADE / >= 75 PASS -- a KILL can never be `accepted`); the gate recomputes the score and flags drift.

## Verdict (write into each finding's review{} block)
```json
"review": { "verdict": "accepted|blocked|rejected|needs-evidence", "reviewer": "open-redirect-verify",
  "rubric": {"evidence":"pass","reproducibility":"pass","fp_gauntlet":"pass","cvss":"pass","coverage":"pass","scope":"pass"},
  "false_positive_checks": ["302 Location -> https://evil.example confirmed; allowlist bypassed via //; no token leak => rated Low"],
  "scope_ok": true, "notes": "redirected to benign OOB host; no chain demonstrated" }
```
- `accepted` → `status: verified` → reporting. `rejected`/`needs-evidence` → bounce + re-run.
