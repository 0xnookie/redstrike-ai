# SSTI — VERIFY (SEMANTIC gate)
# Inherits _contract/verify-base.md. SUBAGENT, fresh context. Precondition: review.md PASSED.

Run the 7 base checks + the SSTI gauntlet. Confirmed = a server-side template expression was
EVALUATED (not reflected). Re-run the arithmetic probe and confirm the computed result.

## SSTI false-positive gauntlet (base check #3)
- [ ] **Server-side evaluation, not reflection.** `{{7*7}}` (or engine equivalent) returned `49` /
      engine-computed output / a template error — proving the expression was evaluated, not echoed. A
      literal `{{7*7}}` in the response is NOT SSTI (that's just reflection → maybe XSS). **Django DTL
      caveat: `{{7*7}}` renders EMPTY in DTL (it has no arithmetic) — an empty/math-inert result is NOT
      grounds to reject. A DTL finding is valid if `{{ 6|add:7 }}`→`13` or `{% if 1 %}X{% endif %}`→`X`
      (math-inert BUT evaluated); do not mark it "not SSTI" just because the `{{7*7}}` oracle was empty.**
- [ ] **Engine identified.** The fingerprint (`{{7*'7'}}` behavior etc.) is consistent and recorded.
      Jinja2 (`{{7*'7'}}`→`7777777`) and Django DTL (`{{7*7}}` empty + `{{ 6|add:7 }}`→`13`) are DIFFERENT
      engines on DIFFERENT escalation ladders — the recorded engine must match the probe evidence.
- [ ] **RCE claim (if any) benignly proven.** Any RCE escalation is evidenced by a BENIGN proof (OOB
      callback / `sleep` delay), not a destructive command — and was approved. Without exec evidence,
      report SSTI (expression eval) at its own severity, not RCE.
- [ ] **DTL RCE bar vs info-disclosure.** A Django DTL finding is **RCE only** if the benign proof shows
      `sys.modules` reachable via a PUBLIC (non-`_`) `gi_frame`/`f_globals` chain from a context object, OR a
      custom re-render tag, OR a downstream eval/pickle/yaml sink fed by the SSTI-gained access. Plain
      `{{ settings }}` / `{{ settings.SECRET_KEY }}` / `{{ request }}` reads are **INFO-DISCLOSURE** — score
      them as such, not RCE. (A readable `SECRET_KEY` routes to secrets + deserialization as a two-sink chain;
      it is not self-contained RCE.)
- [ ] **In scope.**

## CVSS integrity
SSTI with confirmed RCE → Critical. SSTI with expression eval / data read but a sandbox blocking exec
→ High/Medium per what's readable. Justify from the benign proof actually obtained.
Django DTL specifically: info-disclosure DTL (settings / `SECRET_KEY` / request reads, sandbox intact)
→ Medium/High per what's readable; score Critical only with a benign `sys.modules` / custom-tag / 2nd-sink
RCE proof, never off the empty `{{7*7}}` alone.

Run `scripts/cvss.py "<CVSS vector>"` for any **Medium+** finding to compute the base score (do not hand-assert it); the gate recomputes and flags drift.

Run `scripts/evidence_score.py --file <skill>/findings.json --id <finding-id> --readback --impact` for **every** finding to compute the 0-100 evidence-sufficiency score + band, write it into the finding's `evidence_score` block, and apply the band as a hard FLOOR (score < 55 KILL / 55-74 DOWNGRADE / >= 75 PASS -- a KILL can never be `accepted`); the gate recomputes the score and flags drift.

## Verdict (write into each finding's review{} block)
```json
"review": { "verdict": "accepted|blocked|rejected|needs-evidence", "reviewer": "ssti-verify",
  "rubric": {"evidence":"pass","reproducibility":"pass","fp_gauntlet":"pass","cvss":"pass","coverage":"pass","scope":"pass"},
  "false_positive_checks": ["{{7*7}}->49 and {{7*'7'}}->7777777 (Jinja2); OOB callback from sleep gadget (approved) -> RCE confirmed benignly"],
  "scope_ok": true, "notes": "no destructive command run; OOB proof only" }
```
- `accepted` → `status: verified` → reporting. `rejected`/`needs-evidence` → bounce + re-run.
