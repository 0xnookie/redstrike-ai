# Secrets Validation — VERIFY (SEMANTIC gate)
# Inherits _contract/verify-base.md. SUBAGENT, fresh context. Precondition: review.md PASSED.
# Failure modes: false-positive secrets (entropy noise, placeholders) AND over-claiming impact.

Run the 7 base checks + the secrets gauntlet. Confirmed = a REAL, LIVE, IMPACTFUL secret.

## Secrets false-positive gauntlet (base check #3)
- [ ] **Real secret, not noise.** Not an example/test/placeholder (`AKIAIOSFODNN7EXAMPLE`, `xxx`,
      docs sample), not a public/publishable key (publishable Stripe `pk_`, public JWT verification
      key), not a random high-entropy string that isn't a credential.
- [ ] **Live, not revoked.** Validated active via a benign probe (evidence in `validations.jsonl`), or
      strong contextual evidence. A confirmed-revoked/expired key ⇒ Info (exposure noted), not an
      active finding.
- [ ] **Impact scoped honestly.** Rate by what the secret actually grants (AWS admin key → Critical;
      a read-only analytics token → Low). Don't assume max privilege without evidence.
- [ ] **Signing key scoped to its forgery reach.** A Flask/Django `SECRET_KEY` (or other signing key) is
      rated by what it forges: proven key → **session forgery / identity-flip** (High, route to
      `auth-bypass`) and, where app code / a pickling extension feeds session data to a pickle sink,
      **RCE via `deserialization`** (Critical, hand off the forge→pickle chain — don't assert the RCE here).
      A default-serializer (JSON) forge is auth-bypass, NOT RCE. Liveness = the server accepted a
      throwaway cookie signed with the key (not a forged live identity).
- [ ] **Hygiene.** The artifact stores a REDACTED fingerprint, not the full secret. Validation was
      benign/read-only and in scope (no data accessed/modified).
- [ ] **In scope.**

## CVSS integrity
Match the secret's real power + liveness. Live cloud/admin credential → High/Critical;
unverified-but-likely → cap confidence at `probable`; revoked → Info.
A live signing key (`SECRET_KEY`) → High for session forgery; escalate to Critical only when the
forge→pickle-sink RCE chain is confirmed by `deserialization`, not assumed.

Run `scripts/cvss.py "<CVSS vector>"` for any **Medium+** finding to compute the base score (do not hand-assert it); the gate recomputes and flags drift.

Run `scripts/evidence_score.py --file <skill>/findings.json --id <finding-id> --readback --impact` for **every** finding to compute the 0-100 evidence-sufficiency score + band, write it into the finding's `evidence_score` block, and apply the band as a hard FLOOR (score < 55 KILL / 55-74 DOWNGRADE / >= 75 PASS -- a KILL can never be `accepted`); the gate recomputes the score and flags drift.

## Verdict (write into each finding's review{} block)
```json
"review": { "verdict": "accepted|blocked|rejected|needs-evidence", "reviewer": "secrets-verify",
  "rubric": {"evidence":"pass","reproducibility":"pass","fp_gauntlet":"pass","cvss":"pass","coverage":"pass","scope":"pass"},
  "false_positive_checks": ["AKIA... validated via sts get-caller-identity (active, account 1234); not the EXAMPLE key; redacted in artifact"],
  "scope_ok": true, "notes": "read-only identity probe only; no resources touched" }
```
- `accepted` → `status: verified` → reporting. `rejected`/`needs-evidence` → bounce + re-run.
