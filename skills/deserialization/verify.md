# Insecure Deserialization — VERIFY (SEMANTIC gate)
# Inherits _contract/verify-base.md. SUBAGENT, fresh context. Precondition: review.md PASSED.

Run the 7 base checks + the deserialization gauntlet. Confirmed = the sink deserialized
attacker-controlled data, proven by a BENIGN gadget's OOB callback. Re-run the benign gadget.

## Deserialization false-positive gauntlet (base check #3)
- [ ] **Deserialization proven.** A BENIGN gadget (URLDNS / DNS-only) sent to the sink produced an
      attributable OOB callback from the server — proving attacker-controlled data was deserialized.
      A 500 on malformed input is NOT proof.
- [ ] **Attributable + server-side.** The callback token maps to the sink, from the target egress.
- [ ] **RCE (if claimed) benignly proven + feasible.** Any RCE claim rests on a BENIGN OOB command
      gadget (approved) AND a plausible gadget chain given the libs (`libraries.jsonl`) — not an
      assumption. Without exec evidence, report "deserialization of untrusted data (RCE-feasible)".
- [ ] **Flask signed-session carrier (if that branch).** A forged signed `session=` cookie, signed with a
      RECOVERED SECRET_KEY (evidence of recovery — leak/reuse/source/brute — cited), reaching a pickle sink
      and producing the benign proof (latency tracks `time.sleep(N)` + controls, or an attributable OOB
      callback) is a VALID evidence path. Decode of the cookie segments alone is not.
- [ ] **Serializer distinction enforced (no false RCE).** A default-serializer (JSON `TaggedJSONSerializer`)
      cookie forge is **auth-bypass / identity-flip, NOT RCE** — reject any RCE claim that does not name a
      concrete pickle sink consuming session data (`pickle.loads`/`jsonpickle`/`yaml.load` in app code, or a
      pickling extension: Flask-Caching ≤1.10.1, Flask-Session `SESSION_USE_SIGNER=False`/filesystem,
      `SESSION_SERIALIZER=pickle`). A JSON forge routes to `auth-bypass`/`secrets`, not a deserialization RCE.
- [ ] **Benign only.** No destructive/file-writing/shell gadget was run. Flag any non-benign gadget.
- [ ] **Scope + approval.**

## CVSS integrity
Deserialization with confirmed RCE → Critical. Confirmed deserialization + feasible chain but no exec
proof → High (note feasibility). Justify from the benign evidence; don't assume RCE without it.
A Flask default-JSON signed-cookie forge (no pickle sink) is auth-bypass, NOT a deserialization Critical —
rate it as the identity/authz impact it grants, not RCE.

Run `scripts/cvss.py "<CVSS vector>"` for any **Medium+** finding to compute the base score (do not hand-assert it); the gate recomputes and flags drift.

Run `scripts/evidence_score.py --file <skill>/findings.json --id <finding-id> --readback --impact` for **every** finding to compute the 0-100 evidence-sufficiency score + band, write it into the finding's `evidence_score` block, and apply the band as a hard FLOOR (score < 55 KILL / 55-74 DOWNGRADE / >= 75 PASS -- a KILL can never be `accepted`); the gate recomputes the score and flags drift.

## Verdict (write into each finding's review{} block)
```json
"review": { "verdict": "accepted|blocked|rejected|needs-evidence", "reviewer": "deserialization-verify",
  "rubric": {"evidence":"pass","reproducibility":"pass","fp_gauntlet":"pass","cvss":"pass","coverage":"pass","scope":"pass"},
  "false_positive_checks": ["java ser cookie; URLDNS gadget -> DNS callback token t1 from target egress; commons-collections present -> RCE feasible; no exec gadget run"],
  "scope_ok": true, "notes": "benign URLDNS only; RCE feasibility noted, not executed (approval pending)" }
```
- `accepted` → `status: verified` → reporting. `rejected`/`needs-evidence` → bounce + re-run.
