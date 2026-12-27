# Reverse Engineering — VERIFY (SEMANTIC gate)
# Inherits _contract/verify-base.md. SUBAGENT, fresh context. Precondition: review.md PASSED.

Run the 7 base checks + the reverse-engineering gauntlet. Confirmed = a code path recovered by RE (Ghidra/radare2
xref) AND driven to a benign effect on the authorized build — not a decompiled path that merely "looks" unsafe.
Re-run the benign proof.

## Reverse-engineering false-positive gauntlet (base check #3)
- [ ] **Exercised, not just decompiled.** The weakness was DRIVEN to a benign effect on the authorized build —
      the updater accepted an unsigned TEST artifact and a benign marker ran, a recovered key authenticated once,
      or an exposed IPC/pipe reached a benign marker — not a decompiled code path that "looks" skippable or unsafe.
      A disassembly/decompilation reading is a lead, not a demonstration.
- [ ] **Target defect, not an analysis artifact.** The behaviour is a real defect in the shipped binary — not a
      Ghidra mis-decompilation, a symbol/offset guess, a debug/assert-only path, or a packer/obfuscation artifact
      misread as logic.
- [ ] **Reachable from a real local input.** The sink is reachable from an attacker-controllable local input on the
      authorized build (an update channel, a named pipe / local socket, a config/arg, a file the app reads) — not a
      dead path, a dev-only entry, or one gated behind a credential the attacker does not have.
- [ ] **Benign + authorized + reverted.** No weaponization (a memory-corruption primitive is handed to
      `exploit-dev`); no DRM / license / anti-cheat circumvention and no redistribution of proprietary code; secrets
      stored only as redacted fingerprints; any state change on the host reverted.
- [ ] **Scope + approval.** In-scope binary/build; dynamic RE of a privileged updater/service was approval-gated.

## CVSS integrity
Rate from the demonstrated weakness + its local attack vector: a privileged-updater or helper-service local-privesc
(unsigned/downgrade update accepted, world-writable path, library search-order hijack) → High (AV:L, often PR:L→SYSTEM);
an insecure local IPC reaching a privileged action → High; a recovered hardcoded key/secret that authenticates →
High/Critical scaled to what it unlocks; a weak-local-crypto / info-disclosure-only reading → Medium. A memory-corruption
crash is rated honestly and its weaponization is `exploit-dev`'s job (potential ≠ proven).

Run `scripts/cvss.py "<CVSS vector>"` for any **Medium+** finding to compute the base score (do not hand-assert it); the gate recomputes and flags drift.

Run `scripts/evidence_score.py --file <skill>/findings.json --id <finding-id> --readback --impact` for **every** finding to compute the 0-100 evidence-sufficiency score + band, write it into the finding's `evidence_score` block, and apply the band as a hard FLOOR (score < 55 KILL / 55-74 DOWNGRADE / >= 75 PASS -- a KILL can never be `accepted`); the gate recomputes the score and flags drift.

## Verdict (write into each finding's review{} block)
```json
"review": { "verdict": "accepted|blocked|rejected|needs-evidence", "reviewer": "reverse-engineering-verify",
  "rubric": {"evidence":"pass","reproducibility":"pass","fp_gauntlet":"pass","cvss":"pass","coverage":"pass","scope":"pass"},
  "false_positive_checks": ["Ghidra xref: UpdateService.verifySignature() early-returns on a missing cert; DROVE it — served a benign unsigned TEST package to the authorized updater, it staged + ran a benign marker as the service account (local privesc); reverted; in-scope build; approved"],
  "scope_ok": true, "notes": "RE xref + benign dynamic proof on the authorized build; no weaponization/DRM-circumvention; secrets redacted; approved" }
```
- `accepted` → `status: verified` → reporting. `rejected`/`needs-evidence` → bounce + re-run. `blocked` = confirmed-real but environment-prevented → report with a caveat.
