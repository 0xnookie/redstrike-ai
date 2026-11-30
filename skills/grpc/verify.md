# gRPC Agent — VERIFY (SEMANTIC gate)
# Inherits _contract/verify-base.md. SUBAGENT, fresh context. Precondition: review.md PASSED.

Run the 7 base checks + the gRPC gauntlet on each `findings.json` entry (reflection/method disclosure,
metadata edge-trust bypass, authz/IDOR over RPC, transcoding-gateway auth-skip, missing-auth RPC, or cleartext).

## gRPC false-positive gauntlet (base check #3)
- [ ] **A REAL break is proven — not a bare reflection response.** A gRPC endpoint that merely answers
      reflection or completes a handshake is RECON. The finding exists only when a real break is shown
      benignly: (a) **reflection / method disclosure** of an **unintended/internal** service that is then
      **reached** (the method answers, not a bare service list); (b) **metadata edge-trust bypass** — a
      client-supplied metadata header the EDGE should have stripped (`x-forwarded-user` / `x-internal-*` / a
      forged identity / `authorization`) is TRUSTED by the backend, shown by an **authorization differential**
      (the same RPC authorized only when the header is present); (c) **authz / IDOR over RPC** — a before/after
      STATE differential (a second identity's object read/changed, a privileged method invoked without the
      role); (d) **transcoding-gateway auth-skip** — a gRPC method reached via REST/JSON transcoding that
      bypasses a gRPC auth interceptor; (e) **missing-auth** — an UNAUTHENTICATED stream executes a privileged
      RPC; (f) **`grpc://` cleartext** — sensitive data captured over a non-TLS channel. Reproducible (≥2).
- [ ] **The trust model is real, not assumed.** For a metadata bypass, the edge's responsibility to strip/set
      that header is evidenced (an architecture/behaviour signal), and the authorization differential is
      causal (removing the header restores the deny) — not an app that never honored the header at all.
- [ ] **No active exploitation / detonation here.** Confirmation is a benign READ RPC / authz differential /
      before-after state only. A field that **detonates downstream** is the owning class's finding — a field
      reaching SQL → `sqli-*`, an OS-command field → `command-injection`, a template field → `ssti`, a
      server-side fetch from an arg → `ssrf-*`, a deserialization sink → `deserialization`; this skill proves
      the RPC REACHES the sink / the trust-or-authz break, it does NOT double-claim the detonation.
      Exploitation belongs to `exploit-generator` (approval). Flag any weaponization / DoS (RPC-flood /
      reflection-storm).
- [ ] **De-duped + correctly routed.** TLS/cipher on the HTTP/2 channel → `tls-attacks`; bare token forgery
      (JWT in `authorization` metadata) → `jwt`/`oauth` (counts here only as the vehicle); a pure
      REST-object-authz transcoded endpoint with no gRPC-specific trust break → `bola-bfla`. This finding is
      the gRPC transport/trust break itself.
- [ ] **Benign + approved + in scope.** Driven against the tester's OWN identities, TEST accounts + benign
      markers, any test record reverted, no DoS, secrets redacted.

## CVSS integrity
Rate by the break demonstrated: a metadata edge-trust bypass granting privileged access / authz-IDOR over RPC
/ a transcoding-gateway auth-skip reaching a privileged method / a missing-auth privileged RPC → High
(Critical when it chains to ATO or mass data access — coordinate the downstream leg); reflection disclosure of
an unintended-and-reached internal service → Medium/High by what it exposes; `grpc://` cleartext of sensitive
data → Medium; a field reaching a sink is rated to the sink demonstrated and the detonation routes to its
owning class.

Run `scripts/cvss.py "<CVSS vector>"` for any **Medium+** finding to compute the base score (do not hand-assert it); the gate recomputes and flags drift.

Run `scripts/evidence_score.py --file <skill>/findings.json --id <finding-id> --readback --impact` for **every** finding to compute the 0-100 evidence-sufficiency score + band, write it into the finding's `evidence_score` block, and apply the band as a hard FLOOR (score < 55 KILL / 55-74 DOWNGRADE / >= 75 PASS -- a KILL can never be `accepted`); the gate recomputes the score and flags drift.

## Verdict (write into each finding's review{} block)
```json
"review": { "verdict": "accepted|blocked|rejected|needs-evidence", "reviewer": "grpc-verify",
  "rubric": {"evidence":"pass","reproducibility":"pass","fp_gauntlet":"pass","cvss":"pass","coverage":"pass","scope":"pass"},
  "false_positive_checks": ["AdminService.GetAllUsers reached only when x-forwarded-user:admin is added (edge strips it; backend trusts it) — authorization differential, benign READ, removing the header restores PERMISSION_DENIED; reproduced 3x; not a tls/jwt re-badge; no downstream detonation claimed here"],
  "scope_ok": true, "notes": "metadata edge-trust bypass; benign READ only; downstream field detonation would route to its owning class; exploitation deferred to exploit-generator" }
```
- `accepted` → `status: verified` → reporting / exploit-generator. `rejected`/`needs-evidence` → bounce.
