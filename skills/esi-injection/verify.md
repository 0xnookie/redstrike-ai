# ESI Injection — VERIFY (SEMANTIC gate)
# Inherits _contract/verify-base.md. SUBAGENT, fresh context. Precondition: review.md PASSED.

Run the 7 base checks + the ESI gauntlet. Confirmed = an attacker-supplied ESI directive was ACTUALLY
PARSED by the surrogate/edge cache — proven by a benign primitive ONLY an ESI processor performs — and the
concrete impact is routed to its owning class, not double-claimed here. Literal reflection of `<esi:…>` as
text is NOT this bug.

## ESI-injection false-positive gauntlet (base check #3)
- [ ] **ESI was PARSED, not reflected.** Evidence shows at least one: (a) `<esi:vars>$(…)</esi:vars>`
      resolved to a surrogate-computed value the origin would not emit; (b) an `<esi:comment>`/`<esi:remove>`
      block (or `<esi:vars>` wrapper) was STRIPPED from the SERVED body while an equivalent inert control
      tag (`<b>`) survived in the same response; or (c) an attributable OOB callback FROM the surrogate
      egress fired for `<esi:include src="//<oob>/…">`. The `<esi:…>` payload echoed verbatim as literal
      text in the body ⇒ **reject** (that is at most reflected XSS → route to `xss-*`).
- [ ] **The surrogate is real + in path.** A `Surrogate-Control: content="ESI/1.0"` header, a CDN/`Via`
      fingerprint, or a `Surrogate-Capability` behaviour differential places an ESI-capable edge in front of
      the origin. The capability header ALONE (no parsed primitive) is a signal, not a confirmed finding.
- [ ] **Causal.** Removing/altering the ESI syntax (e.g. breaking `<esi:` to `<esiX:`) restores the normal
      response — the processing is attributable to the ESI directive, not to unrelated origin behaviour.
- [ ] **Impact is routed, not double-claimed.** The ESI finding OWNS the "surrogate parsed attacker ESI"
      proof; the detonation is handed to its owning class and appears in the re-convergence inbox —
      `esi:include`→internal/metadata ⇒ `ssrf-*`; `esi:vars`→httpOnly cookie read / HTML-into-page ⇒
      `xss-*`; a poisoned ESI-processed fragment served cross-user ⇒ `cache-poisoning`; `dca="xslt"`
      include ⇒ `xxe-*`/RCE note. Reject a finding that re-claims the downstream bug as its own severity
      without the parse proof.
- [ ] **Hygiene.** Primitives benign (nonce var / collaborator callback — no internal exfil, no live-service
      include); ESI probes scoped to a buster you control / short-TTL; OOB uses the scope collaborator;
      approval obtained for any include reaching an internal target or any shared-cache impact; recorded in
      `cleanup.md`.
- [ ] **In scope.**

## CVSS integrity
Severity scales with the ROUTED sink actually proven: a benign parse-only proof with no reachable sink is
Low/Info; a confirmed `esi:include` SSRF to internal/metadata, httpOnly-cookie theft, or persistent
cross-user cache impact scales to High/Critical via the owning class. Do not inflate the ESI finding beyond
the parse proof + the sink actually demonstrated.

Run `scripts/cvss.py "<CVSS vector>"` for any **Medium+** finding to compute the base score (do not hand-assert it); the gate recomputes and flags drift.

Run `scripts/evidence_score.py --file <skill>/findings.json --id <finding-id> --readback --impact` for **every** finding to compute the 0-100 evidence-sufficiency score + band, write it into the finding's `evidence_score` block, and apply the band as a hard FLOOR (score < 55 KILL / 55-74 DOWNGRADE / >= 75 PASS -- a KILL can never be `accepted`); the gate recomputes the score and flags drift.

## Verdict (write into each finding's review{} block)
```json
"review": { "verdict": "accepted|blocked|rejected|needs-evidence", "reviewer": "esi-injection-verify",
  "rubric": {"evidence":"pass","reproducibility":"pass","fp_gauntlet":"pass","cvss":"pass","coverage":"pass","scope":"pass"},
  "false_positive_checks": ["esi:vars $(HTTP_HOST) resolved to the edge host (origin echoed literal); <esiX:> control restored normal body; buster-scoped; esi:include SSRF routed to ssrf-blind"],
  "scope_ok": true, "notes": "probes limited to /?cb=rs7f3q; no fragment cached onto the real page" }
```
- `accepted` → `status: verified` → reporting. `rejected`/`needs-evidence` → bounce + re-run.
