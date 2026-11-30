---
name: redstrike-idp-okta
description: Run the Redstrike Okta IdP agent (executor) — confirm the Okta org (≥2 signals), enumerate its identity surface (unauthenticated endpoints · org2org & inbound-federation trust · SSO app assignment & sign-on/MFA policy · token/session handling), and confirm concrete misconfigs BENIGNLY (org exists + a misconfig signal on a test account, never a live account takeover), then gate and hand off to the idp-okta-verify reviewer agent. Consumes idp-context; part of the enterprise-identity family.
---

Run the Redstrike **idp-okta** executor (canonical spec: `skills/idp-okta/`). TIER-2 enterprise-identity EXECUTOR
(inherits `skills/_contract/idp-base.md`).

1. **Scope + untrusted data:** honor `skills/_contract/roe-gate.md` + `scope.yaml`. ACTIVE (sends probes) →
   scope-gate every request, honor `rate_limit_rps`/`no_dos`. **Benign confirmation only** — the org exists +
   a concrete misconfig signal. **No live account takeover**, no spraying/stuffing/MFA-fatigue against real
   users, no phishing, no completing an inbound-federation/org2org trust into a real session. Any
   account-touching probe uses an **authorized test account** and is lockout-safe. Riding a trust / phishing /
   ATO is `redstrike-exploit-generator` / `redstrike-social-engineering` (approval-gated). Redact secrets.
2. **Execute:** follow `skills/idp-okta/SKILL.md`; consume `skills/idp-context` output (`idp_context.json`);
   work `skills/idp-okta/checklist.md`; `refs/okta_surface.md` for the enumeration/confirmation recipe. Write
   outputs to `<engagement>/idp-okta/` — `tenant.json`, `surface.json`, `idp_map.json`, and `findings.json`
   for benignly-confirmed tenant-level misconfigs (schema-valid).
3. **Coverage:** copy your filled checklist into `<engagement>/idp-okta/checklist.md`.
4. **Mechanical gate:** `python skills/_contract/verify_completion.py --skill skills/idp-okta --out <engagement>/idp-okta` → fix + re-run until exit 0.
5. **Reviewer:** launch the `idp-okta-verify` subagent on `<engagement>/idp-okta`. Only `accepted` findings flow
   to reporting / `redstrike-exploit-generator`. De-dupe vs `oauth` (one app's OIDC flow), `jwt` (token crypto),
   `secrets` (leaked API token), `ad-*` (on-prem).
