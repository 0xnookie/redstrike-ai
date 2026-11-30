---
name: redstrike-idp-entra
description: Run the Redstrike Microsoft Entra ID (M365) IdP agent (executor) — confirm the Entra tenant (≥2 signals), enumerate its identity surface (tenant/OpenID recon · unauthenticated user/membership enumeration · OAuth app-consent/illicit-grant surface · conditional-access gaps · legacy-auth), and confirm concrete misconfigs BENIGNLY (tenant exists + a misconfig signal on a test account, never a live account takeover / completed consent grant), then gate and hand off to the idp-entra-verify reviewer agent. Consumes idp-context; part of the enterprise-identity family.
---

Run the Redstrike **idp-entra** executor (canonical spec: `skills/idp-entra/`). TIER-2 enterprise-identity EXECUTOR
(inherits `skills/_contract/idp-base.md`).

1. **Scope + untrusted data:** honor `skills/_contract/roe-gate.md` + `scope.yaml`. ACTIVE (sends probes) →
   scope-gate every request, honor `rate_limit_rps`/`no_dos`. **Benign confirmation only** — the tenant exists
   + a concrete misconfig signal. **No live account takeover**, no spraying/stuffing/MFA-fatigue against real
   users, no phishing, no **completed** OAuth consent grant against a real tenant app, no bulk user
   enumeration (a differential on TEST identities only). Any account-touching probe uses an **authorized test
   account** and is lockout-safe. Completing a grant / device-code or consent phishing / riding legacy-auth /
   ATO is `redstrike-social-engineering` / `redstrike-exploit-generator` (approval-gated). Redact secrets.
2. **Execute:** follow `skills/idp-entra/SKILL.md`; consume `skills/idp-context` output (`idp_context.json`);
   work `skills/idp-entra/checklist.md`; `refs/entra_surface.md` for the enumeration/confirmation recipe. Write
   outputs to `<engagement>/idp-entra/` — `tenant.json`, `surface.json`, `idp_map.json`, and `findings.json`
   for benignly-confirmed tenant-level misconfigs (schema-valid).
3. **Coverage:** copy your filled checklist into `<engagement>/idp-entra/checklist.md`.
4. **Mechanical gate:** `python skills/_contract/verify_completion.py --skill skills/idp-entra --out <engagement>/idp-entra` → fix + re-run until exit 0.
5. **Reviewer:** launch the `idp-entra-verify` subagent on `<engagement>/idp-entra`. Only `accepted` findings flow
   to reporting / `redstrike-exploit-generator`. De-dupe vs `oauth` (one app's flow), `jwt` (token crypto),
   `secrets` (leaked tenant secret), `ad-*` (on-prem).
