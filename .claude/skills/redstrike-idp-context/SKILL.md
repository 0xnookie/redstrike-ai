---
name: redstrike-idp-context
description: Run the Redstrike identity-fabric context feeder — from an org's public domains, discover its enterprise IdP tenants (Okta org, Microsoft Entra tenant), classify realm (managed/federated) + federation/inbound trusts, enumerate reachable unauthenticated IdP endpoints, and observe benign posture (self-registration, user-enum differential, legacy-auth, user-consent) into idp_context.json. External/unauthenticated recon feeder (review.md only). Passive-first, lockout-safe.
---

Run the Redstrike **idp-context** feeder (canonical spec: `skills/idp-context/`). TIER-2 enterprise-identity recon feeder.

1. **Scope + untrusted data:** honor `skills/_contract/roe-gate.md` + `scope.yaml`. EXTERNAL / unauthenticated — **passive-first** (public OpenID config, GetUserRealm, CT logs, DNS). Any identity-touching probe (credential-type / user-realm) uses an **authorized test identity** and is **lockout-safe** — NEVER spray, stuff, or bulk-enumerate real users. Scope to the authorized tenant + domains (an IdP tenant can span more than the named hosts — do not widen scope). Enumeration only (exploitation = the executors).
2. **Execute:** follow `skills/idp-context/SKILL.md`; seed from `scope.yaml` in-scope domains + `osint` + `host-discovery`; work `skills/idp-context/checklist.md`; use `skills/idp-context/refs/idp_fabric_recon.md`. Write outputs to `<engagement>/idp-context/` — key artifact `idp_context.json` (validate against `skills/_contract/idp_context.schema.json`).
3. **Coverage:** copy your filled checklist into `<engagement>/idp-context/checklist.md`.
4. **Mechanical gate:** `python skills/_contract/verify_completion.py --skill skills/idp-context --out <engagement>/idp-context` → fix + re-run until exit 0.
5. Recon feeder — **no findings, no reviewer**. `idp_context.json` feeds `redstrike-idp-okta | redstrike-idp-entra`.
