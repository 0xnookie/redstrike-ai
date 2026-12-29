---
name: redstrike-esi-injection
description: Run the Redstrike ESI-injection hunt (executor) — an attacker-supplied Edge-Side-Includes tag actually PARSED by a surrogate/edge cache (Varnish/Akamai/Fastly/Squid), proven by a benign primitive (a resolved esi:vars, a stripped esi tag, or an esi:include OOB) and not mere reflection — then route the SSRF/XSS/cache/XXE detonation to its owning class, gate, and hand off to the esi-injection-verify reviewer agent.
---

Run the Redstrike **esi-injection** methodology (canonical spec: `skills/esi-injection/`).

1. **Scope + approval:** read `skills/_contract/roe-gate.md` + the engagement `scope.yaml`. ESI runs at the EDGE — keep every primitive benign, **scope ESI probes to a unique cache-buster you control** (never cache a processed fragment onto the real page), use the scope `oob.collaborator` for `esi:include`, and get **approval** before any include that reaches an internal target or any shared-cache impact.
2. **Execute:** follow `skills/esi-injection/SKILL.md`; consume `skills/host-discovery/` (CDN/cache fingerprint) + `skills/js-analysis/`; work `skills/esi-injection/checklist.md`; use `skills/esi-injection/refs/esi_techniques.md`. Write outputs to `<engagement>/esi-injection/` (incl. `cleanup.md`); purge / let short TTL expire. OWN the "surrogate parsed attacker ESI" proof; HAND the detonation (SSRF/XSS/cache/XXE) to its owning class and append it to the re-convergence inbox.
3. **Coverage:** copy your filled checklist into `<engagement>/esi-injection/checklist.md`.
4. **Mechanical gate:** `python skills/_contract/verify_completion.py --skill skills/esi-injection --out <engagement>/esi-injection` → fix + re-run until exit 0.
5. **Reviewer:** launch the `esi-injection-verify` subagent on `<engagement>/esi-injection`. Only `accepted` findings go to reporting.
