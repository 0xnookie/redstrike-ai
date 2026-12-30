---
name: redstrike-service-enum
description: Run the Redstrike service-enum recon feeder — the interrogation layer below host-discovery. Per non-web service host-discovery found (SMB/LDAP/SNMP/NFS/FTP/SMTP/DB/Kerberos/SSH/RDP), run the safe read-only probe (null session / anon bind / public walk / showmount / VRFY / version ping / pre-auth user-enum), into services.json + service_leads.json for exposed-surface + credential-access + ad-initial-access + ldap-injection + nosql-injection. Recon feeder (review.md only). CONDITIONAL — skips on a pure-web target. Read-only, scope-gated, rate-limited.
---

Run the Redstrike **service-enum** feeder (canonical spec: `skills/service-enum/`). TIER-1 recon — the
INTERROGATION layer below host-discovery's port/banner detection. It CONSUMES host-discovery's service
inventory; it does NOT re-scan ports.

1. **Scope:** honor `skills/_contract/roe-gate.md` + `scope.yaml`. Only hosts that carry host-discovery's
   ownership evidence; hard stop on out-of-scope. **Read-only interrogation ONLY** — no credential
   brute-force/spray, no mount, no share/FTP/subtree/full-SNMP dump, no DB query beyond the version banner, no
   AS-REP crack, no login attempt, no write. Rate-limit every probe; honor `no_dos` (UDP/SNMP/user-enum).
2. **Conditional:** if `<engagement>/host-discovery/host_discovery.json` lists ONLY HTTP(S) services, emit an
   empty `services.json` with `skipped:true` + a reason and PASS — do not fabricate services.
3. **Execute:** follow `skills/service-enum/SKILL.md`; consume `host-discovery/host_discovery.json` + `scope.yaml`;
   work `skills/service-enum/checklist.md`; use `skills/service-enum/refs/`. Write outputs to
   `<engagement>/service-enum/` — `services.json` (deep inventory) + `service_leads.json` (routed leads) +
   `source_provenance.json`. Fold confirmed signals (`tech:ldap`/`tech:nosql`/`asset:idp-tenant`/`endpoint:api`)
   into `signals.json`.
4. **Route, never detonate:** hand each actionable service as a LEAD to its owning executor
   (`exposed-surface`/`credential-access`/`ad-initial-access`/`ldap-injection`/`nosql-injection`). The
   credential attempt, the AD chain, the injection and the exposed-data finding are the owning executor's work
   (and its reviewer's) — not service-enum's.
5. **Coverage:** copy your filled checklist into `<engagement>/service-enum/checklist.md`.
6. **Mechanical gate:** `python skills/_contract/verify_completion.py --skill skills/service-enum --out <engagement>/service-enum` → fix + re-run until exit 0.
7. Recon feeder — **no findings, no reviewer**. Chains FROM `redstrike-host-discovery`; feeds the executors above.
