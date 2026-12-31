# Service Enumeration

> TIER-1 recon feeder. The INTERROGATION layer below host-discovery's port/banner detection: per
> non-web service host-discovery found, run the safe service-specific probe (SMB null-session, LDAP
> anonymous bind, SNMP public walk, NFS showmount, FTP-anon, SMTP VRFY/relay, DB version ping,
> Kerberos pre-auth user-enum). CONSUMES host-discovery's service inventory — does NOT re-scan ports.
> ACTIVE (read-only probing) → honors `_contract/roe-gate.md` (scope + rate limits). Emits NO findings
> → `review.md` only. CONDITIONAL — skips with an explicit N/A note on a pure-web target.

## Interview
- **STEPS:** ingest host-discovery's open-port/service inventory → for EACH non-HTTP(S) service, run its
  safe read-only interrogation → classify (exposed / auth-gated / directory / database / domain) →
  emit the service inventory + routed leads + the confirmed signals → review.
- **TOOLS:** `enum4linux-ng`/`smbclient -N`/`nxc smb` (SMB null session + share list), `ldapsearch -x`
  (anonymous bind), `snmpwalk -c public`/`onesixtyone` (SNMP), `showmount -e`/`nmap --script nfs-ls`
  (NFS), `nmap --script ftp-anon`/`curl ftp://` (FTP-anon), `smtp-user-enum`/`swaks` (SMTP VRFY/EXPN +
  open-relay self-test), `rpcinfo`/`nmap -sV` (rpcbind + version detail), `nmap --script ms-sql-info /
  mysql-info / <db>-info` + a bare version banner (DB services), `nmap --script krb5-enum-users`
  (Kerberos pre-auth user-enum). Tool-first — `_contract/tooling.md`. The launcher's toolchain producer
  records which resolve into `runtime/tooling.json`; on any fallback (`enum4linux-ng`→`smbclient`,
  `snmpwalk`→`onesixtyone`, `ldapsearch`→`nmap ldap-*`) write a one-line degradation note into `summary.md`.
- **GOAL:** Produce the deep non-web service inventory — per service: protocol, whether an unauthenticated
  probe revealed anything (shares/exports/naming-contexts/sysinfo/user-list/version), and the routed lead —
  so exposed-surface, credential-access, ad-initial-access, ldap-injection and nosql-injection know what to
  do WITHOUT re-discovering the services. Done = checklist `- [x]`, review passes.
- **OUTPUT:** `services.json`, `service_leads.json`, `source_provenance.json`, `summary.md`, `logs/`.
- **DATA / RAG:** inputs = `<engagement>/host-discovery/host_discovery.json` (open ports + non-HTTP service
  banners) + `scope.yaml`. `refs/` = `service_enum_refs.md`. Chains FROM `host-discovery`; chains TO
  `exposed-surface` (anon shares/exports/SNMP/FTP → leads), `credential-access` (auth-gated services →
  leads), `ad-initial-access` (Kerberos/LDAP/SMB on a domain → leads), `ldap-injection` (`tech:ldap`),
  `nosql-injection` (`tech:nosql`), and the **notebook** (service `recon_intel` + `service_leads.json`
  leads — aggregated by `scripts/notebook.py --plan`).
- **DECOMPOSITION:** n/a (recon feeder).

## Goal
Produce the in-scope non-web service inventory + the routed leads. DONE = `checklist.md` `- [x]` ·
`review.md` PASS. CONDITIONAL: if host-discovery surfaced ONLY HTTP(S) services, emit an empty
`services.json` + an explicit `skipped: no non-web service` note in `summary.md` and pass — do not
fabricate services.

## What do we want
- Per non-web service host-discovery found: the confirmed protocol + a safe read-only interrogation result
- Which services expose data UNAUTHENTICATED (SMB null-session shares, NFS exports, SNMP `public`, anon FTP,
  anon LDAP naming contexts) → `exposed-surface` leads
- Which services are an authentication surface (SSH, RDP, SMB-authed, MSSQL/MySQL/Postgres, FTP-authed) →
  `credential-access` leads (the DOOR, not the brute-force — credential-access owns the attempt)
- Whether an LDAP/Kerberos/SMB host is a **domain** (realm, naming contexts, domain SID) → `ad-initial-access`
  leads + `asset:idp-tenant` when it is an enterprise directory
- Database services (their type + version only) → `tech:nosql` (Mongo/CouchDB/Redis/Elasticsearch) or an
  `sqli-context` lead (MSSQL/MySQL/Postgres), plus an `endpoint:api` signal for an HTTP-API database (ES/Couch)

## Steps  (action · tool · output)
0. **Toolchain preflight** — read `runtime/tooling.json` (reproduce with `redstrike doctor --json`). For every
   `degraded` service-probe capability, use the fallback below AND write a one-line degradation note into
   `summary.md` so a thin/empty result is never read as a clean service.
1. **Ingest host-discovery's service inventory** — read `<engagement>/host-discovery/host_discovery.json`,
   select the ports whose banner is NON-HTTP(S) (the `fingerprint`/service field says SSH / SMB / LDAP / SNMP
   / FTP / SMTP / rpcbind / a DB / Kerberos, OR a port that answered `HTTP/0.9`/empty-body but emitted a
   non-HTTP banner). **A pure-web target has none → skip (see Goal).** · `jq host_discovery.json` · (seed)
1b. **Scope gate — before interrogating any service, confirm its host carries host-discovery's ownership
    evidence.** A service on a host that host-discovery recorded `out_of_scope` is reported, never probed.
    Re-use host-discovery's ownership determination; do not re-derive it. · synth · `services.json`
2. **SMB (139/445)** — null/guest session, share list, OS/domain/signing info. NO file writes, NO share
    download beyond a top-level listing. `enum4linux-ng -A` (fallback `smbclient -N -L //host` + `nxc smb host
    -u '' -p ''`). Record `domain`, `signing_required`, `shares[]` (name + anon-readable?), `os`. A domain SMB
    host → `ad-initial-access` lead; an anon-readable non-default share → `exposed-surface` lead; always a
    `credential-access` lead (authed SMB is a credential door). · `services.json`
3. **LDAP (389/636/3268)** — anonymous bind → root DSE + naming contexts + whether it is Active Directory
    (`defaultNamingContext`, `dnsHostName`, a `configurationNamingContext`). NO subtree dump — read the root DSE
    only. `ldapsearch -x -H ldap://host -s base` (fallback `nmap --script ldap-rootdse`). Emit `tech:ldap`; an
    AD directory also emits `asset:idp-tenant` + an `ad-initial-access` lead; a readable root DSE is also an
    `ldap-injection` lead. · `services.json`
4. **SNMP (161/udp)** — try the default communities (`public`, then `private` READ-ONLY) with a BOUNDED walk of
    the system subtree only (`1.3.6.1.2.1.1`) — NOT a full-tree walk. `snmpwalk -v2c -c public host
    1.3.6.1.2.1.1` (fallback `onesixtyone`). A responding community → `exposed-surface` lead (sysinfo /
    running-config exposure) + redact any credential-looking string to a fingerprint. · `services.json`
5. **NFS (2049 / rpcbind 111)** — `showmount -e host` for the export list only; do NOT mount. `rpcinfo -p host`
    for the RPC program map. A world-readable / `*`-exported share → `exposed-surface` lead. · `services.json`
6. **FTP (21)** — anonymous login + a top-level listing only; NO recursive download. `nmap --script ftp-anon`
    (fallback `curl -s ftp://host/`). Anon-writable or anon-readable content → `exposed-surface` lead; an
    authed FTP is a `credential-access` lead. · `services.json`
7. **SMTP (25/465/587)** — VRFY/EXPN user-enumeration probe (a handful of names, rate-capped) + an open-relay
    self-test that relays ONLY to a tester-owned mailbox (benign, one message). `smtp-user-enum`/`swaks`
    (fallback `nc` + manual VRFY). User-enum differential → `credential-access` + `ad-initial-access` lead; an
    accepted relay → `exposed-surface` lead; the email-header-injection variant routes to `email-injection`. ·
    `services.json`
8. **Database services** — version/ping ONLY, NO queries beyond the server banner, NO auth brute-force.
    MSSQL(1433)/MySQL(3306)/Postgres(5432): `nmap --script <db>-info` → an `sqli-context` + `credential-access`
    lead. Mongo(27017)/CouchDB(5984)/Redis(6379)/Elasticsearch(9200): a bare unauth version/ping → `tech:nosql`
    (+ `endpoint:api` for the HTTP-API ones) + a `credential-access` lead when auth is absent. · `services.json`
9. **Kerberos (88)** — pre-auth user-enumeration ONLY (a bounded candidate list, no AS-REP cracking here —
    that is `ad-initial-access`'s job). `nmap --script krb5-enum-users --script-args
    krb5-enum-users.realm='<realm>'`. A valid-user differential → `ad-initial-access` lead (AS-REP-roastable +
    password-spray candidates). · `services.json`
10. **SSH / RDP / other auth services (22 / 3389 / telnet / VNC / WinRM 5985-5986)** — banner + offered
    auth-methods ONLY, NO login attempt. `nmap -sV`/`nmap --script ssh-auth-methods,rdp-ntlm-info`. Each is a
    `credential-access` lead (the door); an `rdp-ntlm-info` / WinRM domain banner is also an `ad-initial-access`
    lead. · `services.json`
11. **Emit per-source execution-provenance** → `source_provenance.json` (schema
    `skills/_contract/recon_depth.schema.json`). Declare EACH service-probe that RAN — `{service, host, port,
    ran, tool, result, blocker?}` — so a probe that was blocked (filtered UDP, auth-required, tool missing) is
    an explicit blocker, never a silent clean. · synth · `source_provenance.json`
12. Consolidate the inventory + the routed leads + the confirmed signals · synth · `services.json` +
    `service_leads.json`
13. Emit summary · synth · `summary.md`
14. /REVIEW SKILL · `review.md`

> **The feeder ROUTES; it never DETONATES.** service-enum confirms a service and classifies it; the
> credential attempt (credential-access), the AD initial-access chain (ad-initial-access), the LDAP/NoSQL
> injection (ldap-injection / nosql-injection), and the exposed-data finding (exposed-surface) are the OWNING
> executors' work. Do not crack, brute-force, dump, mount, write, or inject here — that double-claims the
> finding and skips its reviewer. Hand a LEAD, not a finding.

## `services.json` shape
Stay tolerant — `host` + `port` + `service` are the only required fields; emit every other field you ACTUALLY
observed and omit (never guess) the rest.
```jsonc
{
  "engagement": "<id>", "generated_at": "<ISO-8601>",
  "skipped": false,                          // true + reason when the target is pure-web (no non-web service)
  "services": [
    { "host": "10.0.0.5", "port": 445, "service": "smb",   // REQUIRED three
      "probe": "null-session",               // what was tried
      "anon_access": true,                    // did the unauthenticated probe reveal anything?
      "detail": { "domain": "CORP", "signing_required": false, "shares": ["SYSVOL(ro)", "backups(ro)"] },
      "signals": ["asset:idp-tenant"],        // confirmed routing signals this service justifies
      "routes": ["ad-initial-access", "exposed-surface", "credential-access"], // the owning executors
      "blocker": null }                       // or a one-line reason the probe could not complete
  ]
}
```

## `service_leads.json` shape
One record per routed lead (the owning executor promotes it to a finding or kills it with a verdict):
```jsonc
{ "leads": [
  { "id": "SE-1", "route": "exposed-surface", "host": "10.0.0.5", "port": 445,
    "summary": "SMB null session lists non-default share 'backups' (read)", "status": "open" }
] }
```

## Tools
- `enum4linux-ng`/`smbclient`/`nxc` (SMB), `ldapsearch`/`nmap ldap-*` (LDAP), `snmpwalk`/`onesixtyone` (SNMP),
  `showmount`/`rpcinfo` (NFS/RPC), `nmap --script ftp-anon`/`curl` (FTP), `smtp-user-enum`/`swaks` (SMTP),
  `nmap --script <db>-info` (DB version), `nmap --script krb5-enum-users` (Kerberos), `nmap -sV` + auth-method
  scripts (SSH/RDP/WinRM)
- **Toolchain health:** `runtime/tooling.json` — `redstrike doctor --json`; on a fallback, note it in `summary.md`.
- **Tool-first rule + roster:** `_contract/tooling.md`
- **Fetch/probe ladder:** `_contract/anti-automation-ladder.md`

## Inputs
- `<engagement>/host-discovery/host_discovery.json` (open ports + non-HTTP service banners), `scope.yaml`
- `refs/service_enum_refs.md`

## Outputs
`services.json` · `service_leads.json` · `source_provenance.json` · `summary.md` · `logs/`

## Signals emitted  (fold these into the engagement `signals.json`)
Emit ONLY from CONFIRMED evidence (an actual anon-bind / version banner / share listing) — never from a bare
open port (host-discovery already emits `tech:*` from banners; service-enum upgrades them with proof and adds
the directory/datastore ones). Closed vocabulary — `_contract/signals.schema.json`:
- **`tech:ldap`** — an anonymous LDAP bind returned a root DSE / naming context.
- **`tech:nosql`** — an unauthenticated Mongo / CouchDB / Redis / Elasticsearch answered a version/ping.
- **`asset:idp-tenant`** — an LDAP/Kerberos/SMB host identified itself as an enterprise directory (Active
  Directory realm / domain SID).
- **`endpoint:api`** — a database with an HTTP API (Elasticsearch, CouchDB) is reachable.

## Phases
- **Phase 1 (generic):** ingest the service inventory + the unauthenticated probes (SMB/LDAP/SNMP/NFS/FTP).
- **Phase 2 (target-specific):** SMTP/DB/Kerberos/auth-service interrogation + lead routing + consolidation.

## Safety
**Read-only service interrogation ONLY.** In-scope hosts that carry host-discovery's ownership evidence only
(hard stop otherwise). Explicitly FORBIDDEN here (they belong to the owning executor + its reviewer): credential
brute-force/spray, mounting an NFS export, downloading a share/FTP tree, dumping an LDAP subtree or a full SNMP
tree, running a DB query beyond the version banner, AS-REP cracking, any login attempt, any write. SNMP/LDAP
reads are bounded to the system subtree / root DSE. The SMTP relay test relays ONE benign message to a
tester-owned mailbox only. **Rate-limit** every probe (respect `scope.yaml` `rate_limit_rps`); honor `no_dos`
(UDP/SNMP sweeps and user-enum are easy to overdo). Redact any credential-looking string to a fingerprint, never
store it. Audit-log every probe.

## Coverage — a host's services are not "enumerated" until:
For each in-scope host with a non-web service: (1) the service's unauthenticated probe actually RAN (not
assumed from the port number) or recorded an explicit blocker; (2) a domain SMB/LDAP/Kerberos host was checked
for its realm/naming-context (so `ad-initial-access` is routed, not skipped); (3) every confirmed service wrote
either a `signals[]` entry or a `routes[]` lead — an interrogated service that routes nowhere is a coverage gap,
not a result. A pure-web target is DONE with an explicit `skipped` note (Goal), never a fabricated service.
