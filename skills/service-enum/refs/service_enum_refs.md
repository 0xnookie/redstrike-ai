# Service Enumeration — reference

The interrogation layer below host-discovery. host-discovery answers *"what port is open and what banner does
it emit?"*; service-enum answers *"what does this service tell an UNAUTHENTICATED caller, and who should act on
it?"*. Every recipe here is read-only and bounded. The feeder routes a LEAD; the owning executor detonates.

## Precondition — a non-web service in the host-discovery inventory
service-enum runs only when `host-discovery/host_discovery.json` lists a service whose banner/fingerprint is not
HTTP(S): SSH, SMB, LDAP, SNMP, FTP, SMTP, rpcbind/NFS, a database wire protocol, Kerberos, RDP, WinRM, Telnet,
VNC. A pure-web target (only 80/443/8080/8443 answering HTTP) has none → the feeder emits `skipped` and passes.
Do not port-scan here; host-discovery owns discovery, service-enum owns interrogation.

## Safe confirmation primitives (what proves a service without detonating it)
| Service | Safe unauth primitive | NOT allowed here (routes to the owning executor) |
|---|---|---|
| SMB 139/445 | null/guest session; `-L` share list; domain + signing info | file write; share tree download; secretsdump; relay |
| LDAP 389/636/3268 | anonymous bind; root-DSE base read; naming contexts | subtree/`sub`-scope dump; a search filter injection (→ ldap-injection) |
| SNMP 161/udp | default community (`public`→`private` RO); system-subtree (`1.3.6.1.2.1.1`) walk | full-tree walk; `snmp-set`/write community; running-config pull |
| NFS 2049 / rpcbind 111 | `showmount -e`; `rpcinfo -p` | `mount`; reading exported files |
| FTP 21 | anonymous login; top-level `LIST` | recursive download; upload; a credential attempt |
| SMTP 25/465/587 | VRFY/EXPN (a few names); relay self-test to a tester mailbox (one msg) | bulk user-enum; relaying to a third party; header injection (→ email-injection) |
| MSSQL/MySQL/Postgres | `*-info` NSE / version banner | login brute-force; any query (→ sqli-* / credential-access) |
| Mongo/CouchDB/Redis/ES | unauth version/ping / `_cluster/health` GET | collection/key/index dump (→ nosql-injection / exposed-surface) |
| Kerberos 88 | `krb5-enum-users` pre-auth user-enum | AS-REP roast + crack (→ ad-initial-access) |
| SSH/RDP/WinRM/VNC/Telnet | banner + offered auth-methods | any login attempt (→ credential-access) |

## Domain-awareness (why this feeds ad-initial-access)
An SMB host that returns a NetBIOS/DNS domain, an LDAP host with a `defaultNamingContext` of `DC=corp,DC=local`,
or a Kerberos host answering for a realm is an **Active Directory** surface. Record the realm / domain SID /
naming context and route an `ad-initial-access` lead (unauthenticated AS-REP roasting, user-enum, and
password-spray candidates live there) and emit `asset:idp-tenant`. This is the one place a black-box external
probe can hand the AD chain a starting point WITHOUT a credential — do not sit on it.

## Routing map (lead → owning executor)
- anon SMB share / NFS export / anon FTP content / SNMP `public` sysinfo / anon-readable LDAP → **exposed-surface**
- any auth-gated service (SSH/RDP/WinRM/SMB-authed/DB/FTP-authed) → **credential-access** (the door; it owns the attempt)
- domain SMB/LDAP/Kerberos, user-enum differential → **ad-initial-access**
- anonymous LDAP root DSE readable → **ldap-injection** (+ `tech:ldap`)
- unauth Mongo/CouchDB/Redis/Elasticsearch → **nosql-injection** (+ `tech:nosql`; `endpoint:api` for the HTTP ones)
- MSSQL/MySQL/Postgres reachable → **sqli-context** lead (+ credential-access for the login door)
- SMTP open relay → **exposed-surface**; the app email-header variant → **email-injection**

## De-duplication
- host-discovery already emits `tech:ldap`/`tech:nosql` from a BANNER. service-enum does not re-emit a duplicate
  recon note — it UPGRADES the signal with confirmed evidence (anon bind returned a naming context; Mongo
  answered a version) and attaches the routed lead. One signal, better provenance.
- A database that is ALSO an HTTP app (an Elasticsearch/CouchDB web UI host-discovery probed as HTTP) is the
  same asset — reconcile by host:port, do not double-count.
- If content-discovery already surfaced a service's HTTP admin console, the credential door is still a
  service-enum lead, but note the overlap so credential-access does not test the same login twice.

## Provenance discipline
A UDP service (SNMP 161, sometimes NFS) that does not answer is AMBIGUOUS — filtered vs absent vs rate-dropped.
Record `ran:true, result:"no response", blocker:"udp-filtered-or-absent"` rather than a clean negative; a silent
"no SNMP" on a host that host-discovery saw answering 161 is a false green. Likewise a service that required
authentication to probe (an SMB host refusing the null session) is `blocker:"auth-required"` + a
credential-access lead, not an empty result.
