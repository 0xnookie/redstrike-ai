# Service Enumeration — checklist

## Ingest
- [ ] Read `host-discovery/host_discovery.json`; selected the NON-HTTP(S) services
- [ ] Pure-web target? → emit empty `services.json` with `skipped` + reason, DONE
- [ ] Each service's host carries host-discovery ownership evidence (out-of-scope hosts reported, not probed)

## Interrogate (read-only, per service present)
- [ ] SMB — null/guest session, share list, domain/signing (no writes, no share download)
- [ ] LDAP — anonymous bind → root DSE + naming contexts (no subtree dump)
- [ ] SNMP — default-community bounded system-subtree walk (no full-tree walk)
- [ ] NFS/RPC — `showmount -e` export list + `rpcinfo` (no mount)
- [ ] FTP — anonymous login + top-level listing (no recursive download)
- [ ] SMTP — VRFY/EXPN user-enum + relay self-test to a tester mailbox only
- [ ] Databases — version/ping only (no queries, no brute-force)
- [ ] Kerberos — pre-auth user-enum only (no AS-REP cracking)
- [ ] SSH/RDP/WinRM/other auth — banner + auth-methods only (no login attempt)

## Emit
- [ ] `services.json` — the deep inventory (per-service probe + anon_access + detail + signals + routes)
- [ ] `service_leads.json` — one routed lead per actionable service
- [ ] Confirmed signals folded into `signals.json` (`tech:ldap`/`tech:nosql`/`asset:idp-tenant`/`endpoint:api`)
- [ ] `source_provenance.json` — per-probe `{service, host, port, ran, tool, result, blocker?}`
- [ ] `summary.md` — inventory summary + any tool-degradation note
- [ ] `logs/` populated

## Gates
- [ ] No detonation here (no crack/brute/dump/mount/write/query/inject) — leads only
- [ ] Credential-looking strings redacted to fingerprints, never stored
- [ ] Every interrogated service routes somewhere (signal or lead) or records a blocker
- [ ] /REVIEW SKILL → any unchecked ⇒ re-run
