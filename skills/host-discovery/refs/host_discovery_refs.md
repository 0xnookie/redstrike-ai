# Host discovery tooling + method
# In-scope only. Active probing is rate-limited and non-disruptive.

## Subdomain enumeration
- Passive (from osint): `subfinder`, `amass enum -passive`, CT.
- Active (in-scope): `amass enum -active`, bruteforce (`puredns` + a resolvers list + a subdomain wordlist),
  permutations (`gotator`/`altdns` from osint terms).

## Resolve + probe
- `dnsx -resp -a -cname` to resolve + dedupe; drop out-of-scope.
- `httpx -td -title -sc -ip -cdn` → live hosts, status, title, tech, behind-CDN flag.

## Ports / services (scoped)
- `naabu -top-ports 100` first (fast, rate-limited), then `nmap -sV` on the open ports for service/version.
- Respect `scope.yaml` cidrs + `rate_limit_rps`; **never** full-range `-p-` blasts or `-T5` on prod.
- Behind a CDN/WAF → note it (scanning the CDN edge, not origin); don't hammer.

## Consolidate (host_discovery.json shape)
`{ hosts: [ {host, ip, live, ports:[{port,service,version}], tech:[...], title, cdn} ], out_of_scope:[...] }`
Feeds `content-discovery` (per live host) + `js-analysis`.

---
## Extended arsenal — subdomain enumeration (passive→active, scope-gated)

```
subfinder -d TARGET.com -all -silent -o passive.txt          # passive multi-source (keys in config)
assetfinder --subs-only TARGET.com >> passive.txt
amass enum -active -d TARGET.com -brute -o active.txt         # active enum + brute (in-scope only)
puredns bruteforce subs-wordlist.txt TARGET.com -r resolvers.txt -w brute.txt   # DNS brute via massdns
sort -u passive.txt active.txt brute.txt > subdomains.txt
```
- Keep passive (no target DNS) vs active (resolve/brute) separated in logs.
- `resolvers.txt` = validated trusted resolvers (refresh often) → avoids false positives / wildcard poisoning.

---
## Extended arsenal — permutation + mass resolution

```
gotator -sub subdomains.txt -perm terms.txt -depth 1 -numbers 3 > perms.txt
altdns -i subdomains.txt -o perms2.txt -w terms.txt ; ripgen -d subdomains.txt >> perms.txt
shuffledns -d TARGET.com -list perms.txt -r resolvers.txt -o perm-resolved.txt   # massdns-backed
puredns resolve perms.txt -r resolvers.txt --wildcard-tests 30 -w resolved.txt    # wildcard-safe
```
- Always wildcard-filter (`*.TARGET` catch-all) before trusting resolved perms.
- massdns is the engine under shuffledns/puredns — tune concurrency (`-s`) to the rate budget.

---
## Extended arsenal — ASN → CIDR expansion (scope-gated)

```
asnmap -d TARGET.com -silent          # domain → ASN → announced CIDRs
asnmap -a AS12345 -silent             # ASN → prefixes
amass intel -org "Target Inc"         # org name → ASNs
```
- Expand only CIDRs confirmed in `scope.yaml`; out-of-scope ranges are reported, never scanned.
- Reverse-DNS the in-scope ranges (`dnsx -ptr -l cidr-hosts.txt`) for more names; feed to the scan tiers.

---
## Extended arsenal — favicon-hash & TLS-SAN pivots

```
httpx -u https://HOST -favicon            # prints the mmh3 favicon hash
#   pivot the hash in Shodan (http.favicon.hash:) / FOFA (icon_hash=) → sibling hosts (query, don't scan).
httpx -l hosts.txt -tls-grab -json | jq -r '.tls.subject_an[]?' | sort -u   # cert SAN names not in DNS
```
New in-scope names found → re-feed the subdomain list.

---
## Extended arsenal — port/service scan tiers (rate-limited, non-disruptive)

```
# T1 triage — top ports, capped rate:
naabu -list hosts.txt -top-ports 100 -rate <pps> -o open-top.txt
# T2 breadth (if authorized) — full TCP, bounded:
naabu -list hosts.txt -p - -rate <pps> -o open-full.txt        # or: masscan --rate <pps> -p1-65535
# T3 depth — service/version on CONFIRMED-open ports only:
nmap -sV -sC -Pn -n -p <open-csv> -iL hosts.txt -oA nmap_svc   # no -T5, no blind -p-
# UDP (selective, slow) — named services only:
nmap -sU -sV --top-ports 20 -Pn -n -iL hosts.txt -oA nmap_udp
```
- Honor `rate_limit_rps` / `no_dos`; never run depth before triage; masscan for breadth, nmap for accuracy.
- Behind CDN/WAF → you scan the edge not origin — note it, don't hammer.

---
## Extended arsenal — tech / service fingerprinting

```
httpx -l live.txt -td -title -sc -server -cdn -tls-grab -json -o httpx.json   # tech/title/status/CDN/cert
whatweb -a 3 https://HOST                                   # plugin-based stack fingerprint
```
- Record per host: server, framework, language, CMS + version, WAF/CDN, cert SANs.
- Version strings feed `cve-intelligence`; no exploitation here (recon feeder).

---
## Extended arsenal — scope-ownership evidence (before a host is a hunt target)

A subdomain/CNAME/IP from enumeration or a shared cert is a CANDIDATE, not an in-scope asset. Before a host is
probed as a target, record a one-line **ownership evidence**: the `scope.yaml` allow-rule it matches, plus ≥1
corroborating signal. A host with none is `out_of_scope` (reported, not probed) — this is the control for the
recorded "hunted someone else's asset" miss.

| Ownership signal | How to get it (read-only) | Confirms |
|---|---|---|
| In-scope IP / CIDR / ASN | `dnsx -a` → IP; `asnmap -i <ip>` / `whois <ip>` → ASN+org | the host resolves into the org's announced space |
| Org-issued TLS cert | `httpx -tls-grab -json \| jq .tls.{issuer_org,subject_org,subject_cn}` | a cert for the org, NOT a generic `*.herokuapp.com`/SaaS wildcard |
| WHOIS/RDAP registrant | `whois <domain>` / RDAP | the apex is registered to the target org |
| Content identity | one benign GET → title/branding/`/humans.txt`/copyright | the page identifies as the target (not a parked/for-sale/SaaS-tenant page) |
| CNAME target | `dnsx -cname` | a `*.target` that CNAMEs to a 3rd-party SaaS tenant is THEIRS unless scope says otherwise |

- **Traps that fail the gate:** a `*.target.com` CT name pointing at a third-party SaaS tenant; a parked /
  for-sale / sinkholed domain; a different org co-hosted on shared hosting or a shared CDN IP; a staging host
  that belongs to a vendor. "The name contains the brand" is NOT ownership.
- Ownership evidence **attributes what is already in scope** — it is never a basis to WIDEN scope. An apex-scoped
  engagement cannot be stretched to a wildcard in-session (re-launch with the wildcard scope).

---
## Extended arsenal — NTLM Type-2 (CHALLENGE) topology & forest leak (read-only)

A web endpoint that offers Windows Integrated auth (`WWW-Authenticate: NTLM` or `Negotiate`) leaks internal AD
topology in the **NTLMSSP Type-2 CHALLENGE** it returns to a Type-1 NEGOTIATE — with no credentials sent. The
Target Info (AV_PAIR) block carries the NetBIOS + DNS **domain**, the **computer** name, the **DNS tree/forest**
name, and the server's **OS build**. Common surfaces: `/ews/`, `/rpc/`, `/mapi/`, `/oab/`, `/autodiscover/`,
`/owa/` (Exchange), `/adfs/ls/`, `/rdweb/`, SharePoint, and any IIS vhost with Windows auth.

```
# nmap — the fastest parse of the Type-2 fields:
nmap -p 443 --script http-ntlm-info --script-args http-ntlm-info.root=/ews/ HOST

# Manual: send a canned Type-1 NEGOTIATE token, read the base64 Type-2 CHALLENGE back, decode + parse:
curl -s -I https://HOST/ews/ -H 'Authorization: NTLM TlRMTVNTUAABAAAAB4IIAAAAAAAAAAAAAAAAAAAAAAA='
#   -> 401 with 'WWW-Authenticate: NTLM TlRMTVNTUAAC...'  (base64 -d the token after 'NTLM ' and parse AV_PAIRs)
```
Fields harvested (recon only — feeds host attribution + the AD-context feeder when internal/assumed-breach):
- **NetBIOS domain** + **NetBIOS computer** name (the short DOMAIN\\HOST),
- **DNS domain** + **DNS computer** FQDN,
- **DNS tree/forest** name (reveals a multi-domain forest / parent domain),
- the server **OS version/build** (Version field) → feeds `cve-intelligence`.
- Also note: an endpoint offering NTLM over HTTP(S) is a candidate auth-relay / password-spray surface — hand
  that to the AD classes, not here. This step is a benign, unauthenticated INFO leak only (no auth attempted).
