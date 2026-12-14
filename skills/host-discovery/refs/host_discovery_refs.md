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

---
## Extended arsenal — wildcard-root detection + answer-set subtraction (BEFORE trusting brute/perm output)

A `*.TARGET` wildcard DNS zone answers **every** label, so brute-force + permutation output can be thousands of
PHANTOM hosts that all resolve to the same wildcard address(es). Detect the wildcard and subtract its answer
set FIRST — a wildcard zone otherwise fabricates the host inventory. This deepens the bare `--wildcard-tests 30`
one-liner above into the full method.

```
# 1. Probe N random, certainly-nonexistent labels — if they resolve, the zone is a wildcard:
for i in $(seq 1 5); do
  r="zzz-$(head -c6 /dev/urandom | base64 | tr -dc a-z0-9)"          # random improbable label
  dnsx -silent -a -resp -d "$r.TARGET.com"
done | awk '{print $NF}' | tr -d '[]' | sort -u > wildcard_ips.txt    # capture the catch-all answer set
# 2. Let puredns/shuffledns do it wildcard-safe — RAISE the test count on a suspected wildcard zone:
puredns bruteforce subs-wordlist.txt TARGET.com -r resolvers.txt --wildcard-tests 100 --wildcard-batch 1000000 -w brute.txt
puredns resolve perms.txt -r resolvers.txt --wildcard-tests 100 -w resolved.txt
# 3. MANUAL subtraction fallback — drop any resolved name whose ONLY A-record is in the wildcard set:
dnsx -silent -a -resp -l candidates.txt | awk '{print $1, $NF}' | tr -d '[]' \
  | grep -vFf wildcard_ips.txt | awk '{print $1}' | sort -u > real_resolved.txt
```
- Wildcards can be multi-IP / per-label (CDN, round-robin) — capture the WHOLE answer set across the N probes,
  not one address. A name landing on a wildcard IP is kept ONLY if a non-wildcard signal corroborates it
  (distinct CNAME, an A-record outside the set, a live app with its own content/cert).
- Subtraction applies to **brute + permutation** output. CT / passive / NSEC-walked names are real zone data,
  not wildcard-fabricated — never subtract those. Never report a phantom wildcard host as a discovered asset.

---
## Extended arsenal — resolver-list validation + freshness (per engagement)

massdns/puredns/shuffledns are only as trustworthy as `resolvers.txt`. A poisoned / rate-limited / stale public
resolver fabricates or drops answers (phantom hosts, missed hosts, wildcard-poisoning). Build + validate a
TRUSTED resolver set at the START of each engagement — do not reuse a months-old list. This deepens the bare
"validated trusted resolvers (refresh often)" note above.

```
# Validate resolvers against a known-good baseline (keep only those that return the correct, non-hijacked
#   answer for a control name) — generate a fresh trusted list each engagement:
dnsvalidator -tL https://public-dns.info/nameservers.txt -threads 100 -o resolvers.txt
# (alt) validate your own candidate list:   dnsvalidator -t candidates.txt -o resolvers.txt
```
- Validate EACH engagement; drop resolvers that fail the baseline (NXDOMAIN-hijack, captive-portal, poisoned).
- **Two-tier for truth:** a large validated list for the brute sweep (throughput) → a small trusted subset to
  RE-RESOLVE the hits and confirm. A name that survives only on one flaky resolver is a candidate, not a host.
- massdns concurrency (`-s`) scales the target's DNS load — keep it inside the engagement rate budget.

---
## Extended arsenal — recursive / iterative enumeration loop (bounded depth, to a fixpoint)

A single enum pass misses names that only surface once a NEWLY-discovered apex or deeper label is itself
enumerated (`api.TARGET` → `v2.api.TARGET`; a discovered acquisition apex → its own subs). Re-feed discoveries
through passive + brute until the name set stops growing.

```
# loop: passive + per-apex brute each FRONTIER (newly-found) name, merge, dedupe, repeat until no-new (cap ~3):
cp subdomains.txt frontier.txt
for depth in 1 2 3; do
  subfinder -dL frontier.txt -all -silent > round.txt
  puredns bruteforce subs-wordlist.txt -d frontier.txt -r resolvers.txt --wildcard-tests 100 >> round.txt
  sort -u round.txt > round_all.txt
  comm -13 subdomains.txt round_all.txt > frontier.txt         # only the NEW names feed the next round
  [ -s frontier.txt ] || break                                 # fixpoint — stop when nothing new appears
  sort -u subdomains.txt frontier.txt -o subdomains.txt
done
```
- Bound depth (≈3) and rate — a recursive loop multiplies DNS volume. Each round is wildcard-filtered (above)
  and scope-gated (ownership evidence) before probing.
- Re-feed newly-found **apexes** (osint acquisitions/sibling domains) back through passive+brute too, not only
  deeper labels — the loop runs over both axes (breadth of apexes × depth of labels).

---
## Extended arsenal — DNS-direct enumeration (AXFR zone transfer + NSEC/NSEC3 walking)

Ask the authoritative servers directly: a misconfigured NS hands over the whole zone (AXFR); a DNSSEC-signed
zone leaks its names through the NSEC/NSEC3 chain. Both enumerate names no brute list contains.

```
# Per in-scope NS: attempt a full zone transfer (AXFR) — a misconfig dumps every record at once:
for ns in $(dnsx -silent -ns -d TARGET.com | awk '{print $NF}'); do
  dig AXFR TARGET.com @"$ns" +noall +answer                    # or: dnsrecon -d TARGET.com -t axfr
done
# DNSSEC NSEC walking — a signed zone with NSEC lets you walk the sorted name chain:
ldns-walk TARGET.com                                           # or: dnsrecon -d TARGET.com -t zonewalk
# NSEC3 (hashed) — collect the NSEC3 hashes, then crack OFFLINE to recover the labels:
nsec3map TARGET.com   # → hashcat the recovered NSEC3 hashes against a label wordlist, offline
```
- AXFR is read-only + in-scope (you query the org's own NS). NSEC walking is passive DNS reading; NSEC3
  cracking is OFFLINE (no extra target traffic). Scope-gate every recovered name before probing.
- An open AXFR is itself a reportable misconfig lead (hand to the relevant class) — here it is an enumeration
  source. One AXFR per NS is cheap; NSEC walking is sequential — keep it inside the rate budget.

---
## Extended arsenal — PTR / reverse-DNS sweep over in-scope CIDRs

Reverse records on the org's own IP space name hosts forward enumeration never guessed (appliance hostnames,
numbered hosts, internal-ish names). Sweep PTR across every in-scope CIDR (from `asnmap` / `scope.yaml`). This
promotes the bare `dnsx -ptr` mention in the ASN block to a first-class step.

```
# Expand in-scope CIDRs to hosts, then PTR-resolve each (scope-gated to CONFIRMED ranges only):
mapcidr -cidr 203.0.113.0/24 -silent | dnsx -silent -ptr -resp -o ptr_names.txt    # IP → PTR name
# (alt) dnsx -ptr -l cidr-hosts.txt   ·   prips 203.0.113.0/24 | dnsx -ptr
```
- Only sweep CIDRs that carry `scope.yaml` ownership evidence — a PTR naming the org is corroboration, never a
  licence to WIDEN scope. Feed recovered in-scope names back into resolve + the scan tiers; report out-of-scope
  PTR names, don't probe them. Rate-cap the sweep (one PTR per host) to the DNS budget.

---
## Extended arsenal — VHOST sweep of the in-scope IP inventory (names with NO DNS/CT record)

Hosts with **no** public DNS/CT record — and CDN-fronted **origins** — are invisible to subdomain enum but
answer to the right `Host:` header on an in-scope IP. Fuzz the names list (osint `terms.txt` + enumerated
subdomains) as the Host header against the IP inventory = resolved A-record IPs ∪ the ASN/CIDR expansion
(`asnmap`, above).

```
# Build the candidate IP set (resolved A-records ∪ scope-gated asnmap CIDRs), then Host-header fuzz each IP.
# The actual ffuf / gobuster-vhost recipe is NOT duplicated here — use the one in content-discovery:
#   skills/content-discovery/refs/content_discovery_refs.md  §virtual-host & vhost fuzzing
```
- **WAF / origin hazard:** hitting an origin IP DIRECTLY (bypassing the CDN) can trip origin ACLs / a WAF that
  only expects CDN traffic — a burst of direct-to-origin Host-fuzz is a classic estate-wide-403 trigger.
  Passive-first, rate-cap to `scope.yaml rate_limit_rps`, calibrate the default-vhost baseline, and **HALT +
  rotate/wait on a sudden estate-wide 403** (WAF-egress discipline).
- A vhost that answers only on a direct-origin IP (not via DNS) is a real result (hidden app / CDN origin) —
  scope-gate it (ownership evidence) before treating it as a hunt target.
