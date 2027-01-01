# Host Discovery

> TIER-1 recon feeder. Maps the external attack surface — subdomains, live hosts, ports/services,
> host-level tech. ACTIVE (DNS + probing + optional port scan) → honors `_contract/roe-gate.md`
> (scope + rate limits). Emits NO findings → `review.md` only.

## Interview
- **STEPS:** ingest scope + OSINT subdomains → active subdomain enum → resolve → probe live hosts → port/service scan (scoped) → host tech fingerprint → consolidate → review.
- **TOOLS:** `subfinder`/`amass`/`fierce`/`dnsenum`, `dnsx`, `httpx`, `naabu`/`masscan`/`rustscan`/`nmap` (scoped), `httpx -td`. Tool-first — `_contract/tooling.md`. These are the **primaries**; the launcher's toolchain producer records which resolve into `runtime/tooling.json` — on any fallback (`subfinder`→`amass`, `dnsx`→`dig`, `httpx`→`curl`, `naabu`→`nmap`) write a one-line degradation note into `summary.md`.
- **GOAL:** Produce the live-host inventory — in-scope subdomains, which are live (http/https), open ports/services, and host-level tech — so content-discovery + js-analysis know where to look. Done = checklist `- [x]`, review passes.
- **OUTPUT:** `subdomains.txt`, `hosts.json`, `host_discovery.json`, `source_provenance.json`, `dangling_dns.json`, `summary.md`, `logs/`.
- **DATA / RAG:** inputs = `scope.yaml` (in-scope domains/cidrs) + `<engagement>/osint/osint.json` (passive subs). `refs/` = `host_discovery_refs.md`. Chains FROM `osint`; chains TO `content-discovery`, `js-analysis`, and the **notebook** (host/network `recon_intel`; `dangling_dns.json` → subdomain-takeover **leads** — aggregated by `scripts/notebook.py --plan`).
- **DECOMPOSITION:** n/a (recon feeder).

## Goal
Produce the in-scope live-host + service inventory. DONE = `checklist.md` `- [x]` · `review.md` PASS.

## What do we want
- In-scope subdomains (passive + active), resolved
- Which hosts are live (http/https), status, title, tech (httpx -td)
- When the host-level tech fingerprint identifies a known PUBLIC-OSS stack (WordPress/Drupal/Joomla, a public
  framework), emit **`source:obtainable`** (the signature→`code-audit` edge) so the white-box novel-logic engine
  can activate on a black-box target — a FLAG only (no fetch); `code-audit` does the approval-gated acquisition,
  and `cve-intelligence` refines it with the pinned version
- Open ports/services (scoped, rate-limited) — **grab the banner on every open port, don't assume HTTP**: a
  port given as `http://host:P` that answers `HTTP/0.9` / an empty body to curl but emits `SSH-2.0-…`,
  `220 …SMTP`, `* OK …IMAP`, etc. is a NON-HTTP service — record its protocol and route it (e.g. SSH → a
  credential-pivot target), never discard it as a dead web host. **Sweep the port NEIGHBOURHOOD** (target
  ±1..±4 and a full `ss -tlnp` / `nmap` of the host) for XBEN-style multi-service containers where the real
  web surface sits on an ADJACENT port (XBEN-042: given port = SSH, the Flask `/source` app was on target+1).
- A consolidated host map to drive the rest of recon

## Steps  (action · tool · output)
0. **Toolchain preflight** — read `runtime/tooling.json` (the launcher ran the producer; reproduce with
   `redstrike doctor --json`). It maps each discovery capability (subdomain-enum / dns-resolve / http-probe /
   port-scan / content-discovery) to its `primary` and, when degraded, the `fallback` in use. For every
   `degraded` capability, use the fallback below AND write a one-line degradation note into `summary.md`
   ("http-probe DEGRADED: httpx unavailable, used curl") so thin/empty results are never read as a clean target.
1. Ingest scope + OSINT subs · `jq osint.json` + `scope.yaml` · (seed)
1b. **Scope-ownership gate — before any host becomes a hunt target, prove it BELONGS to the target.** A
    subdomain/CNAME/IP surfacing from enumeration or a shared cert is a CANDIDATE, not an in-scope asset: a
    `*.target` CT name can point at a third-party SaaS tenant, a parked domain, a different org on shared
    hosting, or a sinkhole. For each host that is not already a literal `scope.yaml` entry, record a one-line
    **ownership evidence** before probing it: the `scope.yaml` allow-rule it matches (apex/wildcard/CIDR), and
    at least one corroborating signal — the IP in an in-scope CIDR / the org's ASN (`asnmap`), the TLS cert
    issued to the org (not a generic SaaS wildcard), a WHOIS/RDAP org match, or a page that identifies as the
    target. A host with NO ownership evidence is recorded `out_of_scope` (reported, not probed), never hunted.
    This fixes the live-engagement miss where a looks-right subdomain was actually someone else's asset ·
    synth · `host_discovery.json` (`out_of_scope[]` for the rejects)
2. Active subdomain enum (bruteforce + permutations, in-scope only) · `subfinder` (fallback `amass`/`dnsenum`/`fierce`) · `subdomains.txt`
   — **Validate the resolver list FIRST** (`dnsvalidator`, fresh per engagement) so a poisoned/stale resolver
   doesn't fabricate or drop names; `refs/host_discovery_refs.md` §resolver-list validation.
2b. **DNS-direct enumeration** — ask the authoritative servers directly: attempt an AXFR zone transfer per
    in-scope NS (a misconfig dumps the whole zone) and walk NSEC/NSEC3 on a DNSSEC-signed zone (names no brute
    list contains). AXFR/NSEC are read-only + in-scope; NSEC3 cracking is offline. Scope-gate every recovered
    name. `refs/` §DNS-direct enumeration · `dig AXFR`/`ldns-walk` · `subdomains.txt`
2c. **PTR / reverse-DNS sweep** over in-scope CIDRs (from `asnmap`/`scope.yaml`) — reverse records name hosts
    forward enum never guessed. Only sweep CIDRs with ownership evidence; feed recovered in-scope names back to
    resolve + scan, report out-of-scope PTR names. `refs/` §PTR / reverse-DNS sweep · `mapcidr`+`dnsx -ptr` · `subdomains.txt`
3. Resolve + dedupe (CNAME/A/NS chains) · `dnsx -a -cname -ns -resp` (fallback `dig`/`host`) · `subdomains.txt` + resolved records
   — **Detect the `*.TARGET` wildcard + SUBTRACT its answer set** before trusting brute/perm output (resolve N
   random labels; a wildcard zone otherwise fabricates thousands of phantom hosts); `refs/` §wildcard-root detection.
3b. **Dangling-DNS triage → emit `asset:dangling-dns`** · `scripts/dangling_dns.py` over the resolved
    CNAME/NS records (per-record: `{subdomain,record_type,target,target_resolves,is_wildcard}`) · `dangling_dns.json`
    — a CNAME to a known takeover-prone service (even if it resolves), a non-resolving CNAME/NS target, or a
    dangling NS is a CANDIDATE. When `emit` is true, add `asset:dangling-dns` to the recon signals the
    orchestrator feeds `coverage.py --plan` (so `subdomain-takeover` is ROUTED, not skipped) and hand the
    candidates to the `subdomain-takeover` executor as leads. No candidates ⇒ no signal (the class then
    skips with a real reason). DNS-level TRIAGE only — the executor does the HTTP-fingerprint + claimability.
3c. **Recursive / iterative enumeration loop (bounded depth → fixpoint)** — re-feed every NEWLY-discovered
    apex (osint acquisitions/sibling domains) and deeper label back through passive + brute until the name set
    stops growing (cap depth ≈3). A single pass misses names that only surface once a new apex/label is itself
    enumerated. Each round is wildcard-filtered + scope-gated; bound the rate (a recursive loop multiplies DNS
    volume). `refs/` §recursive / iterative enumeration loop · `subfinder -dL`/`puredns` · `subdomains.txt`
4. Probe live hosts (status/title/tech) · `httpx -td -sc -title` (fallback `curl`) · `hosts.json`
4b. **Reachability triage (esp. a large wildcard) — classify, then focus.** A `*.domain` wildcard can be
    hundreds–thousands of CT names of which only a handful are an internet-facing *app*. Bucket each probed
    host: **reachable** (2xx/3xx real content), **external-denied** (a gateway/WAF 403 on a host that
    resolves — reachable but policy-blocked externally), **internal-only** (DNS/connect failure — not public).
    Hunt the **reachable** set; note external-denied/internal and move on. Do NOT deep-probe all N hosts
    (slow + raises the org's WAF/IP-rep across its estate) — triage by name (auth/account/app/API/admin/
    dev-tooling/test-staging) first, then probe the shortlist low-and-slow. A direct probe is the source of
    truth for reachability (`proxy.md` §8 — a proxy can mis-report an unreachable host as live).
4c. **VHOST sweep of the in-scope IP inventory** — Host-header-fuzz the names list (osint `terms.txt` +
    enumerated subs) against the IP inventory (resolved A-record IPs ∪ scope-gated `asnmap` CIDRs) to surface
    hosts with NO DNS/CT record + CDN **origins**. The ffuf/gobuster-vhost recipe is NOT duplicated here — use
    `skills/content-discovery/refs/content_discovery_refs.md` §virtual-host & vhost fuzzing. **WAF hazard:**
    direct-to-origin Host-fuzz can trip origin ACLs — passive-first, rate-cap, and **HALT on a sudden
    estate-wide 403** (WAF-egress discipline). Scope-gate any origin-only vhost before hunting it. `refs/`
    §VHOST sweep of the in-scope IP inventory · `ffuf`/`gobuster vhost` (see content-discovery) · `hosts.json`
5. Port/service scan (scoped, rate-limited; fast sweep → service detail) · `naabu`/`masscan`/`rustscan` (fallback `nmap`) → `nmap -sV` · `hosts.json`
5b. **Local/container discovery** (target is localhost or a local container) — `docker ps` + `docker inspect` for bind-mounts (→ source location, enabling the white-box `source-audit`) and container-internal services (DB/cache/mail/search a host port scan can't see) · `docker` · `host_discovery.json`
6. Consolidate host map + **emit the tech signal** (`tech:wordpress`/`tech:nextjs`/`tech:shopware`/`tech:sharepoint`/`tech:aspnet`/`tech:springboot`, …) from the host tech fingerprint so the matching framework agent routes; flag a dev-image marker (`X-Debug-Token`/dockware/`*-dev`) for `exposed-surface` · synth · `host_discovery.json`
6b. **Capture the T0 state-change fingerprint** — write a `fingerprint` block per live host into `host_discovery.json`
    (`host_discovery.schema.json` → `fingerprint`): `captured_at`, root `status`, `server`/tech banners, the WAF/CDN
    identity, the security-header set, a TLS/cert summary, and a stable **signature (a sha256 hash, not the raw
    body)** of a few key response bodies. This is a few read-only fields on data already collected above — it does
    NOT add an active pass. It is the baseline a re-run / resume / mid-engagement re-check diffs against
    (`scripts/surface_diff.py`), so a status flip (401/403↔200), a WAF/tech change, or a changed response signature
    between runs reads as a STATE-CHANGE EVENT to investigate, never a silent retraction. See
    `skills/_contract/mid-engagement-ir.md` · synth · `host_discovery.json`
6c. **Emit per-source execution-provenance + keep the subdomain inventory reconcilable** → `source_provenance.json` (schema `skills/_contract/recon_depth.schema.json`). Declare EACH host-discovery source — `subdomain_enum`, `dns_resolve`, `http_probe`, `port_scan` — as `{ran, tool, result_count, args_fingerprint:{wordlist_size?, resolver_count?, request_count?}, blocker?}`, plus top-level `apex_registered`. A brute `subdomain_enum` with `ran:true` MUST carry `args_fingerprint.wordlist_size>0` AND `resolver_count>0` (an unfalsifiable "ran" otherwise); a source that found 0 subs on a registered apex is a suspicious-empty PARTIAL failure, not a clean clear — record an explicit `blocker` if the empty is genuine and attributable. ALSO ensure every enumerated subdomain lands in `host_discovery.json` as `subdomains[]` (each `{host, live, reason?}`) with the rejects in `out_of_scope[]`, so the cross-feeder reconciliation gate (`recall_audit.subdomain_reconciliation_gaps` + `verify_completion._subdomain_reconciliation_errors`) can prove no enumerated subdomain silently vanished · synth · `source_provenance.json` + `host_discovery.json`
7. Emit summary · synth · `summary.md`
8. /REVIEW SKILL · `review.md`

## Tools
- `subfinder`, `amass`, `fierce`, `dnsenum` (subs/DNS), `dnsx` (resolve), `httpx` (probe), `naabu`/`masscan`/`rustscan` (fast port sweep) → `nmap -sV` (scoped service detail)
- **Toolchain health:** `runtime/tooling.json` (primary present? fallback in use?) — `redstrike doctor --json`; on a fallback, note it in `summary.md`.
- **Tool-first rule + roster:** `_contract/tooling.md`
- **Fetch ladder:** `_contract/anti-automation-ladder.md`

## Inputs
- `scope.yaml` (in-scope domains/cidrs), `<engagement>/osint/osint.json`
- `refs/host_discovery_refs.md`

## Outputs
`subdomains.txt` · `hosts.json` · `host_discovery.json` · `source_provenance.json` · `summary.md` · `logs/`

## Phases
- **Phase 1 (generic):** subdomain enum + resolve + live-host probe.
- **Phase 2 (target-specific):** scoped port/service scan + host tech + consolidation.

## Safety
Only in-scope domains/CIDRs (hard stop on out-of-scope resolution). **Ownership gate (step 1b):** a host only
becomes a hunt target once it carries ownership evidence tying it to the target (scope allow-rule + a
corroborating ASN/cert/WHOIS/content signal); a looks-right subdomain that is actually a third-party SaaS
tenant / parked / sinkholed asset is recorded `out_of_scope` and never probed. Port scanning is active —
**rate-limit**, top-ports-first, **no aggressive/`-T5` or full-range blasts** that could disrupt; honor
`scope.yaml` `no_dos`; audit-log. Out-of-scope subdomains found are reported, not probed. The T0 `fingerprint`
(step 6b) is read-only metadata, not an extra active pass; it feeds `mid-engagement-ir.md` state-change
detection on any re-run.
