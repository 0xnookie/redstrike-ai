# Host Discovery

> TIER-1 recon feeder. Maps the external attack surface — subdomains, live hosts, ports/services,
> host-level tech. ACTIVE (DNS + probing + optional port scan) → honors `_contract/roe-gate.md`
> (scope + rate limits). Emits NO findings → `review.md` only.

## Interview
- **STEPS:** ingest scope + OSINT subdomains → active subdomain enum → resolve → probe live hosts → port/service scan (scoped) → host tech fingerprint → consolidate → review.
- **TOOLS:** `subfinder`/`amass`/`fierce`/`dnsenum`, `dnsx`, `httpx`, `naabu`/`masscan`/`rustscan`/`nmap` (scoped), `httpx -td`. Tool-first — `_contract/tooling.md`. These are the **primaries**; the launcher's toolchain producer records which resolve into `runtime/tooling.json` — on any fallback (`subfinder`→`amass`, `dnsx`→`dig`, `httpx`→`curl`, `naabu`→`nmap`) write a one-line degradation note into `summary.md`.
- **GOAL:** Produce the live-host inventory — in-scope subdomains, which are live (http/https), open ports/services, and host-level tech — so content-discovery + js-analysis know where to look. Done = checklist `- [x]`, review passes.
- **OUTPUT:** `subdomains.txt`, `hosts.json`, `host_discovery.json`, `dangling_dns.json`, `summary.md`, `logs/`.
- **DATA / RAG:** inputs = `scope.yaml` (in-scope domains/cidrs) + `<engagement>/osint/osint.json` (passive subs). `refs/` = `host_discovery_refs.md`. Chains FROM `osint`; chains TO `content-discovery`, `js-analysis`, and the **notebook** (host/network `recon_intel`; `dangling_dns.json` → subdomain-takeover **leads** — aggregated by `scripts/notebook.py --plan`).
- **DECOMPOSITION:** n/a (recon feeder).

## Goal
Produce the in-scope live-host + service inventory. DONE = `checklist.md` `- [x]` · `review.md` PASS.

## What do we want
- In-scope subdomains (passive + active), resolved
- Which hosts are live (http/https), status, title, tech (httpx -td)
- Open ports/services (scoped, rate-limited)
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
3. Resolve + dedupe (CNAME/A/NS chains) · `dnsx -a -cname -ns -resp` (fallback `dig`/`host`) · `subdomains.txt` + resolved records
3b. **Dangling-DNS triage → emit `asset:dangling-dns`** · `scripts/dangling_dns.py` over the resolved
    CNAME/NS records (per-record: `{subdomain,record_type,target,target_resolves,is_wildcard}`) · `dangling_dns.json`
    — a CNAME to a known takeover-prone service (even if it resolves), a non-resolving CNAME/NS target, or a
    dangling NS is a CANDIDATE. When `emit` is true, add `asset:dangling-dns` to the recon signals the
    orchestrator feeds `coverage.py --plan` (so `subdomain-takeover` is ROUTED, not skipped) and hand the
    candidates to the `subdomain-takeover` executor as leads. No candidates ⇒ no signal (the class then
    skips with a real reason). DNS-level TRIAGE only — the executor does the HTTP-fingerprint + claimability.
4. Probe live hosts (status/title/tech) · `httpx -td -sc -title` (fallback `curl`) · `hosts.json`
4b. **Reachability triage (esp. a large wildcard) — classify, then focus.** A `*.domain` wildcard can be
    hundreds–thousands of CT names of which only a handful are an internet-facing *app*. Bucket each probed
    host: **reachable** (2xx/3xx real content), **external-denied** (a gateway/WAF 403 on a host that
    resolves — reachable but policy-blocked externally), **internal-only** (DNS/connect failure — not public).
    Hunt the **reachable** set; note external-denied/internal and move on. Do NOT deep-probe all N hosts
    (slow + raises the org's WAF/IP-rep across its estate) — triage by name (auth/account/app/API/admin/
    dev-tooling/test-staging) first, then probe the shortlist low-and-slow. A direct probe is the source of
    truth for reachability (`proxy.md` §8 — a proxy can mis-report an unreachable host as live).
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
`subdomains.txt` · `hosts.json` · `host_discovery.json` · `summary.md` · `logs/`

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
