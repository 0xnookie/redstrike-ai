# Redstrike Skills

Each skill is a self-contained quad (`SKILL.md` · `checklist.md` · `review.md` · `verify.md`? · `refs/`).
The contract, the two review altitudes, and how to build a new skill live in
[`_contract/README.md`](_contract/README.md). Pattern-match new skills against `js-analysis`.

| Skill | Kind | Emits findings? | Gates | Chains from → to |
|---|---|---|---|---|
| [`js-analysis`](js-analysis/) | recon (gold standard; conditional — JS targets only) | no | `review.md` | host-discovery, content-discovery → xss-* |
| [`xss-context`](xss-context/) | recon feeder (shared) | no | `review.md` | js-analysis → xss-reflected/stored/dom/blind |
| [`xss-reflected`](xss-reflected/) | vuln variant (reflected) | yes | `review.md` + `verify.md` | js-analysis / xss-context → reporting |
| [`xss-stored`](xss-stored/) | vuln variant (stored) | yes | `review.md` + `verify.md` | xss-context → reporting |
| [`xss-dom`](xss-dom/) | vuln variant (dom) | yes | `review.md` + `verify.md` | xss-context / js-analysis → reporting |
| [`xss-blind`](xss-blind/) | vuln variant (blind/OOB) | yes | `review.md` + `verify.md` | xss-context / xss-stored → reporting |

**Atomic single agents** (✅ built — same quint; statuses in [`_contract/vuln-catalog.md`](_contract/vuln-catalog.md)): `csrf` · `cors` · `open-redirect` · `clickjacking` · `host-header` · `request-smuggling` · `cache-poisoning` · `subdomain-takeover` · `security-headers` · `secrets` · `exposed-surface` · `forbidden-bypass` · `business-logic` · `nosql-injection` · `ldap-injection` · `prototype-pollution` · `race-condition` · `parameter-pollution` · `email-injection` · `crlf-injection` · `websocket` · `grpc` · `crypto-attacks` · `tls-attacks` · `supply-chain` · `ci-cd-exploitation` *(CI/CD pipeline execution/identity surface — PPE / Actions-trigger injection / runner & OIDC→cloud trust / log-secret exfil / artifact-cache poisoning, benign in a lab fork)* · `waf-bypass` *(capability)*

**Vuln families** (✅ built — `<class>-context` feeder + variants): **SSRF** (inband/blind/cloud) · **SQLi** (inband/blind) · **access-control** (idor/privesc) · **injection** (ssti/command-injection/deserialization) · **XXE** (inband/blind) · **file/path** (path-traversal-lfi/upload-rce) · **auth** (auth-bypass/jwt/oauth) · **API** (bola-bfla/graphql)

**Framework exploitation** (✅ built): `framework-base` → `wordpress` · `nextjs` · `shopware` · `sharepoint` · `aspnet` · `springboot` · `edge-appliance` (internet-facing vCenter / enterprise-VPN CVE hunter; detection-first) — clone per stack; specializes `cve-intelligence`.

**Enterprise Identity / IdP** (✅ built): `idp-base` (shared executor contract) + `idp-context` feeder → `idp-okta` · `idp-entra` (external / cloud-tenant identity fabric — Okta org, Microsoft Entra; benign tenant+misconfig confirmation, no live account takeover).

**Beyond web** (✅ built — same quint each): **AI/LLM** (`llm-context` · `agent-recon` → `prompt-injection` / `sensitive-disclosure` / `ai-supply-chain` / `data-poisoning` / `llm-output-handling` / `excessive-agency`) · **Web3** (`web3-context` → six `sc-*`, Foundry-fork-proven) · **Active Directory** (`ad-context` → `ad-initial-access` / `ad-kerberos` / `ad-acl-abuse` / `ad-adcs` / `ad-lateral-movement`) · **post-ex** (`linux-privesc` / `windows-privesc` / `credential-access` / `persistence` / `container-escape` / `k8s-attacks` / `sccm-exploitation` / `cloud`) · **mobile/IoT/wireless** (`mobile` / `iot` / `wireless`) · **binary** (`fuzzing` / `exploit-dev`) · **social-engineering**.

**Tier-3 red team** (✅ built): missions `bug-bounty` · `ctf-solver` · `xss-hunter`; capabilities `cve-intelligence` · `exploit-generator` · `attack-chain-discovery` · `parameter-optimization` · `lab-reconstruct` *(white-box: local offline Docker replica bench from the cloned `source/` + lockfile; feeds exploit-dev / fuzz / code-audit — **never an oracle**)*. See [`_contract/agent-tiers.md`](_contract/agent-tiers.md).

**Reporting & docs** (✅ built): `reporting` aggregates every skill's *accepted* findings into the client report; `engagement-docs` writes the RoE + the formal report / attestation / retest suite.

> **127 skills total** — **97 findings-producing** (one `*-verify` reviewer each) + **30 review-only** (recon feeders, services, missions). The authoritative catalog is [`_contract/vuln-catalog.md`](_contract/vuln-catalog.md).

## Roadmap (same quad for each)
- **Recon feeders:** ✅ `osint` · `host-discovery` · `content-discovery` (custom wordlists) · `js-analysis` — all built
- **XSS family:** ✅ complete — `xss-context` + `xss-reflected` + `xss-stored` + `xss-dom` + `xss-blind`
- **Every vuln category = its own agent:** see [`_contract/vuln-catalog.md`](_contract/vuln-catalog.md) — compound classes (SQLi, SSRF, access-control, …) decompose into a `<class>-context` feeder + variant agents (the XSS pattern); atomic classes (CSRF, open-redirect, …) are a single agent.
- **Agent tiers (recon → vuln categories → mission/capability agents):** see [`_contract/agent-tiers.md`](_contract/agent-tiers.md) — the "red team" layer (Bug Bounty, CTF Solver, CVE Intelligence, Exploit Generator, Attack Chain Discovery, Parameter Optimization) that composes the lower tiers.
- **Lifecycle spine:** `scope-and-roe`, `enumeration`, `vuln-analysis`, `exploitation`*, `post-exploitation`*, `reporting`  (`*` = active, import `_contract/roe-gate.md` + approval gate)
- **Meta:** `orchestrator` (reads `checklist.md` state + gate verdicts to advance phases; routes targets to category feeders per `_contract/vuln-catalog.md`)

## Run the mechanical gate
```bash
python skills/_contract/verify_completion.py --skill skills/<name> --out engagements/<client>-<date>/<name>/
```
