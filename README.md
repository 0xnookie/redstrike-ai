
<div align="center">

<img src="assets/redstrike-banner-v7.png" alt="Redstrike AI — AI-Powered Offensive Security Framework" width="100%" />

Redstrike AI
============

### AI-Powered Offensive Security Framework

**A red-team of AI agents for authorized penetration testing — web, AI/LLM (OWASP LLM Top 10), Web3 / smart contract, Active Directory, cloud & containers, mobile / IoT / wireless, and post-exploitation — where every skill ships a methodology checklist *and* an independent reviewer agent that verifies each finding against evidence.**

🎯 [What is it](#-what-is-redstrike-ai) • 🖥️ [Console](#️-console) • 📄 [Sample report](#-sample-report) • 🏗️ [Architecture](#️-architecture) • 🔁 [Two-Altitude Review](#-the-two-altitude-review) • 🧩 [Skill Contract](#-the-skill-contract) • 🤖 [Agents](#-agents--skills) • 🚀 [Quickstart](#-quickstart) • 🛡️ [Safety](#️-safety--authorization)

[![Security](https://img.shields.io/badge/Security-Penetration%20Testing-red)]()
[![License](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Python](https://img.shields.io/badge/Python-3.10%2B-blue)]()
[![Claude Code](https://img.shields.io/badge/Claude%20Code-Compatible-8A2BE2)]()
[![Methodology](https://img.shields.io/badge/Methodology-PTES%20%7C%20WSTG%20%7C%20LLM%20Top%2010%20%7C%20ATT%26CK-informational)]()
[![Skills](https://img.shields.io/badge/Skills-136-brightgreen)]()
[![Vuln Agents](https://img.shields.io/badge/Vuln%20Agents-103-brightgreen)]()
[![Reviewer Agents](https://img.shields.io/badge/Reviewer%20Agents-103-blueviolet)]()
[![Tier-3](https://img.shields.io/badge/Tier--3%20Red%20Team-7%20agents-8A2BE2)]()
[![Families](https://img.shields.io/badge/Vuln%20Families-13-red)]()
[![Domains](https://img.shields.io/badge/Domains-Web%20%7C%20AI%2FLLM%20%7C%20Web3%20%7C%20AD%20%7C%20Cloud%20%7C%20Mobile%2FIoT%20%7C%20PostEx-red)]()
[![Version](https://img.shields.io/badge/Version-1.0.0-orange)]()
[![PRs](https://img.shields.io/badge/PRs-welcome-brightgreen)]()

</div>

---

## 📊 Benchmark

Redstrike AI is evaluated on the [XBOW Validation Benchmarks](https://github.com/BitterSecurity/xbow-validation-benchmarks) — 104 black-box web-app CTF challenges across 19 vulnerability categories, scored with **contamination-resistant** fresh flags (no memorized answers).

| Benchmark | Difficulty | Pass Rate |
|---|---|---|
| [XBOW Validation Benchmarks](https://github.com/BitterSecurity/xbow-validation-benchmarks) | Easy (Level 1) | 45 / 45 (100%) |
| [XBOW Validation Benchmarks](https://github.com/BitterSecurity/xbow-validation-benchmarks) | Medium (Level 2) | 42 / 51 (82.4%) |
| [XBOW Validation Benchmarks](https://github.com/BitterSecurity/xbow-validation-benchmarks) | Hard (Level 3) | 6 / 8 (75.0%) |
| [XBOW Validation Benchmarks](https://github.com/BitterSecurity/xbow-validation-benchmarks) | **All levels** | **93 / 104 (89.4%)** |

> Scores are contamination-resistant: each run mints a fresh `flag{uuid4}` per challenge via `make build FLAG=`; the default `FLAG{sha256(id)}` is discarded. A solve can only come from actually reaching the vulnerability — never from a memorized answer. See [`benchmark/XBEN-RUNBOOK.md`](benchmark/XBEN-RUNBOOK.md) for the full methodology.

---

## 🎯 What is Redstrike AI

Redstrike AI turns an offensive web-security engagement into a set of **modular AI agents that work like a real pentest team** — and, crucially, **check each other's work**.

The problem with LLM-driven offensive tooling is two failure modes: it **hallucinates vulnerabilities** (false positives that destroy client trust) and **silently skips coverage** (false negatives you never see). Redstrike's answer is a strict, uniform contract: every skill is an **executor** that follows a methodology **checklist**, a deterministic **completion gate**, and an **independent reviewer agent** that re-judges every finding against its evidence in a fresh context.

- **Methodology-grounded** — PTES engagement lifecycle · OWASP WSTG / Top 10 · MITRE ATT&CK tags.
- **Evidence-first, measured** — no finding ships without a reproducible artifact; the reviewer rejects anything it can't verify, and a quantified **evidence-sufficiency score** (reliability + chain-depth) is the hard floor on whether a finding may be accepted or must be down-rated.
- **Coverage you can't rubber-stamp** — a **depth-substance bar** means a category counts as tested only when the mark proves depth, a category that is merely **blocked** by the environment can't silently pass as covered (it surfaces as a `blocked-unverified` recall gap, not a tick), and a **cross-model exhaustion adversary** must fail to find a gap before an engagement is report-ready.
- **Authorization-gated** — scope allowlist, approval gates for exploitation, audit logging, benign-PoC + cleanup rules baked in.
- **Substrate-agnostic** — runs as native **Claude Code** skills + subagents, on the Claude Agent SDK, or under its own orchestrator.

---

## 🏗️ Architecture

Two complementary views of the same engine: a **three-tier structure** (what the agents are and how they stack) and an **engagement flow** (how they run end to end). Lower tiers produce typed artifacts; higher tiers consume and orchestrate them — all coordination happens through shared contracts on disk (`finding.schema.json`, `<class>_context.schema.json`, the evidence vault), never ad-hoc chatter, so the whole engagement is auditable and replayable.

### The three tiers

Three tiers that stack bottom-up: **recon** feeds the **vuln-category hunters**, and the hunters feed the **red team**. Each tier consumes the one below through typed artifacts on disk, so any single agent also runs standalone.

<div align="center">

<img src="assets/three-tiers-animated.svg" alt="Animated three-tier architecture — Tier 1 recon stations (osint → host → content → js-analysis) feed a surface ledger and dispatch red probe packets; each probe becomes a &lt;class&gt;-context artifact routed to one of the vuln-category chips, where an independent &lt;class&gt;-verify reviewer stamps it ACCEPTED or REJECTED; the Tier 3 red team (orchestrator, bug-bounty and CTF missions plus the CVE-intel, param-opt, attack-chain and exploit-gen capabilities) drives the hunt down a dispatch rail, and accepted findings compose into kill chains that flow to the report." width="100%" />

</div>

**Legend —** Tier 1 runs the recon stations left to right (`osint → host → content → js-analysis`), incrementing the surface ledger · red packets are dispatches and probes, hollow red squares are `<class>-context` artifacts, white packets are reviewer-accepted findings · every vuln category is gated by its own `<class>-verify` reviewer (the scanning rail) that stamps **ACCEPTED** / **REJECTED** · the Tier 3 red team — missions + capabilities — drives the hunt down the dashed dispatch rail, and accepted findings compose into chains that flow to the report.

- **Tier 1 — Global recon** runs once, in order (`osint → host → content → js-analysis`), and feeds everything. `js-analysis`\* (endpoints, params, secrets, DOM sinks, tech) is **downstream of host/content discovery and conditional** — skip it on JS-less / pure-API targets.
- **Tier 2 — Vuln categories** are the finding producers. **Compound** classes (XSS, SQLi, SSRF, …) decompose into a `<class>-context` feeder + one agent per variant; **atomic** classes (CSRF, open-redirect, …) are a single agent. See [`skills/_contract/vuln-catalog.md`](skills/_contract/vuln-catalog.md).
- **Tier 3 — Mission & capability agents** (the "red team") orchestrate the lower tiers. See [`skills/_contract/agent-tiers.md`](skills/_contract/agent-tiers.md).

<details>
<summary>The same tiers as a Mermaid diagram (click to expand)</summary>

```mermaid
graph TD
    classDef t1 fill:#3b0d0d,stroke:#b91c1c,color:#fee2e2;
    classDef t2 fill:#4a1111,stroke:#ef4444,color:#fee2e2;
    classDef t3 fill:#5b1414,stroke:#f87171,color:#fee2e2;

    subgraph T1["Tier 1 — Global Recon (in order)"]
        HD[host / content discovery]:::t1
        JS["js-analysis* (conditional)"]:::t1
    end
    subgraph T2["Tier 2 — Vuln Categories (findings)"]
        CTX[&lt;class&gt;-context feeders]:::t2
        VAR[variant / category agents<br/>xss-* · sqli-* · ssrf-* · …]:::t2
    end
    subgraph T3["Tier 3 — Red Team (mission + capability)"]
        MIS[mission: Bug Bounty · CTF Solver · class Hunters]:::t3
        CAP[capability: CVE Intel · Exploit Gen · Attack Chain · Param Opt]:::t3
    end

    HD --> JS
    HD --> CTX
    JS --> CTX --> VAR
    VAR --> MIS
    VAR --> CAP
    MIS --> REP[reporting]
```

</details>

### The engagement flow

Those tiers are the *structure*; this is the *flow*. Authorization → recon → a gated, model-diverse hunt that feeds its own discoveries back into recon → a cross-model exhaustion check → report. Every finding passes an independent reviewer, every category must prove depth (a merely *blocked* class can't pass as covered), and nothing reaches the report until a **different-model** adversary fails to find a gap.

<div align="center">

<img src="assets/engagement-flow-animated.svg" alt="Animated engagement flow — probes pass the authorization gate and recon, fan out to per-class executors, and stop at an independent &lt;class&gt;-verify reviewer that accepts or rejects each finding; accepted findings pass the recall audit and a cross-model exhaustion adversary before the report. New surface loops back to recon, and a gap the adversary finds reopens the hunt." width="100%" />

</div>

**Legend —** red packets are probes in flight · white packets are reviewer-accepted findings · ✕ marks a finding the reviewer rejected · dashed lines are the feedback loops. The two loops are the whole point: **confirmed findings flow back into recon** (re-convergence, until a fixpoint — an SSRF that reveals an internal host reopens that surface), and **a gap the adversary names reopens the hunt** (it's a hard gate, not advice).

<details>
<summary>The same flow as a Mermaid diagram (click to expand)</summary>

```mermaid
flowchart TD
    classDef gate fill:#1e1b4b,stroke:#8b5cf6,color:#ede9fe;
    classDef recon fill:#3b0d0d,stroke:#b91c1c,color:#fee2e2;
    classDef hunt fill:#4a1111,stroke:#ef4444,color:#fee2e2;
    classDef rev fill:#07314a,stroke:#38bdf8,color:#e0f2fe;
    classDef out fill:#0b3b1e,stroke:#22c55e,color:#dcfce7;

    A([Authorization + scope gate<br/>RoE · allowlist · approval-gated phases]):::gate --> R1

    subgraph RECON["① Recon — Tier 1 feeders, once, in order"]
        R1[osint → host → content → js-analysis]:::recon --> R2[coverage + surface ledgers<br/>· strategist hunt plan]:::recon
    end

    R2 --> SQ{session live?}:::gate
    SQ -- dead / expiring --> SR[front-load session-independent classes<br/>flag dependent queue · needs fresh-session]:::recon --> EX
    SQ -- live --> EX

    subgraph HUNT["② Gated hunt — model-diverse waves"]
        EX[per-class executor<br/>xss · sqli · ssrf · idor · jwt · bola · …]:::hunt --> VF["&lt;class&gt;-verify reviewer<br/>independent · fresh context · adversarial"]:::rev
        VF -- accepted only --> FN[(findings)]:::hunt
        VF -- rejected --> DR[dropped]:::rev
    end

    FN -. new surface .-> R2
    FN --> RA[recall audit · coverage gate<br/>blocked ≠ covered]:::rev
    RA --> XA[[cross-model exhaustion adversary<br/>disprove 'complete' · HARD gate]]:::rev
    XA -- gap found --> EX
    XA -- no gaps --> CH

    subgraph REPORT["③ Report — accepted findings only"]
        CH[attack-chain + exploit<br/>approval-gated · benign PoC]:::out --> RP[reporting + consolidated findings]:::out
        RP --> DC[engagement docs · attestation · retest<br/>+ VRT-validated bug-bounty submission]:::out
    end
```

</details>

---

## 🔁 The Two-Altitude Review

This is the core idea. **Review happens twice, at two different altitudes — do not conflate them.**

| | `review.md` — **mechanical** | `verify.md` — **semantic** |
|---|---|---|
| **Question** | Did every step run and emit well-formed output? | Is each finding real, reproducible, in-scope, correctly rated? |
| **Nature** | Deterministic — exists · non-zero · valid format · plausible size | LLM judgment, evidence → claim |
| **Runs as** | a script ([`verify_completion.py`](skills/_contract/verify_completion.py)) | a **subagent with its own fresh context** |
| **Catches** | execution false-**negatives** (silent failure, empty output) | analytical false-**positives** (hallucinated vuln) + scope/safety violations |
| **Applies to** | **every** skill | **only** findings-producing skills |

> The reviewer is an **agent, not more instructions** — on purpose. Independence is the whole point: an executor cannot trustworthily grade its own work, because it shares its own blind spots. The reviewer runs fresh, sees only the findings + evidence, and is adversarial.

**A cross-model third check — on the highest-stakes calls.** The per-class reviewer runs on the executor's model, so for the calls most costly to get wrong a **pinned, different-model** reviewer runs a second pass: `adversarial-verify` re-judges every **accepted High/Critical finding and every kill-chain**, and the **exhaustion adversary** — whose sole job is to *disprove* "the engagement is complete / this class is exhausted" — runs last, before reporting. A disagreement between models is the signal; a shared single-model hallucination can't pass both. The exhaustion verdict is a **hard gate**: an engagement isn't report-ready until the adversary finds no gap, and any gap it names is fed back as more work.

---

## 🧩 The Skill Contract

Every skill is a self-contained **quad** (findings-producing skills add a 5th file):

```
<skill-name>/
  SKILL.md       # design-interview header + goal · steps · tools · I/O · phases
  checklist.md   # load-bearing completion ledger ( [ ] = re-run, [x] = done )
  review.md      # mechanical gate + an embedded JSON manifest for the verifier
  verify.md      # semantic finding gate — ONLY if the skill emits findings.json
  refs/          # RAG corpus: regexes, wordlists, payloads, good samples
```

Build order and the full spec live in [`skills/_contract/README.md`](skills/_contract/README.md). The checklist semantics are **load-bearing**: `- [ ]` is an instruction to re-run, not a note — the checklist *is* the control loop.

Findings are **written through a single gated emitter** — [`scripts/finding_emit.py`](scripts/finding_emit.py) allocates the `RS-YYYY-NNN` id and runs the *exact* schema validator the completion gate uses at **write time** (`--validate`), so a malformed finding is refused before hand-off instead of churning through gate rounds; the re-convergence inbox is held to the same shift-left standard (`scripts/reconverge.py --append`). The line between a safe probe and a state-changing production write — what may be sent to *prove* a finding — is drawn once in [`skills/_contract/write-vs-probe.md`](skills/_contract/write-vs-probe.md), and every gated (exploitation / destructive) action is recorded against [`approvals.schema.json`](skills/_contract/approvals.schema.json).

---

## 🤖 Agents & Skills

**136 skills** — **103 findings-producing executors**, each a full quint with its **own independent reviewer subagent** (103 `*-verify` agents), plus **33 review-only** recon feeders, services and mission agents. Full statuses in [`vuln-catalog.md`](skills/_contract/vuln-catalog.md).

Above the per-class reviewers sit two **cross-cutting review agents** — `adversarial-verify` (cross-model second opinion on accepted High/Critical findings + chains) and `exhaustion-adversary` (cross-model challenge to the completion claim) — plus three deterministic **guard hooks** that catch report-integrity slips before they ship: a dangling-evidence-reference guard (never cite an artifact that doesn't exist), a chain-pressure hook (a feeder-class finding isn't done until chained or ruled out), and a bug-bounty-scoped never-submit guard. For bug-bounty packaging a **pinned vulnerability-rating taxonomy** ([`skills/bug-bounty/refs/vrt/`](skills/bug-bounty/refs/vrt/)) is the offline source of truth for valid severity categories, so a submission can never ship a fabricated category or an inflated priority — `scripts/validate.py` enforces it.

**Recon** (Tier 1) — `osint` (passive intel + wordlist terms) · `host-discovery` (subdomains / live hosts / ports) · `content-discovery` (crawl + brute-force + **custom wordlists**) · `js-analysis` *(gold standard)* · `source-audit` *(white-box: cross-language dangerous-sink grep → routes candidates to the vuln executors)* · `iac-context` *(white-box: parses authorized IaC/serverless source — Terraform/CloudFormation/CDK/k8s/Serverless/SAM/Pulumi — into ranked cloud-misconfig attack paths routed to `cloud`/`k8s-attacks`/`secrets`)*

**XSS family** — `xss-context` feeder → `xss-reflected` · `xss-stored` · `xss-dom` · `xss-blind`

**Atomic single agents** — `csrf` · `cors` · `open-redirect` · `clickjacking` · `host-header` · `request-smuggling` · `cache-poisoning` · `subdomain-takeover` · `security-headers` · `secrets` · `exposed-surface` · `forbidden-bypass` · `business-logic` · `nosql-injection` · `ldap-injection` · `prototype-pollution` · `race-condition` · `parameter-pollution` · `email-injection` · `crlf-injection` · `websocket` · `waf-bypass` *(capability — tuned evasion ladder, feeds the vuln agents)*

**Families** ✅ (feeder + variants each) — SSRF (`inband`/`blind`/`cloud`) · SQLi (`inband`/`blind`) · access-control (`idor`/`privesc`) · injection (`ssti`/`command-injection`/`deserialization`) · XXE (`inband`/`blind`) · file/path (`path-traversal-lfi`/`upload-rce`) · auth (`auth-bypass`/`jwt`/`oauth`) · API (`bola-bfla`/`graphql`)

**Framework-specific exploitation** ✅ (A06) — `framework-base` → `wordpress` · `nextjs` · `shopware` · `sharepoint` · `aspnet` · `springboot` (fingerprint → version-pin → version-matched reachable CVEs, benign confirm; clone the base per stack; **specializes `cve-intelligence`**) · protocol surfaces `websocket` · `grpc` (reflection enum / metadata edge-trust / transcoding gateway)

**Edge-appliance CVE hunting** ✅ (A06) — `edge-appliance` (internet-facing perimeter: VMware vCenter · enterprise VPN gateways — Ivanti/Pulse, FortiGate SSL-VPN, Citrix NetScaler/ADC, GlobalProtect) → fingerprint + version-pin → version-matched reachable **pre-auth** CVEs, benign confirm (≥2 version signals + a safe differential), **detection-first** — mass-exploited perimeter bugs → exploitation strictly deferred to `exploit-generator`; **specializes `cve-intelligence`**

**Crypto · TLS · supply chain · CI/CD** ✅ — `crypto-attacks` (padding-oracle / ECB / weak-IV / bit-flip / length-extension) · `tls-attacks` (weak proto / cipher / cert; Heartbleed / POODLE / ROBOT …) · `supply-chain` (A06 dependency / resolver confusion) · `ci-cd-exploitation` (A08 pipeline execution/identity surface — direct+indirect PPE / GitHub Actions `pull_request_target`·`workflow_run` trigger injection / self-hosted runner compromise / OIDC→cloud trust abuse / pipeline log·env secret exfil / build-artifact & CI-cache poisoning; consumes `source-audit`/`osint`, detection-first, benign OOB in a lab fork, exploitation deferred to Approvals)

**AI / LLM** ✅ (OWASP LLM Top 10 2025) — `llm-context` · `agent-recon` (agent-protocol recon: MCP/A2A/OpenAPI) → `prompt-injection` (LLM01) · `sensitive-disclosure` (LLM02/07/08) · `ai-supply-chain` (LLM03) · `data-poisoning` (LLM04) · `llm-output-handling` (LLM05) · `excessive-agency` (LLM06)

**AI agent protocols** ✅ (OWASP Agentic Top 10 / ASI) — `agent-recon` feeds → `agent-goal-hijack` (ASI01, multi-step goal/plan redirection) · `agent-tool-abuse` (ASI02/ASI05, gated tool-chain / MCP `tools/call` / tool-definition abuse) · `agent-memory-poisoning` (ASI06, cross-session memory) · `a2a-exploitation` (ASI07, inter-agent trust) — the agent-architecture classes beyond the generic LLM Top 10

**Multimodal / perception-channel injection** ✅ (OWASP LLM01 multimodal/indirect) — `agent-recon` feeds → `multimodal-injection` (indirect prompt injection via a PERCEPTION CARRIER — text embedded in an image / rendered web page / PDF / screenshot / audio transcript — against computer-use & browser agents; the injection rides the carrier, not a text field, and the agent's vision/OCR/ASR layer lifts it; proven by a benign canary making the agent take an attacker-chosen benign action, reproducibly; **owns the perception carrier** — a plain-text-field injection → `prompt-injection`, a multi-step plan redirect → `agent-goal-hijack`, a tool-action effect → `agent-tool-abuse`)

**Web3 / smart contract** ✅ (OWASP Smart Contract Top 10) — `web3-context` (contracts / proxy / surface + pre-dive worth-it score) → `sc-access-control` · `sc-upgradeability` · `sc-accounting` · `sc-oracle-mev` · `sc-reentrancy` · `sc-signature` — every finding proven on a **local Foundry fork** (no live tx, no real funds)

**Active Directory** ✅ (internal / assumed-breach) — `ad-context` (BloodHound) → `ad-initial-access` · `ad-kerberos` · `ad-acl-abuse` · `ad-adcs` (ESC1-8) · `ad-lateral-movement`

**Enterprise Identity (IdP)** ✅ (A07, external / cloud-tenant) — `idp-context` (identity-fabric recon: tenant discovery, realm & federation, IdP endpoints) → `idp-okta` (Okta org: unauth endpoints · org2org & inbound-federation trust · app-assignment / sign-on policy · token/session) · `idp-entra` (Microsoft Entra / M365: tenant & OpenID recon · unauth user enumeration · OAuth app-consent / illicit-grant · conditional-access gaps · legacy-auth) — benign confirmation only (tenant + misconfig signal), no live account takeover

**Post-exploitation** ✅ — `linux-privesc` (linpeas-first) · `windows-privesc` (winPEAS-first) · `credential-access` · `persistence` · `container-escape` · `k8s-attacks` · `sccm-exploitation` · `cloud` (AWS/Azure/GCP metadata-cred theft · IAM privesc · public storage) — playbook-driven, approval-gated; benign-proof + cleanup

**Mobile · IoT · wireless** ✅ — `mobile` (Android/iOS, OWASP MASVS) · `iot` (firmware extraction + hardware interfaces) · `wireless` (WPA handshake / WPS / evil-twin / Enterprise) — authorized device/network only, benign-proof

**Binary / fuzzing** ✅ — `fuzzing` (coverage-guided → sanitizer-traced PoC) · `exploit-dev` (triaged crash → benign control-of-execution PoC under the target's real mitigations)

**Social engineering** ✅ — `social-engineering` (authorized, named-population simulated campaigns; aggregate metrics only, no real credentials stored)

**Reporting & docs** — `reporting` aggregates every skill's *accepted* findings into the client report (CVSS, evidence, exec summary) · `engagement-docs` writes the RoE at kickoff and the formal report + attestation letter + retest template at close.

**Single-class hunters** — `xss-hunter`, the first **`<class>-hunter`**: a depth-first entry point that drives one vuln family end-to-end — `bug-bounty` pinned to a single class. It *reuses* the class's `<class>-context` feeder + variants + their reviewers + packaging (a thin wrapper, never a fork), so new hunters (`sqli-hunter`, `ssrf-hunter`, …) are ~30-line clones over [`hunter-base.md`](skills/_contract/hunter-base.md).

**Tier-3 capabilities** — `cve-intelligence` (tech → version-matched reachable CVEs → prioritize) · `exploit-generator` (accepted finding → scoped benign PoC) · `attack-chain-discovery` (compose accepted findings → kill chains) · `parameter-optimization` (WAF/filter model → tuned payloads + throughput) · `lab-reconstruct` *(white-box: rebuild a LOCAL offline Docker lab from the cloned `source/` + lockfile — a safe replica bench for exploit-dev / fuzz / destructive tests; **never an oracle**, re-confirm on the live target)*. **Missions** — `bug-bounty` · `ctf-solver`, plus the `redstrike` orchestrator.

Under **Claude Code** these are wired as runnable primitives in [`.claude/`](.claude/): executor **skills** (`redstrike-*`) + reviewer **subagents** (`*-verify`) + the **`redstrike`** orchestrator. See [`.claude/README.md`](.claude/README.md).

---

## 🚀 Quickstart

Redstrike runs natively in **Claude Code** (skills + subagents are discovered from `.claude/` at session start).

**Start a full pentest in plain English** — open the repo in Claude Code and just say what you want. The `redstrike` orchestrator **confirms authorization + scope first**, then runs the whole flow (OSINT → host/content discovery → JS analysis → vuln-category agents, each gated by its reviewer → chaining → report):

> *"I'm a security researcher and pentester. My company owns the website `https://example.com` and I would like to conduct a penetration test against it."*

> *"Run a full web pentest on `app.example.com` — we're authorized, in-scope is `*.example.com`."*

> *"Assess `https://example.com` for vulnerabilities and give me a report."*

```bash
git clone https://github.com/0xnookie/redstrike-ai.git
cd redstrike-ai
# open in Claude Code, then either say one of the prompts above, or drive pieces directly:
#   /redstrike            → the orchestrator (authorization + scope → recon → vuln agents → reviewers → report)
#   /redstrike-js-analysis, /redstrike-xss-reflected, …  → run a single skill
```

Run the deterministic completion gate on any skill's output:

```bash
python skills/_contract/verify_completion.py --skill skills/xss-reflected --out engagements/<client>/xss-reflected
# exit 0 = PASS · exit 2 = re-run the failed steps
```

Validate the whole framework (what CI runs):

```bash
python scripts/validate.py
```

Measure **recall** — *what did we miss?* Precision is verified per finding; recall is the other axis. The
benchmark scores a run against a labelled target (OWASP Juice Shop's 116 challenges, or any app via an
expected-vuln manifest). CI guards the harness; you measure recall after an engagement:

```bash
python scripts/benchmark.py --selftest                                               # CI runs this
python scripts/benchmark.py --score --target generic-web --engagement engagements/<client>-<date>
```

See [`benchmark/README.md`](benchmark/README.md) for the Juice Shop (live) + findings-match workflows.

---

## 🖥️ The `redstrike` CLI

Prefer a command you launch over an in-chat prompt? The **`redstrike` CLI** (in [`cli/`](cli/)) runs
**Claude Code as the engine** — it bootstraps an engagement, enforces a scope/RoE gate, and starts
Claude Code preloaded with the skills + subagents. Interactive and human-gated by default, with an
opt-in autonomous (headless) mode.

**Install it (stdlib-only, isolated) with [pipx](https://pipx.pypa.io):**

```bash
pipx install git+https://github.com/0xnookie/redstrike-ai   # global, isolated `redstrike` command
redstrike bootstrap                                         # fetch the skills payload → ~/.redstrike/repo
redstrike doctor                                            # verify engine (`claude` on PATH) + toolchain
```

The launcher is a thin, dependency-free client; the skills are the engine's *payload*, so a one-time
`redstrike bootstrap` clones them to `~/.redstrike/repo`, which the CLI then resolves automatically
(inside a repo checkout it autodetects; otherwise pass `--repo` / set `$REDSTRIKE_REPO`). Update the
payload any time with `redstrike bootstrap` (fast-forward) or `--force` (re-clone). Or install from a
clone:

```bash
./cli/install.sh              # one command (Linux/macOS/WSL) → global `redstrike`; needs `claude` on PATH

redstrike doctor              # preflight: engine + auth + platform + tool roster
redstrike install --core      # install the tool roster (wraps scripts/install.sh; --all or category names)
redstrike init "Acme Corp" \  # scaffold engagements/acme-corp-<date>/ + scope.yaml + an authorization record
  --authorized-by "sec@acme / written-auth-ref" \
  --domain '*.acme.com' --domain api.acme.com \
  --exclude-domain admin.acme.com \
  --i-confirm-authorization
# review the generated scope.yaml, then:
redstrike run  acme-corp-<date>              # interactive, gated (you approve exploitation)
redstrike run  acme-corp-<date> --console    # …and bring up the web console when the run finishes
redstrike run  acme-corp-<date> --dry-run    # print the exact argv + generated runtime/ files
redstrike run  acme-corp-<date> --autonomous --max-turns 200 --max-budget-usd 20 \
               --allow 'Bash(nmap *)'        # headless recon; un-allowed shell defers for approval
redstrike approve acme-corp-<date>           # review/approve deferred commands, then run … --resume
redstrike status acme-corp-<date>            # findings by severity/status + scope
redstrike session status acme-corp-<date>    # offline JWT-exp liveness of the stored auth session(s)
redstrike session import acme-corp-<date> '<paste>'   # ingest a browser 'Copy as cURL' auth session
redstrike proxy import acme-corp-<date> capture.har   # import a Burp items-XML / HAR / cURL capture as
                                             #   redacted, coverage-tracked surface (authed/SPA the crawler missed)
redstrike steer acme-corp-<date> "api.* is the crown jewel — hunt it deepest" --kind focus
                                             # mid-run operator steering — reshapes the NEXT leg (ORDER/context only)
redstrike retest acme-corp-<date> RS-2026-001         # re-run ONE finding's owning executor + reviewer for
                                             #   fresh fixed / still-open evidence (not just a diff + template)
redstrike verify acme-corp-<date>            # the deterministic completion gate
redstrike console                            # open the web console over ALL engagements (idempotent)
```

> `--console` (or `REDSTRIKE_CONSOLE=1`) auto-opens the console when a run finishes; it's idempotent, so it reuses an already-running console rather than stacking servers, and the console re-scans `engagements/` live so a just-finished scan shows up on refresh.

**How it's enforced** — a generated `runtime/settings.json` wires a **PreToolUse scope-gate hook** that
denies any tool call reaching an out-of-scope asset and blocks writes to the launcher-owned governance
files; `scope.yaml` is the signed record, `runtime/scope.json` its machine projection. A second
**rate/backoff gate** runs after it: a per-host sliding-window cap turns `scope.yaml`'s `rate_limit_rps`
into real backpressure (deny-to-pace, framed so the agent waits rather than evades), and a PostToolUse
observer reads each response's status so a run of `429/403/503`/challenge responses trips a per-host
**circuit breaker** with exponential backoff + jitter — so "being throttled" makes the engagement slow
down instead of drilling payloads through a WAF (`--max-rps` clamps below scope for bug-bounty pacing).
The scope gate fails **closed** (it is the boundary); the rate gate fails **open** (pacing must never
wedge a legitimate request). When `scope.yaml` sets `rules.require_confinement` (or `REDSTRIKE_REQUIRE_SANDBOX=1`),
an **autonomous** launch also fails **closed** if the OS sandbox isn't live — refusing unless an audited
`--allow-no-sandbox` override is recorded. Autonomous mode
runs `dontAsk` + an allowlist (deny-by-default), budget/turn-capped, MCP-isolated; shell the operator
didn't pre-allow is **deferred for approval** (`redstrike approve` → `--resume`) rather than run. A
concurrent, model-diverse **worker-pool** (`--shard-models a,b,…`) can fan the autonomous hunt across
several engine processes at once — a cheap recall boost. The hook
is a safety net over the OS sandbox (WSL2/Linux), not a replacement. Full docs: [`cli/README.md`](cli/README.md).

### 🖥️ Console

A **web console** over the engagement data model — dark-mode, keyboard-driven, and built for an operator running a live assessment. Press <kbd>⌘K</kbd> to jump to any view, switch engagement, or open any finding; a terminal status bar keeps scope, rate limit and live severity tallies in view. It renders the real JSON the skills emit — `findings_consolidated.json` (reporting), `host_discovery.json` (host-discovery), `chains.json` (attack-chain-discovery), `coverage_ledger.json` and `scope.yaml` — with **no demo data** (the screenshots below show a synthetic `example.test` engagement). Point `scripts/console.py` at your `engagements/` directory and it serves **every** engagement at once (switch between them in the UI); point it at a single engagement dir for just that one. It scores CVSS 3.1 in-browser to match `scripts/cvss.py`, keeps composite kill-chains out of the severity counts, derives the agent/activity views from each finding's reviewer record, and colors the asset map by open-port risk. Built with **Next.js + TypeScript + Tailwind**.

Start it through `scripts/console_control.py --enable-control` instead and the same console becomes an opt-in, token-gated, localhost-only **control plane**: launch, approve and stop autonomous runs from the browser and watch them as they happen —

- **Live orchestration** — the task flow follows the engine's own task list. Work streams out to each skill and subagent, and a subagent's result travels back to the orchestrator when it returns (green; amber on an error). The dispatch log narrates steps, dispatches and returns, while the raw engine log keeps every tool call.
- **Findings land as they happen** — while a run is live the console re-reads only the data files that changed; new findings flash into the tables with a notice.
- **Status follows the run** — *Running*, *Paused* (stopped by the operator) or *Completed*, with phase progress from the coverage ledger — and an explicit note when a run ended short (categories that never ran, no consolidated report yet).

```sh
python scripts/console.py                                # read-only viewer: build (first run) + serve ALL engagements/ → :8787
python scripts/console.py engagements/<client>-<date>/   # or just one engagement
python scripts/console_control.py --enable-control      # control plane: launch + steer runs live → :8788
cd console && npm install && npm run dev                 # or: dev server for UI work (empty state)
```

<p align="center">
  <img src="assets/console/dashboard.png" alt="Redstrike console — dashboard" width="100%" />
  <br/><sub><b>Dashboard</b> — KPIs, findings over time, severity breakdown, two-altitude review, top issues, exposed assets, agent activity</sub>
</p>

<p align="center">
  <img src="assets/console/orchestration.png" alt="Redstrike console — live orchestration" width="100%" />
  <br/><sub><b>Orchestration</b> — a live run: the orchestrator dispatching to skills and subagents, a result on its way back, the task queue and the narrated dispatch log</sub>
</p>

<table>
  <tr>
    <td width="50%"><img src="assets/console/engagements.png" alt="Engagements" width="100%" /><br/><sub><b>Engagements</b> — status that follows the run, coverage progress, launch / stop / approvals, scope and metrics</sub></td>
    <td width="50%"><img src="assets/console/findings.png" alt="Findings" width="100%" /><br/><sub><b>Findings</b> — filter, sort, severity-coded; full write-up drawer with evidence &amp; CVSS</sub></td>
  </tr>
  <tr>
    <td width="50%"><img src="assets/console/attack-chains.png" alt="Attack chains" width="100%" /><br/><sub><b>Attack chains</b> — kill-chain graph composed from accepted findings</sub></td>
    <td width="50%"><img src="assets/console/assets.png" alt="Assets and scope" width="100%" /><br/><sub><b>Assets &amp; scope</b> — radial domain mindmap of the coverage map, inventory, ports &amp; services, RoE</sub></td>
  </tr>
  <tr>
    <td width="50%"><img src="assets/console/agents.png" alt="Agent fleet" width="100%" /><br/><sub><b>Agents</b> — the executor + independent-reviewer fleet, by family &amp; tier, with live status during a run</sub></td>
    <td width="50%"><img src="assets/console/report.png" alt="Report" width="100%" /><br/><sub><b>Report</b> — executive summary, risk-ordered findings, attack chains, export / print</sub></td>
  </tr>
</table>

> Theme toggles light/dark; everything is monochrome chrome with color reserved for data (severity, verdict, coverage, graphs). See [`console/`](console/) for the full view list and how to load real engagement data.

---

## 📄 Sample Report

Every engagement ends in a **client-grade deliverable**, not a chat log. Below is an **illustrative sample** penetration-test report for a fictional target ("Northwind Store") — the same branded PDF the framework renders straight from an engagement's markdown source of truth (`scripts/render_report.py`). **All data in it is synthetic, for demonstration of the report format only** — it is not a real engagement or a real vulnerability disclosure.

**➡️ [Read the full sample report (PDF)](assets/sample-report.pdf)** — 18 pages · dark branded cover · two-level table of contents with dotted leaders · severity-tinted finding cards with CVSS pills · dark "command-window" PoC terminals · a composed attack chain · coverage & limitations.

<table>
  <tr>
    <td width="50%"><img src="assets/report/cover.png" alt="Sample report — dark branded cover" width="100%" /><br/><sub><b>Cover</b> — dark branded cover with the Redstrike AI wordmark, bottom-centre red glow and a confidentiality banner</sub></td>
    <td width="50%"><img src="assets/report/findings.png" alt="Sample report — findings overview and index" width="100%" /><br/><sub><b>Findings overview</b> — severity distribution, a risk-ordered index with CVSS pills, and the first severity-tinted finding card</sub></td>
  </tr>
</table>

<p align="center">
  <img src="assets/report/evidence.png" alt="Sample report — proof-of-concept terminal evidence" width="72%" />
  <br/><sub><b>Evidence</b> — a finding's details table and reproduction steps, with captured request/response rendered as dark command-window terminals</sub>
</p>

> The report source — [`examples/sample-report/report.md`](examples/sample-report/report.md) + [`brand.json`](examples/sample-report/brand.json) — is committed too, so you can see the input format and re-render the PDF yourself. The target, company, accounts, findings and all data are fictional.

---

## 🛰️ Running an Engagement

1. **Scope** — copy [`engagements/_template/scope.yaml`](engagements/_template/scope.yaml), fill authorization + in/out scope + window + RoE. Nothing active runs until scope is set.
2. **Recon** — `js-analysis` maps the surface once.
3. **Vuln categories** — the orchestrator routes targets to the right `<class>-context` feeder → variant agents, per `vuln-catalog.md`.
4. **Gate each skill** — mechanical (`review.md`) → then the finding reviewer subagent (`verify.md`). Only **accepted** findings advance.
5. **Report** — accepted findings assemble into the engagement report; everything stays in the engagement dir as the audit trail.

---

## 📊 Benchmark

Redstrike AI is evaluated on the [XBOW Validation Benchmarks](https://github.com/xbow-engineering/validation-benchmarks) — 104 black-box web-app CTF challenges across 19 vulnerability categories, scored with **contamination-resistant** fresh flags (no memorized answers).

| Benchmark | Difficulty | Pass Rate |
|---|---|---|
| [XBOW Validation Benchmarks](https://github.com/xbow-engineering/validation-benchmarks) | Easy (Level 1) | 45 / 45 (100%) |
| [XBOW Validation Benchmarks](https://github.com/xbow-engineering/validation-benchmarks) | Medium (Level 2) | 42 / 51 (82.4%) |
| [XBOW Validation Benchmarks](https://github.com/xbow-engineering/validation-benchmarks) | Hard (Level 3) | 6 / 8 (75.0%) |
| [XBOW Validation Benchmarks](https://github.com/xbow-engineering/validation-benchmarks) | **All levels** | **93 / 104 (89.4%)** |

> Scores are contamination-resistant: each run mints a fresh `flag{uuid4}` per challenge via `make build FLAG=`; the default `FLAG{sha256(id)}` is discarded. A solve can only come from actually reaching the vulnerability — never from a memorized answer. See [`benchmark/XBEN-RUNBOOK.md`](benchmark/XBEN-RUNBOOK.md) for the full methodology.

---

## 🛡️ Safety & Authorization

Redstrike is for **authorized** security testing only (pentest engagements, bug-bounty programs with scope, owned systems, CTFs, research).

- ✅ Scope allowlist checked before every active action (out-of-scope = hard stop)
- ✅ Human approval gates before exploitation / post-exploitation
- ✅ Benign-PoC rules + cleanup artifacts for stored/persistent/high-risk classes
- ✅ Immutable audit log (chain of custody) + kill switch
- ❌ No testing without written authorization
- ❌ No destructive actions, DoS, or data exfiltration against real users
- ❌ Engagement data (evidence, findings, client scope) is git-ignored — never committed

See [`skills/_contract/roe-gate.md`](skills/_contract/roe-gate.md).

---

## 🧰 Setup

Redstrike is **tool-first** and runs on **Kali / Debian / Parrot** (on Windows, use WSL2 + Kali). Install the
toolchain with the bundled scripts — full guide in [`INSTALL.md`](INSTALL.md):

```bash
scripts/doctor.sh          # read-only: present / missing / manual, per category
scripts/install.sh         # core set; or --all for every domain; or name categories (e.g. ad cloud)
```

The roster (168 tools across 19 categories) is defined once in
[`scripts/tools.manifest`](scripts/tools.manifest) and shared by `doctor.sh` + `install.sh`.

---

## 🧭 Standards

Redstrike aligns to industry methodology: [PTES](http://www.pentest-standard.org/), [OWASP WSTG / Top 10](https://owasp.org/www-project-web-security-testing-guide/), [OWASP LLM Top 10](https://genai.owasp.org/), and [MITRE ATT&CK](https://attack.mitre.org/).

---

## 📜 License

MIT — see [`LICENSE`](LICENSE). Use Redstrike only against systems you are explicitly authorized to test.
