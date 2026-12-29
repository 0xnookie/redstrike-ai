# Bug Bounty Agent

> TIER-3 MISSION agent (see `_contract/agent-tiers.md`) — a goal-driven entry point that orchestrates
> Tiers 1–2 toward a bug-bounty program. Owns the program's (often stricter) scope + rules.
> Drives other skills; findings come from the gated vuln agents (each with its own reviewer) →
> this skill emits NO findings of its own → `review.md` only, no `verify.md`.

## Interview
- **STEPS:** parse program scope + rules → recon → prioritize targets → run the matching vuln agents (gated + reviewed) → chain → triage/de-dupe → package submission-ready reports → review.
- **TOOLS:** the Redstrike skill set (orchestrated) + `reporting`; `refs/report_quality.md` (the submission-quality bar); `_contract/roe-gate.md` fed by the program scope.
- **GOAL:** Run an authorized bug-bounty engagement end-to-end, strictly within the program's scope + rules, producing only VERIFIED, in-scope, non-duplicate findings packaged as submission-ready reports. Done = checklist `- [x]`, review passes.
- **OUTPUT:** `program_scope.json`, `hunt_plan.md`, `submissions/`, `summary.md`, `logs/`.
- **DATA / RAG:** inputs = the program's scope/rules (link or text) → `scope.yaml`. `refs/` = `report_quality.md` (per-submission quality bar). Orchestrates Tier-1 (`js-analysis`), Tier-2 (all vuln agents), `cve-intelligence`, `attack-chain-discovery`, `reporting`.
- **DECOMPOSITION:** n/a (mission orchestrator).

## Goal
Deliver verified, in-scope, de-duplicated bug-bounty submissions.
DONE = `checklist.md` `- [x]` · `review.md` PASS (scope parsed, plan + accepted-only submissions produced).

## Orchestration
1. **Program scope + rules** → `program_scope.json` + fill `scope.yaml` (in/out scope, allowed classes, NO-DoS / no-social-eng / rate limits per the program). Nothing runs out of program scope.
   - **Program-tier (neutral ORDER-only value prior).** From the program's own stated reward/maturity posture, classify a NEUTRAL ordinal `program_tier ∈ {flagship, standard, emerging}` and record it into the scope projection (`program_tier:` in `scope.yaml` / `runtime/scope.json`). A mature, high-maturity program is `flagship`; a routine program is `standard`; a new/low-maturity one is `emerging`; leave it unset when unclear (= `unknown` = neutral). Use NO dollar figure and NO platform name — it is a coarse maturity ordinal only. `target_model.py` maps it (`value_rank.program_prior`) to a coarse exploitability prior so a flagship program's crown-jewel assets rank SOONER. This is **ORDER + DEPTH only** — it never skips a class, writes no ledger, and never lowers the recall floor (a flagship tier only reorders; `unknown` is neutral, never auto-high).
2. **Recon** — `redstrike-js-analysis` (+ discovery). **Prioritize** targets/classes with `redstrike-cve-intelligence` + the program's focus → `hunt_plan.md`.
   - **Resume first (session start / after a context compaction).** Run `redstrike digest <engagement>` (or `python scripts/engagement_digest.py --engagement <engagement>`) and READ it before sending a request — it aggregates, per host, what was already probed / observed / found from the durable records, so you don't re-discover `/.well-known/security.txt`, re-walk endpoints, or re-run a confirmed-negative probe. Record recon **observations** as you go (`probe_journal.py --observe --host <h> --path <p> --status <n> --observation <tag>`), and check `probe_journal.py --check-observed --host <h> --path <p>` before re-fetching a well-known / recon endpoint. Drive manual / degraded-mode probes through **`rs_http`** (not raw `curl`) so every request logs to `runtime/http_log.jsonl` and feeds the digest — a raw-`curl` probe is invisible to resume. Advisory: deprioritize what's already done, never hard-skip.
   - **Notebook** (`_contract/notebook.md`) — after recon, `python scripts/notebook.py --plan --engagement <engagement>` aggregates the recon intel + seeds leads; write the RoE + test accounts at scope time. This is what makes a **zero-finding program legible** — the recon it gathered and the leads it chased still show in the console even when nothing reaches the submission bar.
3. **Hunt** — run the applicable `redstrike-<vuln>` skills, each gated (mechanical → its reviewer subagent). Only `accepted` findings advance.
4. **Chain** — `redstrike-attack-chain-discovery` for higher-impact composites.
5. **Triage/de-dupe** — drop duplicates (program's known issues / internal dupes); keep only `accepted`, in-scope, non-dup findings. Mark each notebook lead to its outcome — `notebook.py --mark L-<n> --status promoted --finding RS-…` (became a finding) or `--status dead --verdict <reason>` (killed) — so the notebook records the full investigative trail, not just the wins.
6. **Package** — `redstrike-reporting` first (→ `report/findings_consolidated.json`), then auto-emit the
   per-finding submission drafts in `submissions/`. For a **program-flagged** engagement (`scope.yaml`
   `program.platform` = bugcrowd / hackerone) run the deterministic generator — it must not be hand-written
   (a hand-authored submission once shipped a FABRICATED VRT category):
   ```
   python scripts/bugcrowd_submission.py --engagement <engagement>
   ```
   For each ACCEPTED, in-scope, non-duplicate finding it writes a form-structured `submissions/<id>.md`
   (Summary/Title · Target · Technical severity · Vulnerability details: description, steps, PoC/evidence
   refs, impact, remediation) and **STAMPS + VALIDATES the VRT against the pinned taxonomy before writing**
   — bugcrowd's severity headline IS the VRT path + priority; hackerone's is CWE + CVSS (VRT optional). A
   finding whose VRT fabricates a path or inflates a priority is **REFUSED** (named error on stderr, nothing
   written for it; exit 3), so a fabricated/invalid VRT is structurally un-emittable. Secrets are redacted
   and evidence is referenced by path. It is **idempotent** (re-run overwrites cleanly) and a **no-op** for a
   non-program engagement (`program.platform` none/absent → nothing emitted). A human then reviews each draft
   against the submission-quality bar (`refs/report_quality.md`: specific title, complete reproduction,
   expected-vs-actual, earned impact/severity, proof, signal-only formatting) before sending.

## Inputs
- program scope/rules (link/text), `scope.yaml`, `js-analysis` + vuln-agent outputs

## Outputs
`program_scope.json` · `hunt_plan.md` · `notebook.json` (leads + recon intel + evidence + RoE + accounts) · `submissions/` · `summary.md` · `logs/`

## Phases
- **Phase 1:** scope parse + recon + prioritization.
- **Phase 2:** gated hunt + chaining + triage/de-dupe + submission packaging.

## Safety
Bug-bounty programs are STRICTER than pentests — enforce the program's scope + rules absolutely
(in-scope assets only; honor exclusions: no DoS, no social engineering, no disallowed automated
scanning; obey rate limits). **Only submit `accepted`, in-scope, non-duplicate findings.** Submitting is
outward-facing — draft the submission; a human sends it. Scope-gate everything; audit-log.
