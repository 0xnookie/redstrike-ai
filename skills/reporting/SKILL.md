# Reporting

> TERMINAL skill — the engagement aggregator. Consumes every skill's `findings.json`, keeps only
> `review.verdict == accepted` findings, de-dupes across agents, and assembles the client report.
> Emits NO new findings → `review.md` only, no `verify.md` (findings were verified upstream).
> Standardized reporting: CVSS + evidence + executive summary.

## Interview
- **STEPS:** collect all findings → filter to accepted → de-dupe cross-agent → normalize severity/CVSS → order by risk → write executive summary + per-finding writeups → emit report + consolidated JSON → review.
- **TOOLS:** `jq` over the engagement dirs, `refs/report_template.md`.
- **GOAL:** Produce a client-ready report of verified findings — executive summary, risk-ordered findings with evidence + reproduction + remediation, and a consolidated machine-readable file. Done = checklist `- [x]`, review passes.
- **OUTPUT:** `findings_consolidated.json`, `report.md`, `summary.md`, `logs/`, and the TERMINAL deliverable `report/package/report.pdf` (the branded professional document, rendered from `report.md`). **Deliverable = PDF only** (no `.html` is delivered).
- **DATA / RAG:** inputs = every `<engagement>/<skill>/findings.json` + `scope.yaml`. `refs/` = `report_template.md`. Chains FROM all findings-producing skills; terminal (chains to the human).
- **DECOMPOSITION:** n/a (terminal aggregator).

## Goal
Assemble the engagement report from ACCEPTED findings only, then package it as the professional deliverable.
DONE = `checklist.md` all `- [x]` · **coverage gate PASS** · `review.md` PASS (report + consolidated JSON exist, non-empty; CVSS present on each finding) · **the terminal professional document `report/package/report.pdf` is rendered from `report.md` (step 7c, `--format pdf`)** — the engagement's deliverable is that rendered PDF FILE (PDF only; no `.html` delivered), never a raw markdown dump and never a Claude artifact / inline HTML page.

## 0. Coverage gate — MANDATORY precondition, before any aggregation
A report must not coexist with routed-but-never-run vuln classes (the juice-shop-2026-10-20 failure:
XSS/auth/XXE never ran, clean report anyway). Before step 1, the coverage ledger must be complete:
```
python scripts/coverage.py --validate --strict --engagement <dir>    # exit 0 required
```
Exit non-zero ⇒ **STOP, do not assemble the report.** Either run every `pending` category (then re-mark
the ledger), or record an explicit `skipped`/`blocked` with a reason (`coverage.py --mark … --note`). A
missing ledger is a hard fail under `--strict` — plan it first (`coverage.py --plan`). This is also enforced
deterministically: once `report/findings_consolidated.json` exists, `verify_completion.py --engagement`
HARD-FAILS on any unaccounted category, so a report over silent gaps cannot pass the gate.

**Also required before aggregation: the cross-model exhaustion review.** The orchestrator must have run the
model-pinned `exhaustion-adversary` (redstrike SKILL §3.5) and it must have returned `no_gaps_found` —
`<engagement>/runtime/exhaustion_review.json` with `verdict=no_gaps_found` and every gap it raised closed.
A `found_gaps` verdict, an open gap, or a missing artifact means the "engagement complete / class exhausted"
claim was never independently disproved on a different model: **STOP, re-drive the named gaps, re-run the
adversary.** This is enforced deterministically too — once a report exists `verify_completion.py --engagement`
HARD-FAILS without a `no_gaps_found` exhaustion review (un-routable, no operator-accept hatch).

## 0.5 Coverage & reliability — MANDATORY, drives the risk posture (empty ≠ clean)
> Engagement-level reliability (did the testing actually reach the target?) — DISTINCT from the
> finding-level "confirmed — demonstration limited" subsection in **Safety** (which is about one proven
> bug whose full impact was gated). This section is about whether a CLEAN or empty result can be trusted.

Read `runtime/diagnostics.json` (the run engine's per-engagement health log; use the **latest** `runs[]`
entry — schema `skills/_contract/diagnostics.schema.json`, referenced read-only). It makes "we were
blocked / produced nothing" visible, so a report never presents an inconclusive run as a clean bill of health.

- **A clean result on a transport-`blocked` host is NOT "no issues found" — report it as "not assessed /
  inconclusive."** When `transport_health` shows a host `classification: "blocked"` (a WAF/gateway blocked
  a large share of requests, `block_rate`), the categories tested against it could not be exercised. The
  completion gate already auto-marks those coverage categories `blocked` with a `transport:` reason; mirror
  that in the report: list the affected host(s) and categories under a **"Coverage not achieved"** callout,
  and state plainly that **absence of findings there is inconclusive, not an assurance.**
- **This GATES the executive-summary risk posture.** Base the posture on the latest run's `outcome`:
  - `produced-findings` → report normally (risk reflects the findings).
  - `clean-tested` → a genuine clean result; "no issues found in the tested surface" is honest.
  - `degraded-empty` / `failed` (or any transport-`blocked` host) → the headline is **"assessment
    incomplete / inconclusive"**, quoting `degraded_reason` and the worst host's `block_rate`/`waf`.
    **Never write "no issues found" / "no vulnerabilities identified" over a degraded or blocked run** —
    that is the exact empty≠clean failure. Recommend a re-test of the un-reached surface.
- A zero-finding report with no diagnostics outcome (or an unexplained empty) HARD-fails
  `verify_completion.py --engagement` — so this is enforced deterministically, not left to prose.

## What do we want
- Every `accepted` finding, de-duped (e.g. the same bug found by `idor` and `bola-bfla` = one entry)
- Risk-ordered list (Critical→Info) with CVSS, affected asset, evidence refs, reproduction, impact, remediation, CWE/WSTG/ATT&CK
- An executive summary (scope, dates, risk posture, headline findings) for non-technical readers

## Steps  (action · tool · output)
1. Collect all `<engagement>/*/findings.json` · `jq` · (in memory)
2. Keep `review.verdict in {"accepted","blocked"}` (status `verified`); `blocked` is tagged for the caveat subsection · `jq` filter · (in memory)
3. De-dupe across agents — run the DETERMINISTIC engine `python scripts/dedup.py --engagement <dir> --json`: it groups findings by canonical key (asset-host + normalized endpoint/param + vuln-class), keeps the strongest as primary, and marks the rest `status:"duplicate"` (excluded from counts). Use its merge map; don't eyeball the merge (same bug from `idor`+`bola-bfla`, `ssrf-inband`+`ssrf-cloud`, `exposed-surface`+`secrets` = one entry) · `scripts/dedup.py` · `findings_consolidated.json`
4. Normalize severity/CVSS; order Critical→Info. Findings with `composite: true` (kill chains) are listed under an **Attack Chains** section and EXCLUDED from the severity counts — non-additive, they re-state already-counted components · `refs/report_template.md` · `findings_consolidated.json`
4b. **(OPTIONAL — config-gated, default OFF)** Stamp each consolidated finding's `compliance` block by a DETERMINISTIC lookup of its `category.cwe` in `refs/compliance_crosswalk.json` (CWE → PCI-DSS v4 / SOC2 CC / ISO 27001:2022 control IDs). This is a pure dictionary lookup, NOT a model judgement; a CWE absent from the crosswalk (or a finding with no `category.cwe`) gets NO `compliance` block (a legitimate state). When the toggle is off, skip this step entirely — findings are emitted exactly as before. See §Compliance mapping · `refs/compliance_crosswalk.json` · `findings_consolidated.json`
5. Write per-finding sections (template) + executive summary — the summary's **risk posture is gated by §0.5** (a degraded/blocked run reports as "assessment incomplete / inconclusive," never "no issues found"). **Render each finding's Reproduction/Evidence by EMBEDDING its real `request_response` / `tool_output` / `log` / `poc_script` artifacts (and the real reproduction commands) as FENCED code blocks** — read the actual artifact files, redact secrets, NEVER fabricate (see §Reproduction & evidence rendering). **For a browser-renderable finding, EMBED the `screenshot` still as an image and REFERENCE the `.mp4`/`.webm` PoC `video` (and any `terminal_cast`) by its vault path in the evidence appendix** — a video cannot inline in a PDF, so it ships as a file in the delivery package and the report links it. Use **`poc-capture/delivery_manifest.json`** (produced by `redstrike poc-capture --engagement <dir> --package`) as the per-finding index of these deliverable PoC artifacts. When a prior-assessment baseline is supplied, add a **"changes since last assessment"** line to the executive summary (net delta + new/fixed/unchanged/severity-changed counts) sourced from the scan-diff artifact — see §Retest / scan-diff · synth · `report.md`
5c. **Render the Coverage & Limitations section + the Disproved-candidates appendix** (see §Coverage & Limitations). The former is built from the coverage ledger + surface ledger + diagnostics (every `skipped`/`blocked`/still-`pending` category + every `untested-surface` gap + every transport-`blocked` host, each WITH its reason) and states plainly that **absence of a finding on an untested/blocked surface is NOT proof of absence**. The latter lists the `rejected` candidates (esp. `rejection_class: false-positive` disproved WITH evidence, and every `open-proof-gap`) so the report shows what was considered and ruled out — rigor, not noise · `coverage_ledger.json` + `surface_ledger.json` + per-skill `findings.json` (rejected) · `report.md`
6. Emit a short stats summary — INCLUDING the **measured evidence-sufficiency numbers** (see §Evidence-sufficiency): run `python scripts/evidence_score.py --engagement <dir> --aggregate` and fold its output into `summary.md` + the executive summary · `scripts/evidence_score.py` · `summary.md`
7. **Seal the evidence vault (chain of custody)** — `python scripts/evidence_seal.py --engagement <dir>`: hashes every evidence/poc artifact into `evidence/manifest.json` and populates each finding's `evidence[].sha256`. Then self-verify — `python scripts/evidence_seal.py --engagement <dir> --verify` (exit 0 required; exit 3 = a tamper signal: an altered/missing/unsealed artifact — STOP and reconcile, do not ship a report over unverifiable evidence) · `scripts/evidence_seal.py` · `evidence/manifest.json` · §Chain of custody
7b. **Machine-interchange exports — DEFAULT terminal step (runs unless opted OUT).** Emit the CI / dashboard / issue-tracker exports from the consolidated findings ALONGSIDE the PDF: `python scripts/export_formats.py --engagement <dir>` writes `report/exports/findings.sarif` (SARIF 2.1.0 — reuses the js-analysis rule/result/severity→level mapping) + `report/exports/junit.xml` (one `<testcase><failure>` per accepted/blocked finding, so a pipeline can gate on "no confirmed findings") + `report/exports/issues.json` (one tracker-neutral remediation ticket per reportable finding — `[<Severity>] <title>`, P1..P5 priority, component/asset, labels, a markdown impact/reproduction/evidence/remediation body — each ALSO carrying ready-to-POST `github` + `jira` projections). This runs by **DEFAULT** — skip it ONLY when the engagement explicitly opts OUT with `scope.yaml` `reporting.export_formats: false`. Purely additive — the report + consolidated JSON are unchanged. When a prior-assessment baseline is supplied, pass `--scan-diff <dir>/report/scan_diff.json` to ALSO write `report/exports/retest_rollup.json` (the overdue-SLA / retest rollup) · `scripts/export_formats.py` · `report/exports/{findings.sarif,junit.xml,issues.json[,retest_rollup.json]}` · §Interchange exports
7c. **TERMINAL deliverable — package the professional document (MANDATORY final step, not optional).** The engagement's final deliverable is a branded, paginated PROFESSIONAL DOCUMENT FILE — a real client-grade PDF — **NOT** a markdown dump and **NEVER** a "Claude artifact" / inline HTML page served in a chat. **The delivered set is PDF ONLY** — do NOT also emit `.html`. Package the finished markdown `report.md` with `--format pdf`: `python scripts/render_report.py --engagement <dir> --format pdf [--brand <brand.json>]` → `report/package/report.pdf` (the client-grade native PDF; reportlab is installed in the delivery environment). **The markdown stays the SOURCE OF TRUTH** — this only re-flows it (cover page, letterhead placeholder, ToC, risk-ordered finding writeups, the Coverage/Limitations + disproved-candidates appendix carry through verbatim); it never re-derives findings/coverage/severity. Deliver the rendered PDF FILE through the agreed channel · `scripts/render_report.py` · `report/package/report.pdf` · §Report packaging
8. /REVIEW SKILL · `review.md`

## Tools
- `jq` over engagement dirs, `refs/report_template.md`

## Inputs
- every `<engagement>/<skill>/findings.json` (+ their `poc/`/evidence refs)
- `scope.yaml` (engagement metadata: client, dates, scope)
- `refs/report_template.md`

## Outputs
`findings_consolidated.json` · `report.md` · `summary.md` · `evidence/manifest.json` · `logs/`
**TERMINAL deliverable (step 7c — the final engagement artifact):** `report/package/report.pdf` — the branded, paginated professional document rendered from `report.md` by `scripts/render_report.py --format pdf`. **PDF only** — `.html` is NOT delivered (the renderer still *supports* it as a CI-safe fallback, but the delivery does not emit it). This rendered PDF FILE — NOT the markdown, NOT a Claude artifact / inline HTML page — is what the engagement delivers (§Report packaging).
DEFAULT (step 7b — emitted unless `reporting.export_formats: false`): `report/exports/findings.sarif` +
`report/exports/junit.xml` + `report/exports/issues.json` (+ `report/exports/retest_rollup.json` when run with `--scan-diff`).
OPTIONAL: `report/scan_diff.json` (+ optional `report/scan_diff.{md,html}`) when a baseline is supplied (§Retest / scan-diff).

## Phases
- **Phase 1 (generic):** collect + filter-to-accepted + de-dupe.
- **Phase 2 (target-specific):** CVSS normalization + writeups + executive summary.

## Console
The web console (`scripts/console.py engagements/<dir>`) renders this engagement from the files the
pipeline already emits — do NOT emit anything console-specific, just keep these shapes:
- `report/findings_consolidated.json` — an object `{ engagement, target, generated, severity_counts, findings: [...], attack_chains: [...] }` (or a bare `findings` array). `findings[]` follow `finding.schema.json`; the kill-chain write-ups go in `attack_chains[]` (composite, non-additive). The console reads findings from here, folds `attack_chains` in as composite (kept out of the severity counts), and takes the engagement name/target from the header.
- `host-discovery/host_discovery.json` — `{ live_hosts: [...], api_endpoints: [...] }` → the console's Assets map + Ports/services table.
- `attack-chain-discovery/chains.json` — `{ chains: [{ steps: [...] }] }` → the console's Attack-chains graph.
- `scope.yaml` (engagement root) → the console's Scope panel + window (the launcher converts it to JSON).

Agents stats and the activity timeline are DERIVED by the console from each finding's `review.reviewer` +
`review.reviewed_at`, so keep the `review` block on every finding. No separate agents/activity file is needed.

## Safety
Report `accepted` findings as confirmed. Also include `blocked` findings (confirmed real, but a precondition
blocked full demonstration) in a clearly-labeled "confirmed — demonstration limited" subsection, showing both
`severity` (demonstrated) and `potential_severity` — never silently fold their best-case into the headline
counts. Never include `rejected`/`needs-evidence` items as confirmed. Normalize every CVSS score with
`scripts/cvss.py` (do not trust hand-written numbers). Keep redacted secrets redacted. The report + evidence
stay in the engagement dir (git-ignored); deliver to the client through the agreed channel only.

## Evidence-sufficiency  (measured numbers — the engagement finally quantifies its proof)
Every accepted/blocked finding carries an `evidence_score` block (0–100), written by its `<class>-verify`
reviewer and used as the accept/downgrade floor (`skills/_contract/verify-base.md`). Reporting AGGREGATES
them so the report states, in numbers, how well the findings are actually proven — not just how many there are:

```
python scripts/evidence_score.py --engagement <dir> --aggregate
# -> {n, scored_by_reviewer, derived, mean, min, max,
#     by_decision:{pass,downgrade,kill}, flagged_race_timing, probable_capped}
```

Fold these into `summary.md` and the executive summary: report the **mean evidence-sufficiency score**, the
PASS/DOWNGRADE count, how many findings are **flagged race/timing — needs chaining** (`flagged_race_timing`)
and how many rest on probable-capped (circular) evidence (`probable_capped`). A finding whose reviewer left no
`evidence_score` falls back to a derived baseline (counted in `derived`) so the numbers cover the whole set —
surface a nonzero `derived` as a gap to backfill. These are the measured evidence numbers the roadmap asked
for; they sit beside the severity counts, never replace them.

## Compliance mapping  (OPTIONAL — config-gated, default OFF; a deterministic CWE lookup)
When the engagement opts in (e.g. `compliance.enabled: true` with `compliance.frameworks: [pci_dss_v4,
soc2_cc, iso_27001_2022]` in `scope.yaml` / the run config), reporting enriches each consolidated finding
with the controls its weakness bears on, so the report can orient the reader toward the relevant framework
clauses. Off by default — a report built with it OFF is byte-identical to one built before this feature.

- **Join key = `category.cwe`** (the standardized CWE every finding already carries), NEVER the free-text
  title/vuln name. CWE keeps the mapping a clean, deterministic dictionary lookup instead of a fuzzy match.
- **Lookup (deterministic, not model-judged):** for each finding read `category.cwe`; look it up in
  `refs/compliance_crosswalk.json`; on a hit, copy its `{pci_dss_v4, soc2_cc, iso_27001_2022}` value
  VERBATIM into the finding's `compliance` block (schema: `_contract/finding.schema.json`). The control IDs
  come ONLY from the crosswalk — do not infer, add, re-order, or edit them per finding.
- **Unmapped is explicit, not a guess:** a CWE absent from the crosswalk, or a finding with no
  `category.cwe`, gets NO `compliance` block. "No mapping" is a legitimate state — never fabricate controls.
- **Framework subset:** if the config names a subset of frameworks, keep only those keys in each block.
- **Additive + reversible:** the field is optional in the schema, so OFF ⇒ no `compliance` blocks and no new
  report section; existing findings stay valid either way.
- **Advisory, not an audit:** the crosswalk is a CWE→control reference (see its `_meta.note`) — advisory
  guidance toward likely-relevant clauses, NOT a certified compliance audit, attestation, or statement of
  (non-)compliance. The report's **"Compliance Mapping"** appendix (engagement-docs `refs/doc_templates.md`)
  renders Finding → CWE → PCI-DSS v4 / SOC2 CC / ISO 27001:2022 and MUST carry the scope caveat verbatim.

## Chain of custody  (court-grade: tamper-evidence + a who/what/when trail)
Evidence that cannot be shown unaltered is not evidence. Two artifacts carry the custody, and the report
MUST cite both so a third party can audit the result:

- **`evidence/manifest.json`** — the sealed inventory (step 7): every evidence/PoC artifact with its
  `sha256`, size and capture time, plus a `time_anchor` (a content digest over all artifact hashes, bound
  to the repo commit in force) that dates the whole set. Each finding's `evidence[].sha256` is populated
  from it, so a report reference resolves to an exact, verifiable artifact. Anyone can re-run
  `evidence_seal.py --verify` to confirm nothing was altered, removed, or added after sealing.
- **`runtime/audit.jsonl`** — the immutable, append-only custody log (roe-gate.md §4): one timestamped
  record (`{ts, actor, action, target, detail, sha256?}`, schema `skills/_contract/audit.schema.json`) per
  gate decision, target-reaching tool invocation, and evidence capture — the who/what/when trail, each
  line bound to the scope in force. It makes the engagement replayable and the evidence attributable.

In the report (methodology / appendix), state that all evidence is hashed in `evidence/manifest.json`
(sealed + self-verified at close) and that `runtime/audit.jsonl` is the chain-of-custody log, so the
findings rest on tamper-evident, attributable proof — not on screenshots that could have been edited.

## Interchange exports  (DEFAULT terminal step — step 7b; opt-OUT only)
The consolidated findings are ALSO emitted in standard machine-interchange formats for CI / code-scanning
pipelines and issue trackers. This runs by **default** alongside the PDF and is purely additive — the
`report.md` + consolidated JSON are produced identically whether or not it runs; nothing downstream depends
on it.

```
python scripts/export_formats.py --engagement <dir>   # report/exports/{findings.sarif,junit.xml,issues.json}
# or explicitly:  --input <findings_consolidated.json> --out-dir <exports/>
# with a baseline: add --scan-diff <dir>/report/scan_diff.json  -> also writes retest_rollup.json
```

- **`findings.sarif`** — a SARIF 2.1.0 log (same `$schema`, `version`, and severity→level map the
  js-analysis recon exporter already uses: critical/high → `error`, medium → `warning`, low/info → `note`).
  One `rule` per vuln-class (cwe → owasp → wstg → title-slug), one `result` per finding, the finding's
  `asset` as the result location. Folds straight into a code-scanning dashboard.
- **`junit.xml`** — one `<testcase>` with a nested `<failure>` per accepted/blocked finding, so a CI job can
  gate a release on "no confirmed findings".
- **`issues.json`** — one tracker-neutral remediation ticket per reportable finding (`[<Severity>] <title>`,
  `P1`(critical)..`P5`(info) priority, component/asset, a stable label set, and a markdown body with
  impact / reproduction / evidence / remediation / references), each ALSO carrying ready-to-POST `github`
  (POST `/repos/{owner}/{repo}/issues`) and `jira` (POST `/rest/api/3/issue`) projections — so a consumer
  files the remediation tickets without re-deriving the mapping. Mechanism/schema only: it writes a JSON
  file and never calls a tracker API.
- **`retest_rollup.json`** (emitted ONLY when run with `--scan-diff <report>`) — the overdue-SLA / retest
  rollup: per-status counts, tracked-vs-untracked, and the OVERDUE list (a `due` date in the past whose
  status is not yet closed), folded over the scan-diff new/fixed/unchanged/severity-changed delta.

Duplicates (`status:"duplicate"`) and composite kill-chains (`composite:true`) are excluded from all of
these — they re-state already-counted bugs. Disable the whole step per engagement with `scope.yaml`
`reporting.export_formats: false` (default: on).

## Report packaging  (the TERMINAL professional deliverable — branded, paginated PDF, PDF-only)
The reporting flow is markdown-first, but the engagement's **deliverable is a branded, paginated, signable
professional document FILE — a real client-grade PDF**, not a markdown dump and **NEVER a "Claude artifact"
/ inline HTML page served in a chat.** `scripts/render_report.py` is the **terminal packaging step** over the
finished markdown `report.md` (reporting's, or the engagement-docs full report) — it re-flows the markdown
into that professional deliverable. The **markdown stays the SOURCE OF TRUTH**; the renderer is a packaging
layer that never re-derives findings, coverage, or severity (those already live in the markdown, built from
the ledgers).

**Delivery is PDF ONLY** — render with `--format pdf` and hand over `report.pdf`; do NOT also emit / deliver
`.html`. (The renderer still *supports* HTML as a CI-safe fallback — see the Dependency
policy below — but the delivery does not produce it.)

```
python scripts/render_report.py --engagement <dir> --format pdf [--brand brand.json]
# or explicitly:  --input <dir>/report/report.md --out-dir <dir>/report/package --format pdf
# -> report/package/report.pdf   (the sole delivered deliverable)
```

What it produces: a **cover page**, a **letterhead PLACEHOLDER** (configurable — no real brand is hard-coded;
override `firm_name` / `letterhead` / colours via `--brand brand.json` or the `BrandConfig` defaults), a
**table of contents**, the **risk-ordered finding writeups with evidence**, and the **Coverage/Limitations +
disproved-candidates appendix** — all carried through verbatim from the markdown, re-flowed and paginated. Any
**fenced code block** in `report.md` renders as a **dark "command window"** (green `$` prompt + header-bar label);
this is how each finding's embedded real request/response + PoC artifacts appear (see §Reproduction & evidence
rendering).

The SAME renderer packages the full **engagement-docs professional document suite** — the Rules of Engagement,
the formal report, the attestation LETTER, and the retest template — via `--doc-type report|roe|attestation|
retest` (or `--doc-type all`). See engagement-docs §Document packaging.

- **Dependency policy (stdlib-first; CI-safe):**
  - **HTML** — pure stdlib. A branded, print-ready document (Print → Save as PDF). Always produced.
  - **PDF** — needs the **OPTIONAL `reportlab`** library (`pip install reportlab`). It is imported LAZILY, so
    the module runs and unit-tests with reportlab ABSENT. When PDF is requested and reportlab is **not**
    installed, the renderer **degrades gracefully**: it prints a clear "install reportlab for native PDF"
    message and writes the print-ready **HTML fallback** instead (which prints to a paginated PDF). The run
    still exits 0 — CI never installs the heavy lib, so only the fallback branch runs there.
- **Additive + non-destructive:** `report.md` + `findings_consolidated.json` are unchanged; packaging only
  reads them. **Delivery passes `--format pdf`** (reportlab is installed in the delivery environment, so the
  native PDF is produced). The renderer's HTML branch remains available as the CI-safe fallback, but the
  delivery does not emit them — the handed-over deliverable is `report.pdf` only.

## Value as impact context  (CONTEXT ONLY — never changes CVSS / VRT / severity / the risk ordering)
When the engagement carries a `target_model.json` (the post-recon VALUE model: its crown-jewel / sensitive
assets, each scored by `scripts/value_rank.py`), `scripts/render_report.py` annotates the FINDINGS report
with READ-ONLY value CONTEXT, so a reader sees WHICH findings land on the highest-value assets:
- For a finding whose **Affected** asset matches a crown jewel (by the crown jewel's `surface_refs` /
  `asset_ref` / host), a short **"Affected asset value: `<tier>` (score N)"** note is added to the writeup.
- An executive **"Crown-jewel coverage"** context block lists which crown jewels exist and which were reached
  by an accepted finding.

**HARD INVARIANT — value is reporting CONTEXT ONLY.** It is a TAG, never a severity input: it NEVER changes a
finding's **CVSS score, VRT category, severity rating, VRT priority, or the risk ordering's numeric basis**.
The severities and counts are IDENTICAL with and without the value model. It is purely ADDITIVE — with no
`target_model.json` present the annotation is a NO-OP and the rendered report is **byte-identical** to one
rendered before this feature. Only the deterministic CVSS/VRT/severity pipeline (`scripts/cvss.py` +
`scripts/vrt.py`) sets a finding's risk; value never overrides it, up-rates it, or down-rates it. (The value
model is also the recall altitude's crown-jewel lens — see `.claude/agents/recall-audit.md` — but that is a
false-NEGATIVE check that only ADDS a `crown-jewel-shallow` gap; neither path is a severity input.)

## Reproduction & evidence rendering  (EMBED the real artifacts as fenced code blocks — the dark command window)
A finding's **Reproduction** and **Evidence** are proven by the REAL artifacts the executors captured, not by
prose that paraphrases them. When you write each finding's writeup, **EMBED those real artifacts as fenced
code blocks** (triple-backtick ``` ```` ```` ```). **BREAKOUT-SAFE FENCES:** if a captured body (a response,
tool output, a PoC) itself contains a ```` ``` ```` line, a plain triple-backtick fence would be closed EARLY by
that inner run and the rest of the artifact would spill out as live Markdown — mangling the client PDF's
headings/tables/ToC. So **when the content contains any backtick run, open the fence with one MORE backtick than
the longest run inside it** (e.g. wrap a body containing ```` ``` ```` in a four-backtick ```` ```` ```` fence).
The renderer is CommonMark-correct (an N-backtick fence closes only on >= N backticks), so a longer fence renders
the inner ```` ``` ```` faithfully. `scripts/render_report.py` paints every fenced block as a dark
"command window" (near-black panel, light monospace, a green leading shell `$`, and the fence info-string as the
panel's header bar) — so the report shows the actual captured request/response, tool output and PoC the same way
the reference deliverable does. **Narrative prose where a real request/response or PoC exists is a defect.**

- **Each `evidence[]` of type `request_response` / `tool_output` / `log`** → resolve its `ref` (relative to the
  engagement dir — try `<ref>` then `<class>/<ref>`), **READ the real file**, and emit its content inside a
  fenced block. Put a short human label on the fence line (e.g. ```` ```Captured request / response · 01_endpoint_differential.txt ````)
  — it renders as the panel's header bar.
- **Each `poc_script` evidence, and each real `<class>/poc/*.sh,*.py` tied to the finding** → embed the ACTUAL
  script content in a fenced block (label it `Proof-of-concept · <file>`). These are the real exploit PoCs.
- **Reproduction commands** (the real `curl` / `docker` / `http` invocations that were run) → present the command
  sequence as a fenced block; a line beginning `$ ` renders with a green prompt. Keep any genuinely-narrative
  step explanation as a short prose intro line, not instead of the commands.
- **`code_citation` evidence** stays as the cited `file:line` reference (a short fenced snippet of the cited
  source is fine — it IS real source).
- **HARD RULE — only REAL artifacts, read from disk. NEVER fabricate a request/response, tool output or terminal
  session.** Invented evidence in a security report is a trust violation. If a `ref` file is **missing, SKIP it**
  (never invent a substitute). **Redact secrets** before embedding (keep the engagement's redaction convention;
  otherwise mask long credential-shaped tokens — access/secret keys, bearer tokens, passwords) and keep already
  redacted secrets redacted. This is **presentation-only**: embedding evidence never changes a finding's
  severity, verdict or facts.
- **Page-safety (the PDF panel does not split or wrap):** `render_report.py` renders each fenced block as ONE
  non-splittable panel and does not word-wrap, so **soft-wrap long lines** (~90 cols) and **split an oversized
  artifact into page-safe parts** (`… · part k/N`) rather than letting a block overflow a page or clip at the
  edge.
- **Be CONCISE — show the decisive excerpt, not a verbose full dump (this is a deliverable-quality bar).** A
  clean client report embeds the DECISIVE view of each artifact, not the whole capture: cap each
  `request_response` / `tool_output` / `log` to roughly its first ~25–30 meaningful lines (the key request +
  response / the decisive output), and PoC scripts to ~50–60, each with an explicit
  `… [N more lines — full artifact in the sealed evidence vault: <path>]` tail. The COMPLETE artifact always
  lives under `evidence/` + the sealed `manifest.json`, so nothing is lost — the report just shows the
  decisive slice. Keep the finished document near the length of a clean client deliverable (don't let embedded
  evidence balloon it to 1.5–2× the page count); verbosity is a defect, not thoroughness.

A per-engagement assembler encodes exactly this (reads each finding's `evidence[].ref` + `poc/` files, redacts,
soft-wraps, page-chunks, and emits the fenced blocks into `report.md`); re-run it, then re-render with
`render_report.py`. If you assemble `report.md` by hand, follow the same contract — the fenced real-artifact
blocks are mandatory, the fabrication ban is absolute.

## Coverage & Limitations + Disproved candidates  (empty ≠ clean — make the gaps and the ruled-outs legible)
Two mandatory report sections render honestly what the headline finding list cannot show: what was NOT reached,
and what was considered and ruled out. Both are built deterministically from artifacts the pipeline already
emits — no new judgement.

### Coverage & Limitations — "absence of a finding is NOT proof of absence"
A **"Coverage & Limitations"** section (methodology / before the appendices) that states, plainly, every part of
the attack surface that was NOT fully tested, so a reader never mistakes a gap for an assurance. Source it from:
- **`coverage_ledger.json`** — every category whose `status` is `skipped` / `blocked` / still `pending`, each
  WITH its recorded `reason` (a `skipped` has one by contract; a `blocked` names the environment blocker; a
  still-`pending` at report time is itself a gate failure — reconcile before shipping). For a `pattern: family`
  category, surface the per-leg `subsurfaces[]` / `blocked_subsurfaces` / `pending_subsurfaces` so one leg's
  block does not mask an untested sibling.
- **`surface_ledger.json`** — every `discovered`-but-untested routed element and every `skipped`-with-reason
  element: the `untested-surface` recall gaps, named concretely ("`param id@/api/orders` discovered by
  content-discovery, tested by no executor"). Run `python scripts/surface.py --validate --engagement <dir>` and
  render its gaps; `python scripts/coverage.py` for the category side.
- **`runtime/diagnostics.json`** (latest run) — every transport-`blocked` host (§0.5): the categories tested
  against it could not be exercised, so a clean result there is **"not assessed / inconclusive,"** not "no issues."
- **open-proof-gaps** — every finding a reviewer closed `rejected` with `rejection_class: open-proof-gap`
  (real-looking, undemonstrable here): listed as a known gap, never silently dropped (`counterevidence.md`).
- **`runtime/residuals_summary.json`** (the close-time artifact-residual reaper, T2.5) — every test artifact
  left on the target with NO cleanup confirmation (`reconciliation.uncleaned[]`), and especially the
  NON-reversible ones (`reconciliation.flagged[]` — a write the target has no delete path for, e.g. an
  un-deletable test comment): disclose each so the client can remove it manually. The ready-made
  `residuals_appendix.md` renders this table; fold it in rather than re-deriving. An un-reverted residual is a
  FLAGGED disclosure, never a silent omission.
- **`report/CONVERSION_KIT.md` / `.json`** (the close-time Operator Conversion Kit, D1) — every candidate that
  is exactly ONE operator action from CONFIRMED: each `blocked:needs-enablement` coverage class, each `blocked`
  verdict, and each `open-proof-gap` rejection, paired with the SINGLE operator action that unlocks it (capture
  THIS one request / provision identity B with role X / set an OOB collaborator / connect a browser backend /
  run THIS one `id`-style command) and the EXACT replay/readback that then confirms it. It is produced
  automatically at close (`scripts/close.py` → `conversion_kit.surface`) whenever there is anything convertible,
  and is read-only (adds no attack capability). Hand the kit to the operator ALONGSIDE the report as the
  prioritized "recover this output" task list — it is the counterpart to the Coverage & Limitations gaps:
  Limitations says what was not reached, the Conversion Kit says how to reach it with one action each.

Render it as a table (Surface / category · Status · Reason · "absence ≠ assurance" note) led by the one-line
caveat: **absence of a finding on an untested, blocked, or inconclusive surface is NOT proof that it is secure —
it means it was not (fully) assessed; recommend a re-test of the un-reached surface.** This is also enforced:
`verify_completion.py --engagement` HARD-FAILS a report over an unaccounted category / untested routed surface,
so the section reflects a ledger that already passed the gate (nothing left silently open).

### Disproved candidates — the ruled-out appendix
An **appendix** listing candidates that were investigated and **ruled out WITH evidence** — the `rejected`
findings across every `<skill>/findings.json` whose `review.rejection_class` is `false-positive` (disproved) or
`open-proof-gap` (undemonstrable), EXCLUDING `duplicate` / `out-of-scope` (those are merge/scope bookkeeping, not
interesting ruled-outs). For each: the candidate (class + locus), why it was raised, and the **disproof** — the
negative control / in-path control / well-formed-re-send that ruled it out (`counterevidence.md` three closure
states). This shows the assessment's rigor (the hunt argued the opposing case, per the executor-side
counterevidence pass + the `*-verify` gauntlets) and distinguishes "we looked and it's safe (with evidence)"
from "we didn't look." Keep it terse — one row per ruled-out candidate; it is an appendix, not a second report.
Never list a `rejected` candidate as if it were a confirmed finding.

## Retest / scan-diff  (finding-level delta vs a prior assessment)
For a retest or a recurring assessment, diff this engagement's consolidated findings against a prior baseline
to answer, mechanically, what is **new / fixed / unchanged / severity-changed** since last time:

```
python scripts/scan_diff.py --baseline <prior/findings_consolidated.json> --engagement <dir> \
       --out <dir>/report/scan_diff.json --md <dir>/report/scan_diff.md     # --html optional
```

Identity is dedup.py's `canonical_key` (asset-host + normalized endpoint/param + vuln-class — the SAME key
the cross-agent de-dup uses), so a re-worded title or a re-ordered query string is NOT mistaken for a new
bug. The JSON report (schema `skills/_contract/scan_diff.schema.json`) carries a `summary` with a
**net_delta** (new − fixed) plus per-category rows. Fold the one-line summary into the executive summary's
**"changes since last assessment"** line (step 5); the full table feeds the engagement-docs `retest.md`
deliverable.
