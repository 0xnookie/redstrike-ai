# Engagement Docs

> DOCUMENTATION skill — writes the full client-ready deliverable suite for an engagement:
> **Rules of Engagement (RoE)** (pre-engagement) and the formal **pentest report** + **attestation** +
> **retest template** (post-engagement). Consumes `scope.yaml` + the ACCEPTED findings (from `reporting`).
> Emits documents, not findings → `review.md` only, no `verify.md`.
> **Each document is DELIVERED as a rendered professional PDF — PDF ONLY** (no `.docx` / `.html` delivered;
> the renderer still supports them as a CI-safe fallback, but the delivery does not emit them), produced from
> its markdown by `scripts/render_report.py --format pdf` (the packaging step) — the deliverable is the
> rendered PDF FILE, NEVER a raw markdown dump and NEVER a "Claude artifact" / inline HTML page.

## Interview
- **STEPS:** determine mode (pre/post) → gather engagement metadata from scope.yaml → [pre] write RoE + scope + authorization → [post] ingest accepted findings → write executive summary → detailed findings → risk summary + remediation roadmap → appendices → attestation + retest template → review.
- **TOOLS:** `jq` over the engagement dirs, `refs/doc_templates.md`.
- **GOAL:** Produce the professional engagement documents — a RoE that scopes and authorizes the test, and a full report (exec summary → detailed findings → remediation → appendices) plus an attestation letter and a retest template — client-ready, factual, accepted-findings-only. Done = checklist `- [x]`, review passes.
- **OUTPUT:** `RoE.md`, `report.md`, `attestation.md`, `retest.md`, `summary.md`, `logs/` — each markdown document then packaged into `report/package/<doc>.pdf` (the rendered professional deliverable; **PDF only**, no `.docx` / `.html`) via `scripts/render_report.py --format pdf`.
- **DATA / RAG:** inputs = `scope.yaml` (client, dates, scope, contacts, RoE) + `<engagement>/report/findings_consolidated.json` (accepted findings from `reporting`). `refs/` = `doc_templates.md`. Chains FROM `scope.yaml` (pre) + `reporting` (post); terminal (to the human).
- **DECOMPOSITION:** n/a (documentation skill).

## Goal
Produce the engagement deliverable suite (RoE + report + attestation + retest), each DELIVERED as a rendered
professional PDF (not a raw markdown dump, not a Claude artifact).
DONE = `checklist.md` all `- [x]` · `review.md` PASS (all docs exist, non-zero; report reflects only accepted
findings) · the requested documents are packaged to `report/package/<doc>.pdf` (PDF only) via
`scripts/render_report.py --format pdf` (§Document packaging): the RoE at engagement start, the report + attestation +
retest at the end.

## What do we want
- **RoE** — engagement overview, authorization, in/out scope, testing windows, contacts + escalation, emergency/kill-switch procedures, restrictions (no DoS, data handling), deliverables, sign-off block
- **Report** — title page; executive summary (non-technical: scope, dates, risk posture, severity counts, headline findings); the **Assurance & Coverage** clause (below); methodology (PTES / OWASP WSTG / MITRE ATT&CK); detailed findings (per finding: severity + CVSS + CWE/OWASP/ATT&CK + asset + description + reproduction + evidence refs + impact + remediation + references); risk summary; prioritized remediation roadmap; appendices (tools, scope, out-of-scope notes)
- **Attestation** — a short letter: what was tested, when, by whom, overall posture (for compliance/third parties) — **grounded in the Assurance & Coverage clause** (the posture line must match measured coverage, never overstate it)
- **Assurance & Coverage (MACHINE-FILLED — required in the report + attestation)** — a factual coverage statement sourced ONLY from the engagement's own machine artifacts, never narrated: pull from `coverage_ledger.json`, `reviews/recall_audit.verdict.json`, and `runtime/diagnostics.json`. It states:
  - **Surface tested / total** — tested vs discovered surfaces (from `surface_ledger.json` when present; else the coverage ledger's attempted vs routed categories).
  - **Categories run / accepted / blocked / skipped** — counts by `coverage_ledger.json` category `status` (attempted, blocked, skipped, n/a, pending), with each skip's stated reason.
  - **Open-proof-gap count** — findings carried as `rejection_class: open-proof-gap` + any recall gaps the recall-audit verdict left `BLOCKED`/open — real-looking but undemonstrated here, reported as caveats, never silently dropped.
  - **Run outcome** — `runtime/diagnostics.json` latest run `outcome` (`produced-findings` / `clean-tested` / `degraded-empty` / `failed`) + its `degraded_reason` when degraded.
  - **Hard rule (enforced by `verify_completion.py --engagement`, R4):** a deliverable must NOT assert a clean/hardened/secure posture ("hardened", "held the line", "no vulnerabilities/findings", "secure posture", …) while the recall-audit verdict has UNADJUDICATED gaps OR the run outcome is `degraded-empty`/`failed`. An incomplete or degraded run is reported AS SUCH in this clause — it is not a clean bill of health. The deliverable-consistency gate HARD-fails that contradiction once a report exists.
- **Retest** — a template to record remediation verification per finding, plus a **"changes since last
  assessment"** section machine-filled from `report/scan_diff.json` (`scripts/scan_diff.py` — new / fixed /
  unchanged / severity-changed vs a prior baseline, net delta); omit that section on a first assessment.
  For a TRUE one-click retest of a single finding, `redstrike retest <engagement> <finding-id>` re-runs that
  finding's owning class executor + its `<class>-verify` reviewer against the recorded locus and writes a
  per-finding verdict `retest/<finding-id>.verdict.json` (still-open-fresh-evidence / fixed / changed) + a
  `retest/<finding-id>.scan_diff.json`; when present it also machine-fills `engagement-docs/retest.md` with
  the retest verdict + the one-finding diff, which `scripts/render_report.py --doc-type retest` then packages

## Steps  (action · tool · output)
1. Determine mode (pre-engagement = RoE; post = full suite) + gather metadata from `scope.yaml` · read · (context)
2. **[pre]** Write the RoE (scope + authorization + RoE restrictions + contacts + windows) · `refs/doc_templates.md` · `RoE.md`
2b. **[pre] Package the RoE as the professional deliverable** — `python scripts/render_report.py --engagement <dir> --doc-type roe --format pdf [--brand brand.json]` → `report/package/RoE.pdf` (**PDF only**; no `.docx` / `.html` delivered). The deliverable is the rendered PDF (reportlab installed in the delivery environment), NEVER the raw markdown or a Claude artifact · `scripts/render_report.py` · `report/package/RoE.pdf`
3. **[post]** Ingest accepted findings (`findings_consolidated.json`; `review.verdict == accepted` only) · `jq` · (in memory)
4. Write the executive summary (non-technical + severity counts + headline findings) · synth · `report.md`
4b. **Fill the Assurance & Coverage clause** (surfaces tested/total · categories run/accepted/blocked/skipped · open-proof-gap count · run outcome) — read `coverage_ledger.json` + `surface_ledger.json` + `reviews/recall_audit.verdict.json` + `runtime/diagnostics.json`; NEVER assert a clean/hardened posture over an unadjudicated recall gap or a degraded/failed run · `jq` · `report.md`
5. Write detailed findings (per-finding template, risk-ordered) + risk summary + remediation roadmap + appendices · `refs` · `report.md`
6. Write the attestation letter (posture line grounded in the Assurance & Coverage clause) + the retest template; when a prior baseline exists, fill the retest's **"changes since last assessment"** section from `report/scan_diff.json` (`scripts/scan_diff.py`) · `refs` · `attestation.md`, `retest.md`
6b. **[post] Package the professional deliverable suite** — render the report + attestation + retest (and the RoE if not already packaged) into client-grade documents: `python scripts/render_report.py --engagement <dir> --doc-type all --format pdf [--brand brand.json]` → `report/package/{report,RoE,attestation,retest}.pdf` (**PDF only**; no `.docx` / `.html` delivered). The `attestation` renders as a formal LETTER (letterhead + date + addressee + signature block); `report`/`RoE`/`retest` as structured documents. The markdown stays the SOURCE OF TRUTH; the deliverable is the rendered PDF FILE(S), NEVER a raw markdown dump or a Claude artifact · `scripts/render_report.py` · `report/package/*.pdf` · §Document packaging
7. Emit a short index/summary of produced docs (markdown + rendered package paths) · synth · `summary.md`
8. /REVIEW SKILL · `review.md`

## Tools
- `jq` over the engagement dirs, `refs/doc_templates.md`

## Inputs
- `scope.yaml` (client, dates, scope, contacts, RoE); `<engagement>/report/findings_consolidated.json` (post)
- **Assurance & Coverage sources:** `coverage_ledger.json`, `surface_ledger.json`, `reviews/recall_audit.verdict.json`, `runtime/diagnostics.json`
- `refs/doc_templates.md`

## Outputs
`RoE.md` · `report.md` · `attestation.md` · `retest.md` · `summary.md` · `logs/`
**Rendered professional deliverables (the client-facing documents, PDF ONLY):** `report/package/RoE.pdf`
(pre) and `report/package/{report,attestation,retest}.pdf` (post) — produced from the markdown by
`scripts/render_report.py --format pdf` (§Document packaging). The rendered PDF FILE(S) are the deliverable,
not the markdown; `.docx` / `.html` are not delivered.

## Document packaging  (the rendered professional deliverable — `scripts/render_report.py`)
Every document in the suite is handed over as a branded, paginated PROFESSIONAL DOCUMENT FILE — a real
client-grade PDF — **NOT** a raw markdown dump and **NEVER** a "Claude artifact" / inline HTML page served in
a chat. The markdown written by this skill (`RoE.md` / `report.md` / `attestation.md` / `retest.md`) is the
**SOURCE OF TRUTH**; `scripts/render_report.py` is a packaging layer that only re-flows it into the deliverable.

**Delivery is PDF ONLY** — render with `--format pdf`; do NOT also emit / deliver `.docx` or `.html`. (The
renderer still *supports* HTML + DOCX as CI-safe fallbacks — see the Dependency policy below — but the
delivery does not produce them.)

```
# one document (PDF only):
python scripts/render_report.py --engagement <dir> --doc-type roe         --format pdf [--brand brand.json]
python scripts/render_report.py --engagement <dir> --doc-type attestation --format pdf [--brand brand.json]
python scripts/render_report.py --engagement <dir> --doc-type retest      --format pdf [--brand brand.json]
# the whole suite at once (report + RoE + attestation + retest):
python scripts/render_report.py --engagement <dir> --doc-type all         --format pdf [--brand brand.json]
# -> report/package/{report,RoE,attestation,retest}.pdf
```

- **Per-document layout:** `report` / `roe` / `retest` render as **structured documents** (cover page +
  table of contents + numbered sections); `attestation` renders as a formal **letter** (letterhead + date +
  addressee placeholder + signature block). The renderer auto-locates each doc-type's markdown under the
  engagement (`engagement-docs/<doc>.md`, …).
- **Generic letterhead / branding (configurable, no real brand hard-coded):** the firm name, letterhead,
  colours, and the letter's `letter_addressee` / `letter_signatory` are placeholders overridden via
  `--brand brand.json` (the `BrandConfig` mechanism). Nothing names a real firm.
- **Dependency policy (stdlib-first; CI-safe — renderer capability, not the delivered set):** the renderer's
  HTML + DOCX branches are pure stdlib (available as the CI-safe fallback); PDF uses the **optional `reportlab`**
  library, imported lazily; when it is absent the renderer **degrades gracefully** — it prints an "install
  reportlab for native PDF" note and writes the print-ready **HTML fallback** (which a browser prints to a
  paginated PDF), still exiting 0. All content is HTML/XML-escaped (injection-safe). **The DELIVERY passes
  `--format pdf`** (reportlab is installed in the delivery environment), so the handed-over deliverable is the
  native `.pdf` only — the HTML/DOCX branches stay as the fallback but are not delivered.

## Phases
- **Phase 1 (pre-engagement):** RoE + scope + authorization, packaged to `report/package/RoE.pdf` (PDF only).
- **Phase 2 (post-engagement):** full report + attestation + retest from accepted findings, packaged to
  `report/package/{report,attestation,retest}.pdf` (PDF only).

## Safety
Factual + accepted-only: the report includes ONLY `accepted` findings (never `rejected`/`needs-evidence`),
and states only what the engagement actually tested/found. Keep redacted secrets redacted. The RoE encodes
AUTHORIZATION from `scope.yaml`/the client — do NOT fabricate authorization; if scope/authorization is
missing, flag it, don't invent it. Deliverables are DRAFTS for the human to finalize + sign; the engagement
dir is the audit trail. Never overstate severity or impact beyond the evidence.
**Posture must match measured recall (R4):** the Assurance & Coverage clause is machine-filled from the
engagement's own artifacts, and a clean/hardened/secure posture claim is forbidden while the recall-audit
verdict has unadjudicated gaps or the run was `degraded-empty`/`failed`. An incomplete/degraded run is
reported as such — `verify_completion.py --engagement` HARD-fails the deliverable that narrates "hardened"
over a contradicting coverage signal once a report exists (empty/degraded ≠ clean).
