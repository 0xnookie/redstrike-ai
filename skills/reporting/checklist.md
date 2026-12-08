# Reporting — completion ledger
# `- [ ]` = NOT done, MUST be re-run · `- [x]` = done.

## Collect
- [ ] All <engagement>/*/findings.json collected
- [ ] Filtered to review.verdict == accepted ONLY
- [ ] De-duped across agents (same root cause merged)

## Build
- [ ] Severity/CVSS normalized; ordered Critical→Info
- [ ] Per-finding writeups (CVSS, asset, evidence refs, reproduction, impact, remediation, CWE/WSTG/ATT&CK)
- [ ] Reproduction/Evidence EMBED the real artifacts as FENCED code blocks (request_response/tool_output/log/poc_script read from disk + reproduction commands) → dark command window; NEVER fabricated; missing ref skipped; secrets redacted; long lines soft-wrapped + oversized blocks page-split (see SKILL §Reproduction & evidence rendering)
- [ ] Executive summary (scope, dates, risk posture, headline findings)
- [ ] (if `target_model.json` present) Value-as-impact CONTEXT annotated by `render_report.py` — "Affected asset value" note on matched findings + exec "Crown-jewel coverage" block; CONTEXT ONLY — it NEVER changed any finding's CVSS/VRT/severity or the risk ordering (absent model ⇒ byte-identical report)
- [ ] Coverage & Limitations section rendered (skipped/blocked/pending categories + untested-surface gaps + blocked hosts; "absence ≠ assurance")
- [ ] Disproved-candidates appendix rendered (rejected false-positive / open-proof-gap candidates, with the disproof)
- [ ] Redacted secrets kept redacted

## Emit
- [ ] findings_consolidated.json
- [ ] report.md
- [ ] summary.md
- [ ] TERMINAL deliverable packaged — `render_report.py --format pdf` → `report/package/report.pdf` (PDF ONLY; no .docx / .html delivered)
- [ ] /REVIEW SKILL passes

## Optional (non-blocking — default off; skip cleanly when not requested)
- [ ] (if `reporting.export_formats: true`) report/exports/findings.sarif + report/exports/junit.xml  (`scripts/export_formats.py`)
- [ ] (if a prior baseline is supplied) report/scan_diff.json + exec-summary "changes since last assessment" line  (`scripts/scan_diff.py`)
