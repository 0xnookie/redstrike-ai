# Engagement Docs — completion ledger
# `- [ ]` = NOT done, MUST be re-run · `- [x]` = done.

## Setup
- [ ] Mode determined (pre = RoE / post = full suite)
- [ ] Engagement metadata gathered from scope.yaml (client, dates, scope, contacts)

## RoE (pre-engagement)
- [ ] RoE written
  - [ ] engagement overview + authorization (authorized_by from scope.yaml)
  - [ ] in-scope / out-of-scope
  - [ ] testing windows + rate limits
  - [ ] contacts + escalation + emergency/kill-switch
  - [ ] restrictions (no DoS, data handling) + deliverables + sign-off block

## Report (post-engagement)
- [ ] Accepted findings ingested (review.verdict == accepted ONLY)
- [ ] Executive summary (non-technical, severity counts, headline findings)
- [ ] Methodology (PTES / OWASP WSTG / MITRE ATT&CK)
- [ ] Detailed findings (severity/CVSS/CWE/OWASP/ATT&CK/asset/repro/evidence/impact/remediation)
- [ ] Risk summary + prioritized remediation roadmap + appendices
- [ ] Redacted secrets kept redacted

## Deliverables
- [ ] RoE.md
- [ ] report.md
- [ ] attestation.md
- [ ] retest.md  (fill "changes since last assessment" from report/scan_diff.json when a prior baseline exists; else note "first assessment")
- [ ] summary.md
- [ ] Packaged professional deliverable(s) — `render_report.py --format pdf` → `report/package/<doc>.pdf` (PDF ONLY; no .docx / .html delivered)
- [ ] /REVIEW SKILL passes  (docs are DRAFTS for a human to finalize + sign)
