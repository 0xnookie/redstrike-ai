# Bug Bounty — completion ledger
# `- [ ]` = NOT done, MUST be re-run · `- [x]` = done.

## Scope
- [ ] Program scope + rules parsed → program_scope.json + scope.yaml
  - [ ] in-scope assets
  - [ ] exclusions (DoS / social-eng / disallowed automation)
  - [ ] rate limits + allowed vuln classes
  - [ ] neutral `program_tier` (flagship/standard/emerging) recorded into the scope projection — ORDER-only value prior for target_model.py (NO $ figure, NO platform name; never skips a class or lowers the floor)

## Hunt (orchestrated, gated)
- [ ] Recon run (js-analysis + discovery)
- [ ] Prioritized hunt plan (cve-intelligence + program focus)
- [ ] Matching vuln agents run — each mechanical-gated + reviewer-accepted
- [ ] Attack chains composed (attack-chain-discovery)
- [ ] Triage/de-dupe (program known issues + internal dupes)

## Package
- [ ] Only accepted, in-scope, non-duplicate findings kept
- [ ] reporting run; per-finding submission drafts in submissions/
  - [ ] each submission meets the report-quality bar (refs/report_quality.md): specific title · complete repro · expected-vs-actual · earned impact/severity · proof (req/resp, screenshot, benign PoC) · clean formatting · signal-only
- [ ] summary.md
- [ ] /REVIEW SKILL passes  (submissions are DRAFTS — a human sends them)
