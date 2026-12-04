# Report template + standards
# CVSS scoring, evidence standards, severity table, executive-summary + per-finding structure.
# This markdown is the SOURCE OF TRUTH; the TERMINAL deliverable is the branded professional document rendered
# from it by scripts/render_report.py (`--engagement <dir> --format pdf`) -> report/package/report.pdf.
# The deliverable is that rendered FILE (a client-grade PDF) — PDF ONLY (no .docx / .html delivered),
# never a raw markdown dump, never a Claude artifact.

## Severity (CVSS 3.1 base → rating)
| Rating | CVSS | Meaning |
|---|---|---|
| Critical | 9.0–10.0 | immediate, severe (RCE, auth bypass, full data compromise) |
| High | 7.0–8.9 | significant (SQLi, SSRF-internal, account takeover) |
| Medium | 4.0–6.9 | moderate (reflected XSS, CSRF, info leak) |
| Low | 0.1–3.9 | limited (missing header with a path, open redirect) |
| Info | 0.0 | best-practice / hardening |

Every finding carries a CVSS vector (the reviewer recomputed it). Do not invent scores.

## Executive summary (non-technical)
- Engagement scope + dates + methodology (PTES / OWASP WSTG).
- Overall risk posture (1–2 sentences) + a count table by severity.
- Headline findings (top 3–5, business impact in plain language).

## Per-finding structure
(outer fence is 4 backticks only to display the inner 3-backtick blocks literally)
````
### [SEVERITY] <Title>   (RS-YYYY-NNN)
- CVSS: <vector> (<score>)   | CWE: <id>  | WSTG: <id>  | ATT&CK: <ids>
- Affected: <asset/endpoint>
- Summary: <one paragraph, what + why it matters>
- Reproduction:
  1. ...
- Evidence: <refs into the vault — request/response, screenshot, PoC>
- Impact: <business impact>
- Remediation: <specific, actionable fix + references>
- Captured evidence & proof-of-concept artifacts:     <-- EMBED the REAL artifacts, each a FENCED block
```Reproduction · commands
$ <the real curl/docker/http command that was run>    <-- a leading `$ ` renders as a green prompt
```
```Captured request / response · <evidence file>
<the VERBATIM contents of the request_response / tool_output / log file, read from disk>
```
```Proof-of-concept · <poc file>
<the ACTUAL poc/*.sh or poc/*.py script content>
```
````

Each fenced block renders as a DARK "command window" (green `$` prompt + a header-bar label from the fence
info-string). EMBED the real `request_response` / `tool_output` / `log` / `poc_script` artifacts (read from disk)
and the real reproduction commands — **never paraphrase them in prose, never fabricate a request/response or
terminal session**. Missing ref → skip it. Redact secrets. Soft-wrap long lines (~90 cols) and split an oversized
block into page-safe parts (`… · part k/N`) — prefer completeness for PoCs. See SKILL.md §Reproduction & evidence
rendering.

## Rules
- Accepted findings only (`review.verdict == accepted`). No rejected/tentative items as confirmed.
- De-dupe: one root cause = one finding (note all agents/paths that found it).
- Order Critical → Info.
- Reproduction/Evidence EMBED the real captured artifacts as fenced dark-terminal blocks (read from disk); NEVER fabricate a request/response or terminal session; missing ref → skip.
- Keep redacted secrets redacted; mask credential-shaped tokens in embedded artifacts; reference evidence, don't paste raw secrets.
- Remediation is specific and testable (not "sanitize input").

## Coverage & Limitations (MANDATORY — absence of a finding is NOT proof of absence)
Renders what was NOT fully tested, from `coverage_ledger.json` + `surface_ledger.json` + `runtime/diagnostics.json`
(see SKILL.md §Coverage & Limitations). Lead with the caveat, then the table.

```
### Coverage & Limitations
> Absence of a finding on an untested, blocked, or inconclusive surface is NOT proof that it is secure — it
> means that surface was not (fully) assessed. A re-test of the un-reached surface is recommended.

| Surface / category | Status | Reason | Note |
|---|---|---|---|
| <category id>        | skipped      | <recorded reason>                 | not assessed |
| <category id>        | blocked      | <environment/precondition blocker>| inconclusive |
| <host>               | transport-blocked (WAF, block_rate <x>%) | gateway blocked the probes | inconclusive, not "no issues" |
| <param id@/path>     | untested-surface | discovered by <feeder>, tested by no executor | recall gap |
| <finding/candidate>  | open-proof-gap | real-looking, undemonstrable here (<why>) | carried as a known gap |
```

## Disproved candidates (MANDATORY appendix — ruled out WITH evidence)
Renders the `rejected` candidates whose `review.rejection_class` is `false-positive` or `open-proof-gap` (NOT
`duplicate`/`out-of-scope`), from each `<skill>/findings.json`. Shows what was considered and how it was ruled
out — rigor, not noise. One row per candidate; never presented as a confirmed finding.

```
### Appendix: Disproved candidates
| Candidate (class @ locus) | Why raised | Disproof (the evidence that ruled it out) | Closure |
|---|---|---|---|
| <class> @ <endpoint/param> | <the signal that raised it> | <negative control / in-path control / well-formed re-send> | false-positive |
| <class> @ <endpoint/param> | <the signal>                | <why undemonstrable here>                                   | open-proof-gap (known gap) |
```

## Compliance mapping (OPTIONAL — config-gated, default OFF)
When enabled, each finding is stamped with a `compliance` block via a DETERMINISTIC lookup of its
`category.cwe` in `compliance_crosswalk.json` (see SKILL.md §Compliance mapping). Render it as a
**"Compliance Mapping"** appendix: a Finding → CWE → PCI-DSS v4.0 / SOC 2 CC / ISO 27001:2022 table
(engagement-docs `refs/doc_templates.md` Appendix E). Always carry the scope caveat: the mappings are
advisory CWE→control crosswalks, not a certified audit. Off ⇒ no `compliance` block and no appendix.
