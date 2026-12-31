# SSTI — completion ledger
# `- [ ]` = NOT done, MUST be re-run · `- [x]` = done.

## Ingest
- [ ] Template sinks ingested from injection_context.json

## Confirm (benign)
- [ ] Template sink tested across ALL carriers (query/body/JSON/path + `User-Agent`/`Referer` into server-rendered error/email templates) per `_contract/injection-surfaces.md`, not only GET
- [ ] Server-side evaluation confirmed — Jinja2/others `{{7*7}}` -> 49 ; **if `{{7*7}}` renders EMPTY or LITERALLY, fire BOTH: (1) Django DTL probes `{{ 6|add:7 }}` -> 13 / `{% if 1 %}X{% endif %}` -> X AND (2) ERB probe `<%= 7*7 %>` -> 49 BEFORE ruling "not SSTI"** (DTL has no arithmetic; Ruby/Sinatra/Rails use ERB `<%= %>` not `{{ }}`)
- [ ] Engine fingerprinted — Jinja2-vs-DTL differential: `{{7*'7'}}` -> 7777777 = Jinja2 (route to `__subclasses__`/`os.popen` ladder) ; `{{7*7}}` empty + `{{ 6|add:7 }}` -> 13 = Django DTL (route to the DTL escalation ladder)
- [ ] Benign engine proof (config/object read — NOT exec)
- [ ] Sandbox/escape assessed — **DTL = INFO-DISCLOSURE unless `sys.modules` is reachable via a public (non-`_`) `gi_frame`/`f_globals` chain, a custom re-render tag exists, or a 2nd (eval/pickle/yaml) sink is fed; else report info-disclosure, NOT RCE**
- [ ] RCE escalation proven BENIGNLY via OOB/sleep (approval) — if applicable
- [ ] CVSS rated

## Emit
- [ ] findings.json (schema-valid)
- [ ] poc/ per finding
- [ ] report.md
- [ ] curl_commands.sh

## Gates
- [ ] /REVIEW SKILL (mechanical) passes
- [ ] /VERIFY (semantic) — every finding accepted or rejected with reason
