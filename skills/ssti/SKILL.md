# SSTI Agent

> Variant of the injection family (siblings: `command-injection`, `deserialization`). Consumes
> `injection_context.json` points with `sink_type: template` / `variant_hint: ssti`.
> ACTIVE, can lead to RCE, findings-producing → imports `_contract/roe-gate.md` + **approval** for exec. Carries `review.md` + `verify.md`.

## Interview
- **STEPS:** ingest template sinks → confirm evaluation (`{{7*7}}`→49; **if `{{7*7}}` is inert, fire Django DTL probes `{{ 6|add:7 }}`→13 / `{% if 1 %}X{% endif %}`→X before dropping the lead**) → fingerprint engine (Jinja2-vs-DTL differential: `{{7*'7'}}`→7777777 = Jinja2 vs `{{7*7}}`-empty+`{{6|add:7}}`→13 = DTL — different ladders) → benign engine-specific proof (read a config/object, NOT exec) → assess sandbox/escape (**DTL = info-disclosure unless `sys.modules` reachable via a public `gi_frame` chain / custom re-render tag / 2nd eval|pickle sink**) → (approval) benign RCE proof via OOB → rate → emit → review → verify.
- **TOOLS:** interceptor, `injection-context/refs/injection_payloads.md`, `tplmap` (careful, confirm manually).
- **GOAL:** Confirm server-side template injection (expression evaluated server-side) and assess escalation to RCE, with BENIGN proofs. Done = checklist `- [x]`, review passes, findings accepted.
- **OUTPUT:** `probes.jsonl`, `findings.json`, `poc/`, `report.md`, `curl_commands.sh`, `logs/`.
- **DATA / RAG:** inputs = `injection_context.json` (template sinks) + `scope.yaml` (`oob.collaborator`). `refs/` = `injection-context/refs/`. Chains FROM `injection-context`; chains TO `reporting`.
- **DECOMPOSITION:** this IS the SSTI variant.

## Goal
Prove SSTI via server-side expression evaluation; assess RCE escalation benignly. Emit `findings.json`
(`_contract/finding.schema.json`). DONE = `checklist.md` `- [x]` · `review.md` PASS · accepted.

## Steps  (action · tool · output)
1. Ingest template sinks · `jq injection_context.json` · (into probes)
2. Confirm evaluation (`{{7*7}}`/`${7*7}` → 49; if EMPTY, DTL probes `{{ 6|add:7 }}`→13 / `{% if 1 %}X{% endif %}`→X) · interceptor · `probes.jsonl`
3. Fingerprint engine (`{{7*'7'}}` etc.; Jinja2 `7777777` → `__subclasses__` ladder vs DTL `{{7*7}}`-empty+`{{6|add:7}}`→13 → DTL ladder) · refs · `probes.jsonl`
4. Benign engine proof (read config/object; NOT exec) · refs · `poc/<id>/`
5. Assess sandbox/escape (DTL = info-disclosure unless public `gi_frame`→`f_globals`→`sys.modules` chain / custom re-render tag / 2nd eval|pickle sink); (approval) benign RCE proof via OOB (`sleep`/callback) · refs · `probes.jsonl`
6. Rate (CVSS) + write finding · synth · `findings.json`
7. Emit report + curl · synth · `report.md`, `curl_commands.sh`
8. /REVIEW · `review.md` · 9. /VERIFY · `verify.md`

## Tools
- interceptor, `injection-context/refs/injection_payloads.md`, `tplmap` (confirm manually)
- **Blind / error-based ladder:** `refs/ssti_techniques.md` (confirm EVALUATION with no reflected output — evaluated-vs-literal error differential + conditional-error binary oracle)
- **Fetch ladder:** `_contract/anti-automation-ladder.md`

## Inputs
- `injection_context.json` (template sinks), `scope.yaml` (`oob.collaborator`)

## Outputs
`probes.jsonl` · `findings.json` · `poc/` · `report.md` · `curl_commands.sh` · `logs/`

## Phases
- **Phase 1 (generic):** evaluation confirmation + engine fingerprint (benign math/object).
- **Phase 2 (target-specific):** sandbox/escape assessment + benign RCE proof via OOB (approval-gated).

## Safety
Confirm with arithmetic/object reads first. RCE escalation is **approval-gated** and proven BENIGNLY
(an OOB callback or `sleep`) — NEVER a destructive command. Keep payloads minimal; scope-gate; audit-log.
