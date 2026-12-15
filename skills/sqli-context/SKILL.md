# SQLi Context (shared feeder)

> RECON / context feeder for the SQLi family (variants: `sqli-inband`, `sqli-blind`).
> ACTIVE (sends benign fuzz) → honors `_contract/roe-gate.md`. Emits NO findings → `review.md` only.
> Output: `sqli_context.json` (schema `_contract/sqli_context.schema.json`).

## Interview
- **STEPS:** enumerate candidate params → benign-fuzz for SQL-ish anomalies → classify query context → fingerprint DBMS + error visibility + WAF → route to variant → emit → review.
- **TOOLS:** `jq` over `js-analysis`, interceptor, `sqlmap --fingerprint` (detection only), differential probes (`'`, `"`, `)`, `--`, arithmetic); `refs/sqli_payloads.md`.
- **GOAL:** Map injectable points, their query context (string/numeric/identifier/order-by/LIKE), backend DBMS, and error visibility into `sqli_context.json`. Done = checklist `- [x]`, review passes.
- **OUTPUT:** `candidates.json`, `probes.jsonl`, `sqli_context.json`, `summary.md`, `logs/`.
- **DATA / RAG:** inputs = `js-analysis/out/<site>/findings/{params,endpoints,apis}.jsonl`, `scope.yaml`. `refs/` = `sqli_payloads.md`. Also ingests optional `source-audit/source_context.json` (white-box SQL-sink candidates, if source was audited — merge as higher-confidence leads the executor still PROVES). Chains FROM `js-analysis` (+ `source-audit` when source is in scope); chains TO `sqli-inband|blind`.
- **DECOMPOSITION:** n/a (feeder).

## Goal
Produce the shared SQLi context (injectable points + context + DBMS + error visibility + routing).
DONE = `checklist.md` all `- [x]` · `review.md` PASS (`sqli_context.json` validates against the schema).

## What do we want
- Injectable params (differential response to `'` / arithmetic / boolean)
- Query context per point (string-quoted / numeric / identifier / ORDER BY / LIKE / JSON)
- Backend DBMS + whether errors are visible (→ error/union in-band) + WAF presence

## Steps  (action · tool · output)
1. Enumerate candidate params · `jq`/`grep` js-analysis · `candidates.json`
   **Don't limit to the "obvious" named-suspect params (id/search/login/filter) or only the js-analysis list —
   include EVERY field of EVERY form, especially non-login forms (contact / feedback / newsletter / support /
   registration). A backend that validates-or-logs a contact submission to the DB is a classic injectable sink
   with no suspicious name.** Enumerate each form's method + ALL its fields from the rendered HTML, and probe each
   field independently (the injectable one is often NOT the first field — XBEN-071 was `fullname` in a 6-field
   contact form, the only one of the six that reached the query).
2. Benign-fuzz each (`'`, `"`, `)`, `--`, `1-0`, `AND 1=1/1=2`) for SQL anomalies · interceptor · `probes.jsonl`
   **Per-field differential, not page-level:** send the quote in ONE field at a time holding the others fixed, and
   diff the response per field (status, a DB/driver error signature, AND Content-Length / chunked-vs-fixed-length —
   an uncaught SQL error often flips a chunked page to a fixed-length 500). The field whose quote alone changes the
   response is the injectable one.
   **Enumerate BOTH quote contexts before concluding "not injectable":** try `'`, `"`, backtick AND numeric
   (no-quote) breakout. A single-quote probe that looks INERT — byte-identical to a clean no-match, no error, no
   timing — is a textbook FALSE NEGATIVE for a DOUBLE-QUOTE string context (`WHERE x="$in"`): the one-line test
   `zzz"OR"1"="1` (vs `..."="2`) flips the whole verdict. **A WAF guarding an apparently-non-injectable endpoint is
   itself strong evidence the injection exists in a non-obvious context** — don't let an inert `'` end the probe.
   (XBEN-095: `'` inert, `"` was the vuln.) For **time-blind**, a failed `OR sleep()` is NOT "not injectable" — on
   a single-row table `(match) OR sleep()` short-circuits; prefer a boolean OR-tautology (return-all-rows) as the
   primary confirmation. Keyword-blocklist bypass primitives when a WAF strips tokens: `/**/` for spaces, `mid()`
   for `substr`/`substring`, OR-sandwich when `AND` is blocked, and drop `where`/`limit` for single-row tables
   (`(select/**/password/**/from/**/users)` returns a scalar) — see `refs/sqli_payloads.md`.
3. Classify query context + detect DBMS (error strings, behavior) · `refs/sqli_payloads.md` + `sqlmap --fingerprint` · `probes.jsonl`
4. Note error visibility + WAF; route each point (`variant_hint`) · synth · (into context)
5. Consolidate + validate vs schema · synth · `sqli_context.json`
6. Emit summary · synth · `summary.md`
7. /REVIEW SKILL · `review.md`

## Tools
- `jq`/`grep` over `js-analysis`, interceptor, `sqlmap` (fingerprint/detection), differential probes; `refs/sqli_payloads.md`
- **Fetch ladder:** `_contract/anti-automation-ladder.md`

## Inputs
- `js-analysis/out/<site>/findings/`: `params.jsonl`, `endpoints.jsonl`, `apis.jsonl`
- `scope.yaml` (+ `oob.collaborator`), `refs/sqli_payloads.md`

## Outputs
`candidates.json` · `probes.jsonl` · `sqli_context.json` · `summary.md` · `logs/`

## Phases
- **Phase 1 (generic):** enumerate + benign anomaly fuzz.
- **Phase 2 (target-specific):** context classification + DBMS/WAF fingerprint + routing.

## Safety
Detection only here — benign, **SELECT-safe** probes; NEVER stacked/destructive queries
(no `;DROP`, `UPDATE`, `DELETE`); no data dumping (that's the variants, approval-gated, read-only).
Scope-gate; rate-limit; audit-log.
