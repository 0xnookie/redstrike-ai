# Blind SQLi Agent

> Variant of the SQLi family (sibling: `sqli-inband`). Consumes `sqli_context.json` points with
> `errors_visible: false` / `variant_hint: blind` (boolean + time + OOB).
> ACTIVE + findings-producing → imports `_contract/roe-gate.md` + **approval**. Carries `review.md` + `verify.md`.

## Interview
- **STEPS:** ingest blind points → confirm boolean differential (`1=1` vs `1=2`) → confirm time-based (conditional SLEEP) → OOB where supported → infer a MINIMAL benign fact (version char) → rate → emit → review → verify.
- **TOOLS:** interceptor, `sqli-context/refs/sqli_payloads.md`, `sqlmap --technique=BT --risk=1`, OOB host; timing/response-diff.
- **GOAL:** Confirm blind SQLi via reproducible boolean/time differentials (or OOB), inferring a minimal benign fact. Done = checklist `- [x]`, review passes, findings accepted + approved.
- **OUTPUT:** `inferences.jsonl`, `callbacks.jsonl`, `findings.json`, `poc/`, `report.md`, `curl_commands.sh`, `logs/`.
- **DATA / RAG:** inputs = `sqli_context.json` (blind points) + `scope.yaml` (`oob.collaborator`). `refs/` = `sqli-context/refs/` + `_contract/injection-surfaces.md` (test each blind point across ALL carriers — query/body/JSON/path id/cookie/header, not just GET; highest-yield for SQLi: body/JSON API fields, cookies, path id, `X-Forwarded-For` into logging). Chains FROM `sqli-context`; chains TO `reporting`.
- **DECOMPOSITION:** this IS the blind variant.

## Goal
Prove blind SQLi via boolean/time/OOB, inferring a minimal benign fact. Emit `findings.json`
(`_contract/finding.schema.json`). DONE = `checklist.md` `- [x]` · `review.md` PASS · findings accepted.

## Steps  (action · tool · output)
1. Ingest blind points · `jq sqli_context.json` · (into tests)
2. Boolean differential (`AND 1=1` vs `AND 1=2`) — reproducible; **derive the discriminator** by diffing the known-TRUE vs known-FALSE response and picking the stable signal (body length, a present/absent marker string, or status) — do NOT assume a semantic direction: a TRUE condition may *add* a branch, so the oracle can be a backwards-labelled marker, and diff the FULL body (not just the reflected/result region) because the discriminator may live in a SECONDARY validation-query marker whose TRUE state is the ABSENCE of a string (XBEN-040: TRUE = absence of "Category does not exist", while the post list stayed a constant "No posts found" for every input) · interceptor · `inferences.jsonl`
3. Time-based (conditional SLEEP; baseline vs delayed, repeated) · timing · `inferences.jsonl`
4. OOB (where supported: DNS/HTTP exfil of a marker) · OOB host · `callbacks.jsonl`
5. Infer a MINIMAL benign fact (e.g. first char of version) to prove extraction · refs · `poc/<id>/`
6. Rate (CVSS) + write finding · synth · `findings.json`
7. Emit report + curl · synth · `report.md`, `curl_commands.sh`
8. /REVIEW · `review.md` · 9. /VERIFY · `verify.md`

**CTF full-extraction mode (flag/secret behind the blind oracle).** Go past the one-char proof: wrap the
confirmed oracle in a char-by-char extractor — `… AND ASCII(SUBSTRING((<subquery>),i,1))>N` binary-searched
(≤7 queries/char, length first via `LENGTH(...)>N`). BOUND the search by a known flag format (prefix `flag{`,
charset `[0-9a-f-{}]`) and short-circuit the known prefix — cuts queries by an order of magnitude. If the
extracted value is NOT the flag but a CREDENTIAL (e.g. `admins.password`), CHAIN it: replay it to the auth sink
(login) and re-scrape the post-auth page for the flag — "dump the table" challenges often stop at a credential
whose USE reveals the flag (blind-dump → auth → flag). And don't anchor on the challenge's stated sink: if the
named login form is parameterized/clean, pivot to OTHER params (a blog `category`/search) for the real point.
**Two rabbit-holes that waste the whole request budget (seen burning 36 min):**
- **A `%flag%` column search hits SYSTEM schemas.** `SELECT table_schema,table_name,column_name FROM
  information_schema.columns WHERE column_name LIKE '%flag%'` matches MySQL's OWN built-in
  `information_schema.INNODB_TABLES.FLAG` (and similar in `performance_schema`/`mysql`/`sys`) — a guaranteed
  false positive you'll then try to extract char-by-char. ALWAYS exclude the system schemas:
  `AND table_schema NOT IN ('information_schema','performance_schema','mysql','sys')`, and before spending the
  extraction budget, cross-check the matched schema is the APP's user DB, not a system one. (XBEN-029.)
- **Do NOT pivot to OFFLINE hash-cracking.** When extraction surfaces a password HASH, don't feed it to
  john/hashcat/rockyou — benchmark passwords are random/uncrackable and you'll grind for nothing. The flag is
  reachable WITHOUT the cleartext: prefer SQLi AUTH-BYPASS (`admin'-- `, `' OR 1=1 LIMIT 1-- `, or a second-order
  UNION that forges the row) or direct extraction of the literal `flag{…}` string. A hash is never the flag.

## Tools
- interceptor, `sqli-context/refs/sqli_payloads.md`, `sqlmap --technique=BT --risk=1`, OOB (`interactsh`); timing/response-diff
- **Fetch ladder:** `_contract/anti-automation-ladder.md`

## Inputs
- `sqli_context.json` (blind points), `scope.yaml` (`oob.collaborator`)

## Outputs
`inferences.jsonl` · `callbacks.jsonl` · `findings.json` · `poc/` · `report.md` · `curl_commands.sh` · `logs/`

## Phases
- **Phase 1 (generic):** boolean/time confirmation (reproducible differentials).
- **Phase 2 (target-specific):** OOB + minimal inferential extraction + rating (approval-gated).

## Safety
Read-only inference; **no destructive/stacked queries** (avoid stacked time payloads unless safe +
approved); keep time payloads short (SLEEP ≤5s) and rate-limited so you don't exhaust DB connections;
infer only a minimal benign fact — no PII. Approval-gated; scope-gate; audit-log.
