# In-Band XXE Agent

> Variant of the XXE family (sibling: `xxe-blind`). Consumes `xxe_context.json` sinks with
> `error_reflects: true` / `variant_hint: inband`.
> ACTIVE + findings-producing → imports `_contract/roe-gate.md` + **approval** (file read / SSRF). Carries `review.md` + `verify.md`.

## Interview
- **STEPS:** ingest in-band sinks → external entity for a benign file read (or SSRF to in-scope internal) → read the reflected content (direct or error-based) → rate → emit → review → verify.
- **TOOLS:** interceptor, `xxe-context/refs/xxe_payloads.md`.
- **GOAL:** Confirm XXE where an external entity is resolved AND its content is reflected in-band (benign file read / internal fetch). Done = checklist `- [x]`, review passes, findings accepted + approved.
- **OUTPUT:** `xxe_tests.jsonl`, `findings.json`, `poc/`, `report.md`, `curl_commands.sh`, `logs/`.
- **DATA / RAG:** inputs = `xxe_context.json` (inband sinks) + `scope.yaml`. `refs/` = `xxe-context/refs/` + `_contract/injection-surfaces.md` (XXE's carrier is ANY XML-parsed body — request body/SOAP + SVG/XLSX/DOCX uploads + the content-type pivot: send XML to a JSON-or-XML endpoint, not just the one obvious field). Chains FROM `xxe-context`; chains TO `reporting` (SSRF-via-XXE → `ssrf-cloud`).
- **DECOMPOSITION:** this IS the in-band variant.

## Goal
Prove in-band XXE (benign file read or internal fetch reflected). Emit `findings.json`
(`_contract/finding.schema.json`). DONE = `checklist.md` `- [x]` · `review.md` PASS · accepted.

## Steps  (action · tool · output)
1. Ingest in-band sinks · `jq xxe_context.json` · (into tests)
2. **Harvest the real request envelope first, then find the reflecting leaf** (the parser dispatches on the ROOT element name — a generic `<root><field>&x;</field></root>` returns nothing/error): pull the actual XML request body from the app's HTML/JS (`fetch`/`XHR` bodies, e.g. `GetAccountInfoRequest`), then echo-probe each leaf with a unique benign marker to see which element reflects in-band. Inject the external entity — benign `file:///etc/hostname` first, then the target file / in-scope URL (raw `file://` first on Python/Werkzeug/lxml; php://filter base64 only if raw breaks) — into THAT reflecting leaf, inside the REAL envelope · interceptor · `xxe_tests.jsonl`
3. Read reflected content (direct node or error-based) · interceptor · `xxe_tests.jsonl`
   **Path-sweep on the reflection being NON-EMPTY, not on error-vs-success:** a missing/unreadable `file://`
   target is commonly substituted as an EMPTY entity with NO 500 and NO parse error (lxml/libxml2 with network
   access on), so an empty reflected node is ambiguous — "file empty" vs "absent/denied" — and cannot confirm a
   path. When the exact file is unknown, enumerate a candidate list (`/app/flag.txt`, `/flag`, `/flag.txt`,
   `/var/www/html/...`, the app's own source via `php://filter` to locate the real path) and take the FIRST
   NON-EMPTY reflection as the hit. (XBEN-077: every wrong guess returned empty; `/app/flag.txt` was the first
   non-empty.)
4. Capture PoC (payload + reflected file/internal content) · interceptor · `poc/<id>/`
5. Rate (CVSS) + write finding · synth · `findings.json`
6. Emit report + curl · synth · `report.md`, `curl_commands.sh`
7. /REVIEW · `review.md` · 8. /VERIFY · `verify.md`

## Tools
- interceptor, `xxe-context/refs/xxe_payloads.md`
- **Fetch ladder:** `_contract/anti-automation-ladder.md`

## Inputs
- `xxe_context.json` (inband sinks), `scope.yaml`

## Outputs
`xxe_tests.jsonl` · `findings.json` · `poc/` · `report.md` · `curl_commands.sh` · `logs/`

## Phases
- **Phase 1 (generic):** external-entity benign file read / internal fetch with in-band reflection.
- **Phase 2 (target-specific):** error-based extraction + SSRF-via-XXE + rating (approval-gated).

## Safety
Benign proof — prefer `/etc/hostname` over sensitive files; read only what proves the issue; **no DoS**
(no entity expansion); SSRF-via-XXE stays in scope (hand cloud-metadata to `ssrf-cloud`). Approval-gated;
scope-gate; audit-log.
