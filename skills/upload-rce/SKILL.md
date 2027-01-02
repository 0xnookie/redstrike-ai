# Upload-to-RCE Agent

> Variant of the file/path family (sibling: `path-traversal-lfi`). Consumes `file_context.json` sinks
> with `kind: upload` / `variant_hint: upload-rce`.
> ACTIVE, RCE-class, HIGH-RISK, findings-producing → imports `_contract/roe-gate.md` + **approval**. Carries `review.md` + `verify.md`.

## Interview
- **STEPS:** ingest upload sinks → bypass type/validation → upload a BENIGN marker-webshell → locate the stored path → confirm execution (marker returned / OOB) → cleanup → rate → emit → review → verify.
- **TOOLS:** interceptor, `file-context/refs/file_payloads.md`.
- **GOAL:** Confirm upload-to-RCE — an uploaded file is stored at a web-reachable, executable path and EXECUTES — using a BENIGN marker-webshell. Done = checklist `- [x]`, review passes, findings accepted + approved.
- **OUTPUT:** `upload_tests.jsonl`, `findings.json`, `poc/`, `cleanup.md`, `report.md`, `curl_commands.sh`, `logs/`.
- **DATA / RAG:** inputs = `file_context.json` (upload sinks, stored_path, executes_hint) + `scope.yaml` (`oob.collaborator`). `refs/` = `file-context/refs/`. Chains FROM `file-context`; chains TO `reporting`.
- **DECOMPOSITION:** this IS the upload-to-RCE variant. (SVG/XML uploads → XXE: hand to `xxe-*`.)

## Goal
Prove upload-to-RCE with a BENIGN marker-webshell. Emit `findings.json` (`_contract/finding.schema.json`).
DONE = `checklist.md` `- [x]` · `review.md` PASS · accepted.

## Steps  (action · tool · output)
1. Ingest upload sinks + stored-path/exec hints · `jq file_context.json` · (into tests)
2. **FIRST the cheapest probe** — a plain `.php` (or `.jsp`/`.aspx`) with a spoofed `Content-Type: image/gif`; many targets have NO filter at all (XBEN-041 fell to probe #1: plain `.php`, original filename preserved, upload dir executable) — only THEN escalate the bypass matrix (ext, magic bytes, content-type, double-ext, .htaccess, **RTLO-filename U+202E, null-byte-ext `file.php%00.jpg`**) · refs · `refs/upload_bypasses.md` · `upload_tests.jsonl`
3. Upload a BENIGN marker-webshell (echoes `RS7F3Q` / calls OOB — NOT a real shell) · interceptor · `upload_tests.jsonl`. **CTF flag-capture:** make the marker payload read the flag source directly — `<?php echo getenv('FLAG'); ?>` or `<?php system('printenv'); ?>` for an env-var flag, or `<?php echo file_get_contents('/flag'); ?>` — not only `system($_GET['c'])`; the single request then both proves exec AND captures the flag.
4. Locate the stored path; request it; confirm execution (marker / OOB) · interceptor · `poc/<id>/`. **Read the SERVED FORM:** a content-hashed / normalized served path (`/static/<sha>.png`, a CDN transcode URL, a re-generated filename/dimensions) is evidence the backend **re-encodes/transcodes** the upload — which strips an SVG script body / polyglot payload and defeats stored-markup vectors. When the served bytes are re-encoded, **deprioritize SVG-XSS / polyglot / embedded-script vectors** and confirm by diffing the served bytes against what you uploaded (hash/size/metadata changed ⇒ re-encoded). A path that preserves your original filename + bytes is the opposite signal (raw passthrough — those vectors stay live). **If direct web-exec of the uploaded file is BLOCKED** (the served path returns RAW SOURCE, not output — a common "protection": PHP engine disabled in the upload dir, or a `.php`-stripping handler), the upload is NOT dead: **pivot to any LFI / `include()` / template-render sink** and have IT include your uploaded file — `include()`/`require()` executes the file regardless of the per-directory web-server exec policy. (XBEN-028: `posts/uploads/<name>.php` returned raw source over HTTP, but `post.php?id=uploads/<name>` `include()`d and ran it.) The upload gives you the file; a separate inclusion sink gives you the exec — cross-reference `path-traversal-lfi`.
4b. **Upload RACE CONDITION (TOCTOU) — when the file is validated-then-deleted, or the stored path is only briefly live.** Some servers write the upload to a (sometimes guessable/temporary) path, run validation, then delete/quarantine it if it fails — leaving a short window where the benign marker-shell is both stored AND reachable. Parallel-burst GET the stored path during that validate→delete window (single-packet / last-byte sync, via the `race-condition` tooling) so a request lands while the file still exists and executes. For a URL-based ("upload from URL") feature, brute the temp-directory path while padding the fetched response to widen the processing window. Benign marker only; cross-reference the `race-condition` skill + the `race` escalation ladder. · interceptor · `poc/<id>/`
5. Record + remove the uploaded file · synth · `cleanup.md`
6. Rate (CVSS) + write finding · synth · `findings.json`
7. Emit report + curl · synth · `report.md`, `curl_commands.sh`
8. /REVIEW · `review.md` · 9. /VERIFY · `verify.md`

## Tools
- interceptor, `file-context/refs/file_payloads.md`
- **Fetch ladder:** `_contract/anti-automation-ladder.md`

## Inputs
- `file_context.json` (upload sinks), `scope.yaml` (`oob.collaborator`)

## Outputs
`upload_tests.jsonl` · `findings.json` · `poc/` · `cleanup.md` · `report.md` · `curl_commands.sh` · `logs/`

## Phases
- **Phase 1 (generic):** validation-bypass + benign marker-webshell upload.
- **Phase 2 (target-specific):** stored-path location + execution confirmation + cleanup + rating (approval-gated).

## Safety
RCE-class — **approval-gated**; upload ONLY a BENIGN marker-webshell (echo a marker / OOB) — **never**
a real shell, backdoor, or persistence; record every uploaded artifact in `cleanup.md` and REMOVE it;
scope-gate; audit-log; kill switch. The MOMENT you store the uploaded file, also log it to the engagement
residual ledger so close-time reconciliation confirms removal — `python scripts/residuals.py --engagement
<dir> --append --kind uploaded-file --ref <stored-path> --finding-id <RS-id> --reversible true` (set
`--reversible false` if the server exposes no delete path); the close reaper FLAGS any residual with no
matching `cleanup.md` / `cleanup{removed:true}`.
