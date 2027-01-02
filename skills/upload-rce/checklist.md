# Upload-to-RCE — completion ledger
# `- [ ]` = NOT done, MUST be re-run · `- [x]` = done.

## Ingest
- [ ] Upload sinks ingested from file_context.json
- [ ] Approval obtained (RoE — RCE class)

## Exploit (scope-gated, benign)
- [ ] Type/validation bypass found (ext / magic bytes / content-type / double-ext / .htaccess)
  - [ ] RTLO-filename (U+202E) + null-byte-extension (file.php%00.jpg) bypasses tried alongside ext/magic/content-type/double-ext/.htaccess; see refs/upload_bypasses.md
- [ ] BENIGN marker-webshell uploaded (echoes marker / OOB — NOT a real shell)
- [ ] Stored path located (web-reachable + executable)
  - [ ] served form checked: content-hashed/transcoded path (e.g. /static/<hash>.png, bytes/size/metadata changed) ⇒ backend re-encodes ⇒ deprioritize SVG-XSS/polyglot; raw filename+bytes passthrough ⇒ those vectors stay live
- [ ] Execution confirmed (marker returned / OOB callback)
- [ ] Upload race condition (TOCTOU) considered — if the file is validated-then-deleted or the stored path is briefly live, parallel-burst the stored path during the validate→delete window (single-packet / last-byte sync; URL-upload temp-dir brute); benign marker only; cross-ref race-condition skill
- [ ] CVSS rated

## Emit
- [ ] findings.json (schema-valid)
- [ ] poc/ per finding (upload + execution evidence)
- [ ] cleanup.md (uploaded artifacts recorded + removed)
- [ ] report.md
- [ ] curl_commands.sh

## Gates
- [ ] /REVIEW SKILL (mechanical) passes
- [ ] /VERIFY (semantic) — every finding accepted or rejected with reason
