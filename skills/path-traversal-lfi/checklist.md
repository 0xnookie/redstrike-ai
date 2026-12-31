# Path Traversal / LFI — completion ledger
# `- [ ]` = NOT done, MUST be re-run · `- [x]` = done.

## Ingest
- [ ] Read/include sinks ingested from file_context.json
- [ ] Approval obtained (RoE)

## Confirm (benign)
- [ ] Traversal tested across ALL carriers (path segment + filename/download params + `X-Forwarded-*`/`Referer` logged-then-included for LFI log-poison) per `_contract/injection-surfaces.md`, not only the GET param
- [ ] Distinguished SERVER-side file-read traversal (here) from CLIENT-side CSPT — a `../` in front-end-built request paths redirects an authenticated same-origin request, it does NOT read a server file; route that to ../csrf/refs/client_side_path_traversal.md
- [ ] Traversed to a benign marker outside base dir (encodings/bypasses)
- [ ] Nginx alias off-by-slash tested: `curl --path-as-is http://target/prefix../etc/passwd` for every directory-style endpoint (location without trailing slash + alias with trailing slash = traversal)
- [ ] Marker's real content confirmed returned
- [ ] (Include) LFI wrappers / log-poison → benign OOB RCE — if approved
- [ ] Rogue-DB-server file read considered: if the app connects to an attacker-influenceable DB host, a malicious MySQL server can use `LOAD DATA LOCAL INFILE` to read a file off the app server (no SQLi, no `../`); benign marker first — see file-context/refs/file_payloads.md
- [ ] CVSS rated

## Emit
- [ ] findings.json (schema-valid)
- [ ] poc/ per finding (payload + returned content)
- [ ] report.md
- [ ] curl_commands.sh

## Gates
- [ ] /REVIEW SKILL (mechanical) passes
- [ ] /VERIFY (semantic) — every finding accepted or rejected with reason
