# Desktop App / Browser Extension — completion ledger
# `- [ ]` = NOT done, MUST be re-run · `- [x]` = done.

## Ingest
- [ ] Authorized artifact ingested (Electron/Tauri/native bundle OR `.crx`/`.xpi`/unpacked extension) + target type/framework fingerprinted
- [ ] Approval obtained (RoE — authorized build/package + test profile) + in-scope app names / extension IDs confirmed

## Test (scope-gated, benign, test profile)
- [ ] Unpacked (asar/resources/bundle · extension zip) and the source/manifest reviewed
- [ ] Desktop static: `webPreferences` (`nodeIntegration`/`contextIsolation`/`sandbox`/`webSecurity`), preload exposure, IPC channels, custom-protocol/deep-link handlers, auto-update (signing/transport) reviewed
- [ ] Extension static: manifest permissions + host perms (`<all_urls>`), CSP, `web_accessible_resources`, content-script matches, `externally_connectable`, `nativeMessaging` hosts reviewed
- [ ] Hardcoded secrets/keys hunted — secrets REDACTED in artifacts
- [ ] Dynamic: one exposed IPC/message channel invoked to a benign marker, OR a `nodeIntegration`/`contextIsolation` gap reproduced benignly, OR an insecure-update request intercepted, OR a content-script/`externally_connectable` trust path reached
- [ ] One issue confirmed benignly (marker secret recovered / channel reached a benign marker / node-reach gap shown / insecure update intercepted) — no weaponization, no repackaged build distributed
- [ ] CVSS rated (mapped to OWASP MASVS for the desktop side / a documented extension-security checklist for the extension side)

## Emit
- [ ] findings.json (schema-valid, secrets redacted)
- [ ] poc/ per finding
- [ ] report.md

## Gates
- [ ] /REVIEW SKILL (mechanical) passes
- [ ] /VERIFY (semantic) — every finding accepted or rejected with reason
