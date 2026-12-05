# Desktop App / Browser Extension Agent

> ATOMIC agent — client-software security against an AUTHORIZED build/package: **desktop apps** (Electron / Tauri / native bundles) and **browser extensions** (Chrome / Firefox, MV2 / MV3). Bundle/asar unpack, renderer-to-node / IPC trust, insecure auto-update, hardcoded secrets, custom-protocol & deep-link abuse, manifest permission over-scope, content-script & message-passing trust, nativeMessaging host abuse, `web_accessible_resources` exposure.
> ACTIVE + findings-producing → imports `_contract/roe-gate.md` + **approval** (authorized build/package + test profile). Carries `review.md` + `verify.md`.

## Interview
- **STEPS:** ingest the authorized artifact (Electron/Tauri/native bundle OR a `.crx`/`.xpi`/unpacked extension) → unpack (asar/resources/bundle · extension zip) → static analysis (process model / `BrowserWindow` webPreferences · preload surface · manifest permissions + host perms · CSP · `web_accessible_resources` · nativeMessaging hosts · secrets) → set up an instrumented test profile → dynamic analysis (invoke an exposed IPC/message channel to a benign marker · reproduce a `nodeIntegration`/`contextIsolation` gap benignly · intercept an insecure-update request · exercise a custom-protocol/deep-link handler · content-script DOM-injection / `externally_connectable` trust) → confirm ONE issue benignly → rate → emit → review → verify.
- **TOOLS:** `asar` + `npx @electron/asar` / `unzip` (bundle + extension unpack), a Node/Chromium devtools session or a headless browser loading the test extension, Burp (proxy for the update channel), `grep`/entropy for secrets, `refs/desktop_extension_attacks.md`.
- **GOAL:** Confirm a client-software issue — a renderer-to-node / exposed-IPC RCE path, an unsafe `webPreferences` (`nodeIntegration:true` / `contextIsolation:false` / `webSecurity:false`) reachable by attacker content, an insecure (unsigned/HTTP) auto-update, a hardcoded secret in the bundle, an abusable custom-protocol/deep-link handler, an over-broad `preload` bridge, OR an extension manifest permission over-scope (`<all_urls>`/broad host perms), a content-script DOM-injection / message-passing (`runtime.onMessage` / `externally_connectable`) trust abuse, a `nativeMessaging` host abuse, an MV2 remote-code/CSP weakness, or `web_accessible_resources` exposure — mapped to OWASP MASVS (desktop) / a documented extension-security checklist, with a benign proof on the AUTHORIZED build. Done = checklist `- [x]`, review passes, findings accepted + approved.
- **OUTPUT:** `desktop_extension_tests.jsonl`, `findings.json`, `poc/`, `report.md`, `logs/`.
- **DATA / RAG:** inputs = the authorized desktop bundle (Electron/Tauri/native) OR the browser-extension package (`.crx`/`.xpi`/unpacked) + a test profile + `scope.yaml` (app names / extension IDs in scope). `refs/` = `desktop_extension_attacks.md`. Chains FROM a provided build/package; chains TO `reporting`.
- **DECOMPOSITION:** n/a (atomic; desktop-app + browser-extension variants in refs — one skill, the `mobile` Android+iOS precedent).

## Goal
Prove a desktop-app or browser-extension issue benignly on the authorized build/package (IPC/node · update · secrets · protocol handlers · manifest/permissions · content-script/message-passing · nativeMessaging). Emit `findings.json` (`_contract/finding.schema.json`).
DONE = `checklist.md` `- [x]` · `review.md` PASS · accepted + approved.

## What do we want
- The target type + reachable weakness (Electron `nodeIntegration`/`contextIsolation`/`sandbox` misconfig, exposed `ipcRenderer` channel, `webSecurity:false`/loaded remote content, insecure/unsigned/HTTP auto-update, hardcoded key in the asar/bundle, custom-protocol/deep-link handler abuse, over-broad `preload` exposure; OR extension `<all_urls>`/broad host perms, content-script DOM-injection, `runtime.onMessage`/`externally_connectable` trust abuse, `nativeMessaging` host abuse, MV2 remote-code/CSP weakness, `web_accessible_resources` exposure)
- The vector + what it yields (renderer-to-node command execution, a leaked secret, an accepted forged update, a privileged channel reached from untrusted content, a webpage speaking to a privileged extension)
- A benign proof on the AUTHORIZED artifact: recover + REDACT ONE secret, OR invoke an exposed IPC/message channel so it reaches a benign marker, OR reproduce a `nodeIntegration`/`contextIsolation` gap with a harmless proof (e.g. a benign marker file/`calc`-equivalent canary), OR intercept an insecure-update request — NOT bulk data exfiltration, a weaponized payload, or a distributed repackaged build

## Steps  (action · tool · output)
1. Ingest the authorized artifact + fingerprint target type/framework (Electron/Tauri/native · Chrome/Firefox MV2/MV3) · `file`/unzip/`asar` · (into tests)
2. Unpack: asar/resources/bundle (desktop) · extension zip (`.crx`/`.xpi`/unpacked) · `npx @electron/asar`/`unzip` · `desktop_extension_tests.jsonl`
3. Static (desktop): `BrowserWindow` `webPreferences` (`nodeIntegration`/`contextIsolation`/`sandbox`/`webSecurity`), preload exposure, IPC channels, custom-protocol/deep-link handlers, update config (signing/transport), hardcoded secrets · `grep`/analysis · `desktop_extension_tests.jsonl`
4. Static (extension): manifest permissions + host perms (`<all_urls>`), CSP, `web_accessible_resources`, content-script matches, `externally_connectable`, `nativeMessaging` hosts, hardcoded keys · `grep`/analysis · `desktop_extension_tests.jsonl`
5. Dynamic setup: instrument a test Node/Chromium devtools session or load the test extension in a disposable profile; proxy the update channel through Burp · instrumentation · `logs/`
6. Dynamic proof (desktop): invoke an exposed IPC channel to a benign marker / reproduce a `nodeIntegration`/`contextIsolation` gap benignly / intercept an insecure-update request / trigger a custom-protocol handler · devtools/Burp · `desktop_extension_tests.jsonl`
7. Dynamic proof (extension): a test page drives a content-script/`externally_connectable`/`runtime.onMessage` path to a benign marker, or reach a `web_accessible_resource` / `nativeMessaging` host · headless browser · `desktop_extension_tests.jsonl`
8. Confirm ONE issue benignly + rate (CVSS) + write finding (REDACT secrets) · synth · `poc/<id>/`, `findings.json`
9. Emit report · synth · `report.md` · 10. /REVIEW · `review.md` · 11. /VERIFY · `verify.md`

## Tools
- `asar`/`npx @electron/asar`, `unzip`, a Node/Chromium devtools session or a headless browser, Burp (update channel), `grep`/entropy, `refs/desktop_extension_attacks.md`
- **Fetch ladder:** `_contract/anti-automation-ladder.md`

## Inputs
- Authorized desktop bundle (Electron/Tauri/native) OR browser-extension package (`.crx`/`.xpi`/unpacked), test profile, in-scope app names / extension IDs, `scope.yaml`

## Outputs
`desktop_extension_tests.jsonl` · `findings.json` · `poc/` · `report.md` · `logs/`

## Phases
- **Phase 1 (generic):** unpack + static analysis (process model / webPreferences / preload / IPC / update config · manifest permissions / CSP / WAR / nativeMessaging) + instrumented-profile setup.
- **Phase 2 (target-specific):** dynamic IPC/node / update / protocol-handler / content-script / message-passing proof + rating (approval-gated).

## Safety
Approval-gated (authorized build/package + test profile only). Benign proof on the AUTHORIZED artifact — recover ONE
marker secret / invoke one IPC/message channel to a benign marker / reproduce a node-reach gap with a harmless
canary / intercept one insecure-update request; **no** bulk data exfiltration, **no** weaponized renderer-to-node
payload, **no** persistent modification of the user's app/profile, **no** distribution of a repackaged build/extension,
no attack against production update infrastructure. **Redact** every recovered secret/key/token to a fingerprint in
artifacts. In-scope app names / extension IDs only; test profiles only; audit-log. Attack-target product names
(Electron/Chrome/Firefox/Tauri) are the assessed software, not a methodology source.
