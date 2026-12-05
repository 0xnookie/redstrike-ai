# Desktop app + browser extension attack reference
# Approval-gated. AUTHORIZED build/package + test profile only. Benign proof. REDACT all secrets/keys/tokens in artifacts.
# Map desktop findings to OWASP MASVS controls (STORAGE / CRYPTO / AUTH / NETWORK / PLATFORM / CODE / RESILIENCE);
# map extension findings to a documented browser-extension-security checklist item
# (permissions · content-script trust · message-passing · nativeMessaging · web_accessible_resources · CSP).
# Attack-target product names (Electron / Chrome / Firefox / Tauri) are the assessed software, not a methodology source.

# =====================================================================================================
# PART A — DESKTOP APPLICATIONS (Electron / Tauri / native bundles)
# =====================================================================================================

## Unpack the bundle (first pass)
```
# Electron: app code lives in an asar archive under resources/
npx @electron/asar extract resources/app.asar app_src      # or: asar extract app.asar app_src
#   -> main process entry (main.js / background), renderer HTML/JS, preload scripts, package.json
# If unpacked (resources/app/ already a dir), read it directly.
# Tauri: a Rust host + a webview frontend; inspect tauri.conf.json (allowlist), the bundled dist/, and
#   the compiled binary's embedded config. Native bundles: unzip the installer / app package, list libs.
file <app-binary>                                           # confirm the framework (Electron/Tauri/native)
```
Read in `package.json` / `tauri.conf.json`: main entry, the declared protocols, the update feed URL, the
`build`/`asar` settings. Note the Electron/Chromium version (feeds `cve-intelligence`, do not re-claim here).

## Process model & webPreferences  (MASVS-PLATFORM / MASVS-CODE)
Grep the main process for every `new BrowserWindow(...)` / `webContents` and read its `webPreferences`:
```
grep -rn "webPreferences\|nodeIntegration\|contextIsolation\|sandbox\|webSecurity\|allowRunningInsecureContent\|nodeIntegrationInSubFrames" app_src
```
- `nodeIntegration: true` + renderer that loads remote / attacker-influenceable content → renderer JS can call
  `require('child_process')` → **renderer-to-node RCE**. Confirm benignly: from a renderer context you control
  (devtools of the test build, or a page the window is driven to load), run a HARMLESS node primitive — write a
  benign marker file to a scratch dir, or spawn a `calc`-equivalent canary — NOT a weaponized command.
- `contextIsolation: false` → the preload's privileged objects leak into the page's main world; page JS can reach
  Node/Electron internals exposed on `window`. Reproduce by reading one exposed privileged symbol from the page.
- `sandbox: false` on a window loading untrusted content → the renderer keeps Node primitives.
- `webSecurity: false` / `allowRunningInsecureContent: true` → same-origin policy / mixed-content protections off;
  remote script can read local/cross-origin resources.

## Insecure IPC / exposed channels  (MASVS-PLATFORM)
```
grep -rn "ipcMain.handle\|ipcMain.on\|ipcRenderer.invoke\|ipcRenderer.send\|contextBridge.exposeInMainWorld" app_src
```
- A main-process `ipcMain.handle('run-cmd', (e,arg)=>exec(arg))` style channel reachable from an untrusted renderer
  is a **renderer-to-node bridge**. Benign proof: invoke the channel from a renderer context so it performs a
  harmless marker action (writes a benign file / returns a benign canary), showing untrusted content reaches it.
- Channels that take a path/URL/command and forward it to `fs`/`shell.openExternal`/`child_process` without
  validation. `shell.openExternal` on an attacker string → protocol-handler abuse (see below).

## Over-broad preload exposure  (MASVS-PLATFORM)
- `contextBridge.exposeInMainWorld('api', { ... })` that hands the page a powerful surface (arbitrary `invoke`,
  raw `fs`, a command runner) collapses the isolation boundary. Enumerate every exposed method; flag ones that
  reach node/shell/file primitives. Benign proof: call one exposed method from the page to a benign marker.

## Insecure auto-update  (MASVS-NETWORK / MASVS-CODE)
- Update feed over **HTTP** (not HTTPS) → a network attacker swaps the artifact. Proxy the update check through
  Burp (test build pointed at a lab feed) and show the request/artifact fetched over cleartext.
- **Unsigned** updates / no signature verification → a forged artifact is accepted. Benign proof: intercept the
  update request and show the client fetches + would apply an artifact whose signature it never verifies (do NOT
  actually deliver a malicious update; stop at the intercepted request + the missing-verification evidence).
- Downgrade / no version pinning on the feed. Keep this strictly to a LAB feed; never touch production update infra.

## Custom-protocol / deep-link handler abuse  (MASVS-PLATFORM)
- `app.setAsDefaultProtocolClient('myapp')` + an `open-url` / second-instance handler that parses the deep-link and
  routes it into navigation, `shell.openExternal`, a file load, or an IPC call. An attacker `myapp://...` link from a
  webpage/email can drive privileged actions. Benign proof: craft an in-scope `myapp://` link that reaches a benign
  marker (a harmless navigation to a test page / a benign IPC marker), NOT a weaponized payload.

## Hardcoded secrets in the bundle  (MASVS-STORAGE / MASVS-CRYPTO)
```
grep -rnE "api[_-]?key|secret|token|password|BEGIN (RSA|EC|OPENSSH) PRIVATE KEY|AKIA[0-9A-Z]{16}" app_src
```
Recover ONE secret, REDACT it to a fingerprint, and (where safe + in scope) note whether it is live. Distinguish a
real secret from a public/placeholder/sample value. Loading remote content / disabled CSP compounds the exposure.

# =====================================================================================================
# PART B — BROWSER EXTENSIONS (Chrome / Firefox, MV2 / MV3)
# =====================================================================================================

## Unpack the extension (first pass)
```
# .crx is a zip with a header; .xpi is a zip. Unpacked extensions are already a dir.
unzip ext.crx -d ext_src            # (strip the CRX header first if unzip refuses) / unzip ext.xpi -d ext_src
cat ext_src/manifest.json           # manifest_version 2 vs 3, permissions, hosts, CSP, WAR, nativeMessaging
```
Note MV2 vs MV3 — MV2 allows remote code + a looser CSP; MV3 moves to a service worker + `host_permissions` +
declarativeNetRequest.

## Manifest permission over-scope  (checklist: least-privilege permissions)
- `permissions` / `host_permissions` containing `<all_urls>` / `*://*/*` / broad wildcards → the extension can read
  and alter every site (cookies, DOM, requests). Flag the delta between what the extension *needs* and what it
  *requests*. `"permissions": ["tabs","cookies","webRequest","<all_urls>"]` on a single-purpose extension is
  over-scope. (Over-scope alone is a finding only with a concrete abuse path — pair it with a demonstrated effect.)

## Content-script DOM injection / message-passing trust  (checklist: content-script & messaging trust)
```
grep -rn "runtime.onMessage\|runtime.onMessageExternal\|onConnect\|onConnectExternal\|postMessage\|window.addEventListener(.message" ext_src
```
- A content script that writes page-derived data into `innerHTML` / builds script nodes → DOM-injection /
  content-script XSS (route a detonating payload to `xss-*`; here, show the trust break).
- `runtime.onMessage` / `onConnect` handlers that perform privileged actions (read cookies, call a broad host
  permission, hit a native host) WITHOUT validating the sender. If the content script relays untrusted page
  messages to the privileged background without a `sender`/origin check, a webpage reaches privileged capability.
  Benign proof: a test page sends a benign message that drives the privileged path to a marker.

## externally_connectable trust  (checklist: external messaging surface)
- `"externally_connectable": { "matches": ["*://*/*"] }` (or broad) + an `onMessageExternal` handler with a
  privileged action → ANY webpage can speak directly to the extension. Benign proof: from a test page in the allowed
  match set, call `chrome.runtime.sendMessage(<extId>, {...})` to a benign marker action; show no origin/sender gate.

## web_accessible_resources exposure  (checklist: WAR exposure / fingerprinting)
- MV2 `"web_accessible_resources": ["*"]` or MV3 broad `resources`+`matches` → pages can load the extension's
  internal resources (fingerprinting; reaching a privileged page/script). Flag over-broad WAR; show a page loading
  one such resource benignly.

## nativeMessaging host abuse  (checklist: nativeMessaging host)
```
grep -rn "nativeMessaging\|connectNative\|sendNativeMessage" ext_src
```
- A `nativeMessaging` host (a local executable the extension talks to) that runs commands / file ops from extension
  messages, combined with a reachable messaging surface (see above), is a web-to-native bridge. Benign proof: drive
  the native host to a harmless marker; keep it benign + in scope, never a weaponized command.

## MV2 remote code / CSP weakness  (checklist: no remote code / strong CSP)
- MV2 extensions loading remote `<script src>` or `eval`-ing fetched code, or a `content_security_policy` relaxed
  with `'unsafe-eval'` / `'unsafe-inline'` / a remote `script-src` → remote-code / injection surface. Flag the
  weakened CSP + any remote-code path; show the weakness, route a detonating payload to its owning class.

## Exposed keys  (checklist: no hardcoded secrets)
```
grep -rnE "api[_-]?key|secret|token|client_secret|AKIA[0-9A-Z]{16}" ext_src
```
Recover ONE key, REDACT it to a fingerprint. A key shipped in client extension code is extractable by any user.

# =====================================================================================================
# De-dup + routing
# =====================================================================================================
- Component/version CVEs (the bundled Chromium/Electron/library versions) → `cve-intelligence` (do not re-claim).
- A validated live secret's blast radius → `secrets`.
- A payload that detonates downstream as web XSS/SQLi/cmd/SSRF/deser → its owning web class (this skill proves the
  client-artifact TRUST break; the web sink belongs to that class).
- Route-level network exposure of the update/backing API → `exposed-surface` / the API classes.
