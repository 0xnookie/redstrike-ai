---
name: redstrike-desktop-extension
description: Run the Redstrike desktop-app / browser-extension hunt (executor) — static + dynamic analysis of an AUTHORIZED client artifact: (desktop/Electron/Tauri) asar/bundle unpack, nodeIntegration/contextIsolation/sandbox/webSecurity misconfig → renderer-to-node RCE, insecure IPC / over-broad preload exposure, insecure (unsigned/HTTP) auto-update, custom-protocol/deep-link handler abuse, hardcoded secrets; (browser extension/Chrome/Firefox MV2/MV3) manifest permission over-scope (<all_urls>), content-script DOM-injection / message-passing (runtime.onMessage/externally_connectable) trust abuse, nativeMessaging host abuse, web_accessible_resources exposure, MV2 remote-code/CSP weakness, exposed keys — mapped to OWASP MASVS (desktop) / a documented extension-security checklist and confirmed with a benign proof, secrets redacted — then gate and hand off to the desktop-extension-verify reviewer agent. Approval-gated.
---

Run the Redstrike **desktop-extension** methodology (canonical spec: `skills/desktop-extension/`).

1. **Scope + approval:** read `skills/_contract/roe-gate.md` + the engagement `scope.yaml`. **Approval required** (authorized build/package + test profile); in-scope app names / extension IDs only; test profiles only; benign proof; REDACT all secrets/keys/tokens to a fingerprint; **no weaponized renderer-to-node payload, no repackaged build/extension distributed, no production update infrastructure touched**.
2. **Execute:** follow `skills/desktop-extension/SKILL.md`; consume the authorized desktop bundle (Electron/Tauri/native) OR the browser-extension package (`.crx`/`.xpi`/unpacked); work `skills/desktop-extension/checklist.md`; use `skills/desktop-extension/refs/`. Write outputs to `<engagement>/desktop-extension/`.
3. **Coverage:** copy your filled checklist into `<engagement>/desktop-extension/checklist.md`.
4. **Mechanical gate:** `python skills/_contract/verify_completion.py --skill skills/desktop-extension --out <engagement>/desktop-extension` → fix + re-run until exit 0.
5. **Reviewer:** launch the `desktop-extension-verify` subagent on `<engagement>/desktop-extension`. Only `accepted` findings go to reporting.
