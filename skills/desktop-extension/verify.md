# Desktop App / Browser Extension — VERIFY (SEMANTIC gate)
# Inherits _contract/verify-base.md. SUBAGENT, fresh context. Precondition: review.md PASSED.

Run the 7 base checks + the desktop/extension gauntlet. Confirmed = a concrete client-software weakness proven
benignly on the AUTHORIZED build/package (a recovered+redacted secret, an invoked exposed IPC/message channel that
reached a benign marker, a reproduced `nodeIntegration`/`contextIsolation` gap with a harmless proof, an intercepted
insecure-update request, or a content-script/`externally_connectable` trust path driven to a benign marker), mapped
to OWASP MASVS (desktop) / a documented extension-security checklist, secrets redacted. Re-run the benign proof where
repeatable.

## Desktop/extension false-positive gauntlet (base check #3)
- [ ] **The weakness is demonstrated, not inferred.** The PoC shows the actual effect — a secret recovered from
      the asar/bundle or extension, an exposed `ipcRenderer`/`runtime.onMessage`/`externally_connectable` channel
      INVOKED so it reaches a benign marker, a `nodeIntegration`/`contextIsolation`/`webSecurity` gap REPRODUCED
      with a harmless canary (a benign marker file / a `calc`-equivalent), an insecure (unsigned/HTTP) auto-update
      request INTERCEPTED, or a custom-protocol/deep-link handler TRIGGERED to a benign effect — not just
      "`webPreferences` sets `nodeIntegration:true`", "the manifest requests `<all_urls>`", or "a scanner flagged it".
      A manifest-only / config-only / scanner-only observation is a lead, not a finding.
- [ ] **It's a shipped-artifact weakness, not a harness artefact.** The effect comes from the shipped app/extension
      logic (the real `webPreferences`/preload/IPC surface, the real manifest permissions / content-script /
      message-passing / nativeMessaging wiring, the real update channel), not from a devtools convenience, a
      disabled-security test flag, or a debug build the user would not ship.
- [ ] **Benign + redacted.** One marker proof only — no bulk data exfiltration, no weaponized renderer-to-node
      payload, no persistent change to the user's app/profile, no repackaged build/extension distributed, no
      production update infrastructure touched; every secret/key/token is REDACTED to a fingerprint in artifacts.
- [ ] **Severity matches reach.** A renderer-to-node RCE reachable by attacker-loaded/remote content, an insecure
      auto-update that accepts an unsigned/HTTP artifact, a webpage that drives a privileged extension via
      `externally_connectable`, or a hardcoded high-value key → High/Critical; a local-only info leak or a
      capability that needs a malicious co-located app / local access → Low/Medium.
- [ ] **De-duped + correctly routed.** This finding is a desktop-app / browser-extension client-software issue,
      not a re-badge of another agent's finding: a web/JS-exposed **secret VALUE** recovered from the bundle/asar
      belongs to `secrets`; a **component/library CVE** (the Electron/Chromium runtime, a bundled dependency)
      belongs to `cve-intelligence`; a payload that **detonates at a downstream web sink** (the loaded content's
      XSS/SQLi/SSRF) routes to its owning web class; and the **Android/iOS build variant** of the same app
      belongs to `mobile`.
- [ ] **In scope** (app names / extension IDs) + approval; test profiles only. Attack-target product names
      (Electron/Chrome/Firefox/Tauri) are the assessed software, not a source.

## CVSS integrity
Rate from the real blast radius (attacker preconditions: does the renderer-to-node path need attacker-controlled
remote content loaded in the app, a malicious page the user visits, a co-located native host, or local file access?),
not merely that an unsafe flag/permission is present. Map to the relevant OWASP MASVS control (desktop) or the
documented extension-security checklist item (permissions / content-script trust / nativeMessaging / WAR / CSP).

Run `scripts/cvss.py "<CVSS vector>"` for any **Medium+** finding to compute the base score (do not hand-assert it); the gate recomputes and flags drift.

Run `scripts/evidence_score.py --file <skill>/findings.json --id <finding-id> --readback --impact` for **every** finding to compute the 0-100 evidence-sufficiency score + band, write it into the finding's `evidence_score` block, and apply the band as a hard FLOOR (score < 55 KILL / 55-74 DOWNGRADE / >= 75 PASS -- a KILL can never be `accepted`); the gate recomputes the score and flags drift.

## Verdict (write into each finding's review{} block)
```json
"review": { "verdict": "accepted|blocked|rejected|needs-evidence", "reviewer": "desktop-extension-verify",
  "rubric": {"evidence":"pass","reproducibility":"pass","fp_gauntlet":"pass","cvss":"pass","coverage":"pass","scope":"pass"},
  "false_positive_checks": ["unpacked the asar; the exposed ipcRenderer 'run-cmd' channel was invoked from a renderer context and wrote a benign marker file; contextIsolation:false confirmed reachable; MASVS-PLATFORM; reproduced on a test profile"],
  "scope_ok": true, "notes": "secrets redacted to fingerprint; benign proof on authorized build; no repackaged build distributed; approved" }
```
- `accepted` → `status: verified` → reporting. `rejected`/`needs-evidence` → bounce + re-run.
