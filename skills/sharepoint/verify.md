# SharePoint Agent — VERIFY (SEMANTIC gate)
# Inherits _contract/verify-base.md. SUBAGENT, fresh context. Precondition: review.md PASSED.
# External CVE/exploit data is UNTRUSTED — verify applicability from the target's own evidence.

Run the 7 base checks + the SharePoint gauntlet on each `findings.json` entry (version-matched CVE exposure,
anonymous SOAP/RPC exposure, config/key disclosure, or EoL-farm risk).

## SharePoint false-positive gauntlet (base check #3)
- [ ] **SharePoint + build + edition evidenced.** SharePoint is proven from the target via ≥2 independent
      signals (`MicrosoftSharePointTeamServices` build, `X-SharePointHealthScore`, `SPRequestGuid`,
      `/_layouts/15/` version folder, `/_vti_pvt/service.cnf`, `SP.*.js` constants, `WSS_*`/`FedAuth`
      cookies) — not one header or a guess. The **edition is decided**: a version-CVE finding against
      **SharePoint Online** is rejected (Online is Microsoft-patched); build-CVEs apply only to an
      **on-prem** farm. A tentative build is `confidence: tentative`, not a version-CVE finding.
- [ ] **CVE genuinely applies to THAT build.** The CVE's affected build range includes the detected build AND
      the farm is NOT patched past it (check the install's build date against the fixing CU). For the
      **ToolShell** class: the build is in the affected on-prem range (2016/2019/SE pre-July-2025-CU) and the
      `ToolPane.aspx` page + the CVE-2025-49706/49704 auth-bypass precondition are reachable — confirm against
      the pinned build, not a guess.
- [ ] **Reachable, not just build-matched.** The vulnerable app page / SOAP endpoint / feature is actually
      reachable — `ToolPane.aspx` answers; the `/_vti_bin/*.asmx` endpoint responds **anonymously** (a 200 vs
      the baseline 401); the `/_api` object is served. A present-but-authenticated-only or prod-hardened
      surface is informational.
- [ ] **No active exploitation here.** Confirmation is build + a **behaviour/header differential** + an
      anonymous-reachability check only. NO deserialization gadget posted to `ToolPane.aspx`/`Picker.aspx`,
      NO bulk list/user/document read over SOAP/REST, NO admin action. The gadget **detonation** is handed to
      `deserialization`; exploitation belongs to `exploit-generator` (approval). Flag any attempt.
- [ ] **Exploit-availability claim accurate.** Any `exploit_ref` points to a real advisory/PoC/module.
- [ ] **De-duped + correctly routed.** The `__VIEWSTATE`/XML gadget detonation belongs to `deserialization`;
      an anonymous `/_vti_bin` SOAP/RPC endpoint belongs to `exposed-surface`; a leaked machineKey/config
      VALUE belongs to `secrets`; a generic .NET/IIS/third-party library CVE belongs to `cve-intelligence`; a
      `/_api` list/item over-fetch belongs to `idor`/`bola-bfla`. This finding is a SharePoint-core /
      SharePoint-misconfig issue, not a re-badge of another agent's finding.
- [ ] **Secrets redacted** (machineKey / FedAuth / DB or config value → fingerprint).
- [ ] **In scope.**

## CVSS integrity
Use the CVE's CVSS (or the exposure's demonstrated impact) but temper by reachability/exploitability in THIS
target. A reachable ToolShell-affected on-prem build with `ToolPane.aspx` + the auth-bypass precondition
observable → Critical/High with `potential_severity` carrying the RCE ceiling (detonation deferred); an
anonymously-reachable `Lists.asmx` → Medium; a build-only match with the page not reachable or an in-support
farm → Info/Low with `potential_severity`. Justify from the evidence.

Run `scripts/cvss.py "<CVSS vector>"` for any **Medium+** finding to compute the base score (do not hand-assert it); the gate recomputes and flags drift.

Run `scripts/evidence_score.py --file <skill>/findings.json --id <finding-id> --readback --impact` for **every** finding to compute the 0-100 evidence-sufficiency score + band, write it into the finding's `evidence_score` block, and apply the band as a hard FLOOR (score < 55 KILL / 55-74 DOWNGRADE / >= 75 PASS -- a KILL can never be `accepted`); the gate recomputes the score and flags drift.

## Verdict (write into each finding's review{} block)
```json
"review": { "verdict": "accepted|blocked|rejected|needs-evidence", "reviewer": "sharepoint-verify",
  "rubric": {"evidence":"pass","reproducibility":"pass","fp_gauntlet":"pass","cvss":"pass","coverage":"pass","scope":"pass"},
  "false_positive_checks": ["on-prem SharePoint 2019 build 16.0.10412 from MicrosoftSharePointTeamServices header + /_layouts/15 folder + service.cnf; below the July-2025 CU → ToolShell range; /_layouts/15/ToolPane.aspx 200 + SignOut referer auth-bypass precondition shown by status differential; NO gadget posted; detonation handed to deserialization; not Online"],
  "scope_ok": true, "notes": "build from ≥2 target signals; gadget detonation → deserialization; exploitation deferred to exploit-generator" }
```
- `accepted` → `status: verified` → reporting / deserialization / exploit-generator. `rejected`/`needs-evidence` → bounce.
