# SharePoint Agent — completion ledger
# `- [ ]` = NOT done, MUST be re-run · `- [x]` = done.

## Fingerprint
- [ ] SharePoint confirmed + build pinned from ≥2 independent signals (`MicrosoftSharePointTeamServices` build, `X-SharePointHealthScore`, `SPRequestGuid`, `/_layouts/15/` version folder, `/_vti_pvt/service.cnf`, `SP.*.js` constants, `WSS_*`/`FedAuth` cookies) — a single-signal guess is `tentative`, not a finding
- [ ] Edition classified: on-prem 2013/2016/2019/Subscription Edition **vs** SharePoint Online (Online = Microsoft-patched; build-CVE findings almost always wrong)
- [ ] Upstream inputs consumed (host-discovery tech+version + `tech:sharepoint`; js-analysis libraries/site-summary `/_layouts/15` bundles)
- [ ] framework.json written (framework, edition, build, signals[], confidence, eol_status)

## Surface
- [ ] `/_layouts/15/*.aspx` application pages mapped (incl. `ToolPane.aspx`, `Picker.aspx`, `signout.aspx`)
- [ ] `/_vti_bin/*.asmx` SOAP web services (Lists / Webs / People / SiteData / Authentication) + `?WSDL`/`?op=` reachability checked
- [ ] FrontPage RPC `/_vti_bin/owssvr.dll` + `/_vti_bin/_vti_aut/author.dll` checked
- [ ] `/_api/web` REST + CSOM `/_vti_bin/client.svc` posture noted (object/list over-fetch → idor/bola)
- [ ] Web-part gallery `/_catalogs/wp` + SafeControl surface checked
- [ ] Auth endpoints `/_windows/default.aspx`, `/_forms/default.aspx`, `/_trust/` (ADFS/NTLM/Kerberos) mapped
- [ ] surface.json written

## EoL & anonymous-access posture
- [ ] Support status determined from edition/build (2010/2013 EoL; 2016 nearing EoL ⇒ unpatched-farm risk)
- [ ] Anonymous-access differential recorded per endpoint (401 vs 200 without creds) — which SOAP/RPC/REST answer anonymously
- [ ] Debug/trace leakage checked (`trace.axd`, callstack error pages) — de-dupe → exposed-surface/secrets

## Map
- [ ] Build → version-APPLICABLE SharePoint CVEs (exact build range; patched-CU check; mismatches dropped)
- [ ] ToolShell chain (`ToolPane.aspx` + `__VIEWSTATE`; CVE-2025-53770/53771 + the 49706/49704 auth-bypass pair) applicability assessed against the pinned on-prem build
- [ ] Reachability assessed (app page reachable? SOAP endpoint anonymous? farm actually the affected build?)
- [ ] Generic non-SharePoint library/platform CVEs left to cve-intelligence (de-dupe .NET/IIS/third-party)
- [ ] Exploit availability noted (MSRC advisory / exploit-db / PoC ref)
- [ ] cve_map.json written

## Confirm
- [ ] Benign confirmation per candidate (build banner + behaviour/header differential + anonymous-reachability check) — NO deserialization gadget posted, NO bulk list/user read, NO admin action
- [ ] Counterevidence applied (`_contract/counterevidence.md`): opposing case argued, each candidate closed confirmed/ruled-out/open-proof-gap

## Emit
- [ ] findings.json (reachable version-matched CVE exposure + anonymous SOAP/RPC + config/key disclosure + EoL-farm risk; schema-valid; CVSS tempered by reachability; potential_severity when build-only; gadget-detonation→deserialization, anonymous-endpoint→exposed-surface, secret-value→secrets de-dup honored)
- [ ] report.md

## Gates
- [ ] /REVIEW SKILL (mechanical) passes
- [ ] /VERIFY (semantic) — every finding accepted or rejected with reason
