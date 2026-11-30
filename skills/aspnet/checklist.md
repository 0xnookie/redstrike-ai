# ASP.NET Agent — completion ledger
# `- [ ]` = NOT done, MUST be re-run · `- [x]` = done.

## Fingerprint
- [ ] ASP.NET confirmed + versions pinned from ≥2 independent signals (`X-AspNet-Version`, `X-AspNetMvc-Version`, `X-Powered-By: ASP.NET`, `Server: Microsoft-IIS`, `ASP.NET_SessionId`/`.ASPXAUTH` vs `.AspNetCore.*` cookies, `.aspx`/`.ashx`/`.asmx`/`.svc`, `__VIEWSTATE`/`__EVENTVALIDATION`/`__RequestVerificationToken` fields) — a single-signal guess is `tentative`, not a finding
- [ ] Flavour classified: Web Forms / MVC / Web API on .NET Framework **vs** ASP.NET Core (different patched surface)
- [ ] Bundled component versions pinned where present (Telerik `Telerik.Web.UI`, Newtonsoft, etc. — generic libs → cve-intelligence)
- [ ] Upstream inputs consumed (host-discovery tech+version + `tech:aspnet`; js-analysis libraries/site-summary — ViewState fields, Telerik scripts, `.axd` handlers)
- [ ] framework.json written (framework, flavour, versions, signals[], confidence)

## Surface
- [ ] `__VIEWSTATE` posture: present? MAC-protected (HMAC tail)? ViewStateUserKey set? encrypted vs signed-only
- [ ] Diagnostic handlers checked: `trace.axd`, `elmah.axd`, `glimpse.axd` reachability
- [ ] `.svc` WCF endpoints + `?wsdl`/`?singleWsdl`/mex metadata exposure checked
- [ ] Telerik UI checked: `Telerik.Web.UI.WebResource.axd?type=rau`, `DialogHandler.aspx`, `SpellCheckHandler.axd` + bundled version
- [ ] `debug`/`customErrors` posture: does an induced error return a .NET stack trace?
- [ ] surface.json written

## Diagnostic-leak & config posture
- [ ] Which `.axd` diagnostics answer (200 + the tool's own signature), de-dupe → exposed-surface
- [ ] Any machineKey / connection string / session token disclosed in trace/elmah/config (redact → secrets)
- [ ] Stack-trace leakage confirmed/ruled-out (customErrors Off / debug On)

## Map
- [ ] Versions → version-APPLICABLE CVEs (exact range; patched-release check; mismatches dropped)
- [ ] ViewState-deserialization applicability assessed (MAC off / leaked or static machineKey, incl. CVE-2020-0688)
- [ ] Telerik UI applicability assessed against the bundled version (CVE-2019-18935 / CVE-2017-9248 / CVE-2017-11317)
- [ ] Reachability assessed (handler enabled? MAC really off? Telerik version really affected?)
- [ ] Generic non-ASP.NET library CVEs left to cve-intelligence (de-dupe)
- [ ] Exploit availability noted (advisory / exploit-db / PoC ref)
- [ ] cve_map.json written

## Confirm
- [ ] Benign confirmation per candidate (version banner + behaviour/header differential; ViewState STRUCTURE observation only) — NO signed-ViewState tamper+resubmit, NO deserialization gadget posted, NO full trace/elmah dump
- [ ] Counterevidence applied (`_contract/counterevidence.md`): opposing case argued, each candidate closed confirmed/ruled-out/open-proof-gap

## Emit
- [ ] findings.json (ViewState-without-MAC/leaked-key exposure + exposed diagnostics + stack-trace leakage + metadata WCF + vulnerable Telerik; schema-valid; CVSS tempered by reachability; potential_severity when posture/version-only; gadget-detonation→deserialization, diagnostic-handler→exposed-surface, secret-value→secrets de-dup honored)
- [ ] report.md

## Gates
- [ ] /REVIEW SKILL (mechanical) passes
- [ ] /VERIFY (semantic) — every finding accepted or rejected with reason
