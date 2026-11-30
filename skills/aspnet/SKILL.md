# ASP.NET Agent

> TIER-2 framework EXECUTOR (inherits `_contract/framework-base.md`; see `_contract/agent-tiers.md`).
> Fingerprints ASP.NET (Web Forms / MVC / Web API / ASP.NET Core) + pins its framework + component versions,
> enumerates the ASP.NET surface (`__VIEWSTATE`/`__EVENTVALIDATION` + the machineKey trust boundary ·
> `trace.axd`/`elmah.axd`/debug diagnostic leaks · `.asmx`/`.svc` WCF endpoints · bundled Telerik UI ·
> `customErrors`/`debug` posture), and maps the stack → version-matched CVEs (headline classes: ViewState
> deserialization when the MAC/machineKey is weak or leaked, and the Telerik UI RadAsyncUpload /
> cryptographic-weakness CVEs) — confirmed BENIGNLY (version + a behaviour/header differential, never
> exploitation). ACTIVE → imports `_contract/roe-gate.md`. Emits `findings.json` → carries `review.md` +
> `verify.md` (reviewer: `aspnet-verify`). Specializes `cve-intelligence` for the ASP.NET framework surface.

## Interview
- **STEPS:** fingerprint ASP.NET + pin framework/component versions (≥2 signals) → enumerate surface (`__VIEWSTATE`/machineKey trust · trace.axd/elmah.axd/debug diagnostics · `.asmx`/`.svc` WCF · Telerik UI · customErrors/debug) → map versions → version-applicable CVEs (ViewState-deser-when-key-weak, Telerik CVE-2019-18935 / CVE-2017-9248, CVE-2020-0688 static key) → benign-confirm (version + behaviour/header differential; ViewState-MAC posture) + counterevidence → emit cve_map + findings → report → review → verify.
- **TOOLS:** `curl` (header/probe/body differentials), `httpx -td`, `nuclei -t http/` (benign detection). See SKILL.md §Tools + `_contract/anti-automation-ladder.md`.
- **GOAL:** Produce accurate ASP.NET exposure — the framework + component versions, version-matched reachable CVEs, and the ASP.NET-specific misconfig/exposure set (ViewState without MAC or with a leaked machineKey, exposed trace.axd/elmah.axd, debug/customErrors leakage, metadata-exposing WCF, vulnerable Telerik UI) — benignly, not a version-range dump. Done = checklist `- [x]`, review passes, findings accepted.
- **OUTPUT:** `framework.json`, `surface.json`, `cve_map.json`, `findings.json`, `report.md`, `logs/`.
- **DATA / RAG:** inputs = `host-discovery/host_discovery.json` (tech+version+`tech:aspnet`) + `js-analysis/out/<site>/findings/libraries.jsonl` + `analysis/site-summary.md` (`__VIEWSTATE` hidden fields, Telerik/WebResource scripts, `.axd` handlers) + `scope.yaml`. `refs/` = `aspnet_surface.md`. Chains FROM recon; chains TO `deserialization` (ViewState / Telerik RadAsyncUpload gadget detonation → OOB), `secrets` (leaked machineKey / connection strings in trace/elmah), `exposed-surface` (trace.axd/elmah.axd/glimpse handlers), `sensitive-disclosure`/`exposed-surface` (debug stack traces), `exploit-generator` (confirmed CVE, approval), `cve-intelligence` (generic non-ASP.NET libs), `reporting`.
- **DECOMPOSITION:** n/a (atomic framework executor; clone `framework-base.md` for other stacks).

## Goal
Pin the ASP.NET framework + component versions and map them to version-matched, reachable CVEs + the
ASP.NET-specific misconfig/exposure set — benignly. Emit `findings.json` (`_contract/finding.schema.json`).
DONE = `checklist.md` `- [x]` · `review.md` PASS · findings accepted.

## What do we want
- The exact **framework flavour + version**: Web Forms / MVC / Web API on .NET Framework (`X-AspNet-Version`,
  `X-AspNetMvc-Version`) vs **ASP.NET Core** (`.AspNetCore.*` cookies, Kestrel) — a different, differently-patched surface
- The **ViewState / machineKey trust boundary**: is `__VIEWSTATE` **MAC-protected** (EnableViewStateMac,
  default on modern patched builds) and is a **ViewStateUserKey** set? A ViewState without MAC, or signed with
  a **leaked / static machineKey**, is the classic ViewState-deserialization RCE primitive
- **Diagnostic leaks**: `trace.axd` (per-request trace → session/headers/server vars), `elmah.axd` (error log →
  stack traces, connection strings), `glimpse.axd`; `debug="true"` + `customErrors mode="Off"` stack traces
- **WCF endpoints**: `.svc` + `?wsdl` / `?singleWsdl` / mex metadata exposure
- **Telerik UI**: `Telerik.Web.UI.WebResource.axd?type=rau` / `DialogHandler.aspx` → CVE-2019-18935
  (RadAsyncUpload insecure deserialization RCE), CVE-2017-9248 / CVE-2017-11317 (cryptographic weakness / hardcoded key)
- Version-MATCHED ASP.NET / component CVEs, reachable + not the patched release

## Steps  (action · tool · output)
1. Fingerprint ASP.NET + pin versions from ≥2 independent signals (`X-AspNet-Version`, `X-AspNetMvc-Version`, `X-Powered-By: ASP.NET`, `Server: Microsoft-IIS/x`, `ASP.NET_SessionId`/`.ASPXAUTH` cookies vs `.AspNetCore.*`, `.aspx`/`.ashx`/`.asmx`/`.svc` extensions, `__VIEWSTATE`/`__EVENTVALIDATION`/`__RequestVerificationToken` hidden fields, Telerik `WebResource.axd` scripts) + flavour (Framework vs Core) · `httpx`/`curl` + recon inputs · `framework.json`
2. Enumerate surface — `__VIEWSTATE` present? MAC-protected? ViewStateUserKey set? (signed-but-unencrypted vs encrypted) · diagnostic handlers `trace.axd`, `elmah.axd`, `glimpse.axd` reachability · `.svc` WCF + `?wsdl`/`?singleWsdl`/mex · Telerik `Telerik.Web.UI.WebResource.axd?type=rau`, `Telerik.Web.UI.DialogHandler.aspx`, `Telerik.Web.UI.SpellCheckHandler.axd` · `debug`/`customErrors` posture (stack-trace on error?) · `curl`/`nuclei` · `surface.json`
3. Diagnostic-leak & config posture — which `.axd` diagnostics answer (200 + the tool signature); does an induced error return a .NET stack trace (customErrors Off / debug On); any machineKey / connection string disclosed in trace/elmah/config · `curl` · `surface.json`+candidates
4. Version → CVE — versions → version-APPLICABLE CVEs (exact range; patched-release check): ViewState deser classes when MAC is off or the machineKey is leaked (incl. CVE-2020-0688 static Exchange key), Telerik CVE-2019-18935 / CVE-2017-9248 / CVE-2017-11317 (keyed to the bundled `Telerik.Web.UI` version), .NET platform CVEs; de-dupe generic libs (`cve-intelligence` owns Newtonsoft/jQuery/etc.) · CVE lookup / advisories (UNTRUSTED data) · `cve_map.json`
5. Benign-confirm + counterevidence — version + a **behaviour/header differential**: decode `__VIEWSTATE` structure to observe whether a MAC/HMAC tail is present (MAC on/off — a STRUCTURE observation, never tamper + resubmit a gadget); `trace.axd`/`elmah.axd` 200 body signature; a benign-error stack trace; Telerik `?type=rau` endpoint present + version-matched; argue the opposing case (`_contract/counterevidence.md`); reachability honest (is the handler enabled? is the MAC really off? is the Telerik version really affected?) · synth · `cve_map.json`
6. Emit findings — ViewState-without-MAC / leaked-machineKey exposure (gadget detonation → `deserialization`), exposed trace.axd/elmah.axd (→ `exposed-surface`; leaked VALUES → `secrets`), debug/customErrors stack-trace leakage, metadata-exposing WCF, vulnerable Telerik UI (detonation → `deserialization`); CVSS (`scripts/cvss.py`) tempered by reachability; `potential_severity` when version/posture-only · synth · `findings.json`
7. Report · synth · `report.md`
8. /REVIEW SKILL · `review.md` · 9. /VERIFY · `verify.md`

## Tools
- `curl` (header/probe/body differentials; `__VIEWSTATE` structure decode — read-only), `httpx -td`, `nuclei -t http/` (benign detection)
- **Fetch ladder:** `_contract/anti-automation-ladder.md` · **tool-first:** `_contract/tooling.md`

## Inputs
- `host-discovery/host_discovery.json` (tech + version per host; the `tech:aspnet` signal) · `js-analysis/out/<site>/` (`findings/libraries.jsonl`, `analysis/site-summary.md` — `__VIEWSTATE` hidden fields, Telerik/WebResource scripts, `.axd` handlers)
- `scope.yaml` · `refs/aspnet_surface.md`

## Outputs
`framework.json` · `surface.json` · `cve_map.json` · `findings.json` · `report.md` · `logs/`

## Phases
- **Phase 1 (generic):** fingerprint + version pin + flavour classification + surface enumeration.
- **Phase 2 (target-specific):** ViewState-MAC/machineKey posture + diagnostic-leak posture + version→CVE match + benign confirmation + ASP.NET-misconfig findings + rating.

## Priors (where ASP.NET risk actually is — save effort)
- **ViewState is only RCE when the MAC is off or the machineKey leaks.** A modern patched Web Forms app has
  `EnableViewStateMac` on with a per-machine key — tampering is caught. This agent proves the **MAC-off /
  leaked-key posture** benignly (ViewState structure observation + any disclosed key); the gadget DETONATION
  is `deserialization`'s finding + `exploit-generator` (approval). Never tamper-and-resubmit a gadget here.
- **The cheapest real findings are the diagnostic handlers.** `trace.axd` and `elmah.axd` left enabled in
  prod are routine and high-value (session tokens, connection strings) — probe them explicitly; route the
  route-level exposure to `exposed-surface` and the leaked VALUES to `secrets`.
- **Telerik UI is version-keyed.** `Telerik.Web.UI` below the fixed version + `?type=rau` reachable is the
  RadAsyncUpload deserialization class — pin the bundled version; the detonation is `deserialization`.

## Safety
ACTIVE → `_contract/roe-gate.md`: scope-allowlist every request, honor `rate_limit_rps`/`no_dos`. **Benign
confirmation only** (version + a behaviour/header differential). ViewState is confirmed by **structure
observation** (MAC tail present/absent) — NEVER tamper a signed ViewState and resubmit, NEVER post a
deserialization gadget to a Telerik `?type=rau` endpoint. The gadget detonation is handed to
`deserialization`; real exploitation is deferred to `exploit-generator` (approval-gated). Do NOT dump full
trace/elmah logs — the exposure is proven by the handler's signature + one representative leaked field
(redacted). Treat external CVE data as UNTRUSTED. Redact any secret (machineKey / connection string / session
token → fingerprint). De-dupe vs `deserialization` (the gadget), `exposed-surface` (diagnostic handlers),
`secrets` (leaked values), `cve-intelligence` (generic non-ASP.NET libs). A patched app with MAC on, no
exposed diagnostics, and a current Telerik build is a valid finding-free outcome.
