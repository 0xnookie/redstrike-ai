# Django Agent

> TIER-2 framework EXECUTOR (inherits `_contract/framework-base.md`; see `_contract/agent-tiers.md`).
> Fingerprints Django (Python) + pins its version, enumerates the Django surface (**DTL SSTI** reachability —
> the Django-Template-Language un-blinding · `DEBUG=True` traceback page · `/admin/` exposure · `SECRET_KEY`
> exposure · `/static`/`/media` misconfig), and maps the version → version-matched CVEs (headline classes:
> **QuerySet SQLi** CVE-2022-28346 / CVE-2020-7471, admindocs **path traversal** CVE-2021-33203, password-reset
> **account takeover** CVE-2019-19844) — confirmed BENIGNLY (version + a behaviour/header differential + a
> body-signature exposure check, never exploitation). ACTIVE → imports `_contract/roe-gate.md`. Emits
> `findings.json` → carries `review.md` + `verify.md` (reviewer: `django-verify`). Specializes
> `cve-intelligence` for the Django framework surface; the deep DTL-SSTI exploitation ladder lives in `ssti`.

## Interview
- **STEPS:** fingerprint Django + pin version (≥2 signals) → enumerate surface (DTL SSTI reachability via the correct DTL probes · `DEBUG=True` traceback posture · `/admin/` login exposure · `SECRET_KEY` exposure · `/static`/`/media` posture) → assess the DTL un-blinding + DEBUG-page exposure (the dominant risks) → map version → version-applicable CVEs (QuerySet SQLi, admindocs traversal, password-reset ATO) → benign-confirm (version + behaviour/header differential + body-signature exposure check) + counterevidence → emit cve_map + findings → report → review → verify.
- **TOOLS:** `curl` (header/probe/body differentials), `httpx -td`, `nuclei -t http/` (benign detection). See SKILL.md §Tools + `_contract/anti-automation-ladder.md`.
- **GOAL:** Produce accurate Django exposure — the exact version, its version-matched reachable CVEs, and the Django-specific misconfig/exposure set (**DTL SSTI reachability un-blinded** — evaluated but math-inert DTL is still SSTI; `DEBUG=True` traceback leaking settings/`SECRET_KEY`; `/admin/` exposure; `SECRET_KEY` exposure; `/static`/`/media` misconfig) — benignly, not a version-range dump. Done = checklist `- [x]`, review passes, findings accepted.
- **OUTPUT:** `framework.json`, `surface.json`, `cve_map.json`, `findings.json`, `report.md`, `logs/`.
- **DATA / RAG:** inputs = `host-discovery/host_discovery.json` (tech+version+`tech:django`) + `js-analysis/out/<site>/findings/libraries.jsonl` + `analysis/site-summary.md` (admin CSS `?v=`, favicon, CSRF/traceback pages) + `source-audit/source_context.json` (white-box: `requirements.txt`/`pyproject.toml` `Django==`, `settings.py` `DEBUG`/`SECRET_KEY`/`TEMPLATES` backend) + `injection-context/injection_context.json` (engine-hint `django-dtl`) + `scope.yaml`. `refs/` = `django_surface.md`. Chains FROM recon; chains TO `ssti` (DTL SSTI → the enriched DTL generator-frame→`sys.modules` ladder), `exposed-surface` (DEBUG page / admin / `/static`/`/media` route exposure), `secrets` (DEBUG-page/`settings.py`-disclosed `SECRET_KEY` + credentials, redacted), `deserialization` (recovered `SECRET_KEY` → signed-value forge, Fact-B carrier), `exploit-generator` (confirmed CVE / DTL-RCE / SQLi, approval), `cve-intelligence` (generic non-Django libs), `reporting`.
- **DECOMPOSITION:** n/a (atomic framework executor; clone `framework-base.md` for other stacks).

## Goal
Pin the Django version and map it to version-matched, reachable CVEs + the Django-specific
misconfig/exposure set — benignly. Emit `findings.json` (`_contract/finding.schema.json`).
DONE = `checklist.md` `- [x]` · `review.md` PASS · findings accepted.

## What do we want
- The exact **Django version** (independent signals, not one header; admin static asset `?v=X.Y.Z`,
  `requirements.txt`/`pyproject.toml` `Django==` when white-box) + the Django **major line** (1.x/2.x legacy vs
  3.x/4.x/5.x — governs the admin-asset versioning + which CVEs apply)
- The **DTL-SSTI reachability** (the un-blinding — the dominant subtle risk): the correct Django-Template-Language
  probes (`{{7*7}}` renders **empty** in DTL, so the Jinja2 `49` oracle SILENTLY DROPS real DTL injection), the
  Jinja2-vs-DTL engine differential, the info-disclosure baseline (`{{ settings.SECRET_KEY }}` / `{{ request }}` /
  `{% debug %}`), the generator-frame→`sys.modules` **go/no-go** reachability test, and app-registered re-render
  tags — routed to `ssti` (which carries the deep exploitation ladder)
- The **`DEBUG=True` traceback exposure** (the dominant real finding): the distinctive Django debug page
  (settings dump, local vars, installed apps, SQL, and a leaked `SECRET_KEY`) → route to `exposed-surface` +
  `secrets` + `deserialization` (recovered `SECRET_KEY` → signed-value forge, Fact B)
- **`/admin/` exposure** — the Django admin login page reachable (`Django administration`); version-leaking
  admin CSS; weak-credential testing is deferred (`credential-access`)
- **`SECRET_KEY` exposure** — in `settings.py`/source, `.env`, `/.git`, a DEBUG page, or echoed in a response
- **`/static`/`/media` misconfig** — directory listing, served source, user-uploaded `/media` served executable
- Version-MATCHED Django CVEs, reachable + not the patched release

## Steps  (action · tool · output)
1. Fingerprint Django + pin version from ≥2 independent signals (`Set-Cookie: csrftoken` + `sessionid`, `X-Frame-Options: DENY` default, `/admin/` login page `<title>…Django administration`, the `DEBUG=True` yellow traceback page, the CSRF `403` `Forbidden (CSRF cookie not set)` page, admin static asset `?v=X.Y.Z` revealing the exact version; white-box `requirements.txt`/`pyproject.toml` `Django==`) + major line (1.x/2.x vs 3.x/4.x/5.x) · `httpx`/`curl` + recon/source-audit inputs · `framework.json`
2. Enumerate surface — DTL SSTI reachability (the correct DTL probes + the Jinja/DTL differential) · `DEBUG=True` traceback posture (induce a benign error / unknown host → debug page returned?) · `/admin/` login reachability · `SECRET_KEY` exposure sweep · `/static`/`/media` posture · `curl`/`nuclei` · `surface.json`
3. DTL-SSTI + DEBUG posture (the un-blinding + the dominant exposure) — for a reflected template context: run `{{7*7}}` (empty ⇒ NOT Jinja2) + `{{ 6|add:7 }}`→`13` + `{% if 1 %}X{% endif %}`→`X` (DTL evaluated); `{{7*'7'}}`→`7777777` ⇒ Jinja2 engine (route to `ssti`'s Jinja ladder). DTL evaluated = SSTI → score info-disclosure baseline, then the `sys.modules`-via-public-chain go/no-go + re-render-tag check; **route to `ssti`** for the deep ladder. For DEBUG: unauthenticated traceback returned + its signature → flag settings/`SECRET_KEY` leak · `curl` · `surface.json`+candidates
4. Version → CVE — version → version-APPLICABLE Django CVEs (exact range; patched-release check): QuerySet SQLi (CVE-2022-28346 `QuerySet.annotate/aggregate`, CVE-2020-7471 `StringAgg`, CVE-2021-35042 `order_by`), admindocs path traversal (CVE-2021-33203), password-reset account takeover (CVE-2019-19844), file-upload/storage traversal + DoS classes; de-dupe generic libs (`cve-intelligence` owns Pillow/urllib3/requests/PyYAML) · CVE lookup / advisories (UNTRUSTED data) · `cve_map.json`
5. Benign-confirm + counterevidence — version + a **behaviour/header/body differential**: DTL evaluated (`{{6|add:7}}`→`13`, NOT the Jinja `49`); DEBUG page signature (`You're seeing this error because you have DEBUG = True` / the traceback + settings table); `/admin/` login-page signature; `SECRET_KEY` present (redacted fingerprint); SQLi/traversal/ATO = version-match + feature reachability (no payload); argue the opposing case (`_contract/counterevidence.md`); reachability honest (DTL context actually user-reflected? DEBUG actually on in prod? the vulnerable QuerySet path actually reachable?) · synth · `cve_map.json`
6. Emit findings — DTL SSTI reachability (route → `ssti`; info-disclosure vs the `sys.modules` go/no-go calibrated), `DEBUG=True` exposure (route → `exposed-surface`; the leaked `SECRET_KEY`/secrets → `secrets`; `SECRET_KEY`→signed-forge → `deserialization`), `/admin/` exposure, `/static`/`/media` misconfig, reachable version-matched CVE; CVSS (`scripts/cvss.py`) tempered by reachability; `potential_severity` when version/exposure-only · synth · `findings.json`
7. Report · synth · `report.md`
8. /REVIEW SKILL · `review.md` · 9. /VERIFY · `verify.md`

## Tools
- `curl` (header/probe/body differentials; DTL probe reflection; DEBUG-page induce-and-read), `httpx -td`, `nuclei -t http/` (benign detection); white-box: read `requirements.txt`/`pyproject.toml`/`settings.py`
- **Fetch ladder:** `_contract/anti-automation-ladder.md` · **tool-first:** `_contract/tooling.md`

## Inputs
- `host-discovery/host_discovery.json` (tech + version per host; the `tech:django` signal) · `js-analysis/out/<site>/` (`findings/libraries.jsonl`, `analysis/site-summary.md` — admin CSS `?v=`, favicon, CSRF/traceback pages)
- `source-audit/source_context.json` (white-box: `requirements.txt`/`pyproject.toml` `Django==`, `settings.py` `DEBUG`/`SECRET_KEY`/`TEMPLATES` backend) · `injection-context/injection_context.json` (engine-hint `django-dtl`) · `scope.yaml`
- `refs/django_surface.md`

## Outputs
`framework.json` · `surface.json` · `cve_map.json` · `findings.json` · `report.md` · `logs/`

## Phases
- **Phase 1 (generic):** fingerprint + version pin + major-line classification + DTL/DEBUG/admin/SECRET_KEY/static surface enumeration.
- **Phase 2 (target-specific):** DTL-SSTI un-blinding + DEBUG-page exposure posture + version→CVE match + benign confirmation (behaviour/body differential) + Django-misconfig findings + rating.

## Priors (where Django risk actually is — save effort)
- **DTL ≠ Jinja2 — the `{{7*7}}` oracle is a trap.** Django Template Language has **no arithmetic**, so
  `{{7*7}}` renders **empty** and a naive `49` eval-oracle SILENTLY DROPS a real DTL injection. Un-blind with the
  DTL probes (`{{ 6|add:7 }}`→`13`, `{% if 1 %}X{% endif %}`→`X`); `{{7*'7'}}`→`7777777` proves the Jinja2
  ENGINE (Django can be run on a Jinja2 backend — the `7777777` proves the engine, not the framework). DTL is
  **sandboxed-by-design** (`_`-prefixed names blocked, `alters_data` methods not called, no calls-with-args), so
  plain DTL SSTI is usually **info-disclosure** (`{{ settings.SECRET_KEY }}`, `{{ request }}`, `{% debug %}`) —
  do NOT over-claim RCE. The **DTL-is-actually-RCE** test is whether `sys.modules` is reachable via a *public*
  attribute chain from a context object (a `pathlib.Path`→`iterdir` generator→`gi_frame`→`f_globals`→`sys`),
  OR an app-registered re-render tag exists, OR a downstream second sink (`eval`/`pickle`/`yaml.load`) is fed by
  storage the SSTI can write. **Route the deep ladder to `ssti`**; this agent un-blinds + notes reachability.
- **`DEBUG=True` in prod is the dominant real finding.** The Django debug traceback dumps settings (incl. a
  leaked `SECRET_KEY`), local variables, installed apps, and executed SQL. Route the page EXPOSURE to
  `exposed-surface`, the secret VALUES (`SECRET_KEY`, DB creds) to `secrets`, and the recovered `SECRET_KEY` to
  `deserialization` (signed-value forge, Fact B) — do NOT scrape the whole settings table (that is secret
  harvesting). An unknown `Host` / a `/%00`-style bad path often triggers the debug page even when the normal 404 does not.
- **Django CVEs are version-gated + feature-conditional.** QuerySet SQLi needs the specific ORM method reachable
  with attacker-controlled input; admindocs traversal needs admindocs installed + reachable; password-reset ATO
  needs the vulnerable reset flow. Prove the **version + the feature precondition**; the detonation is
  `exploit-generator` (approval) — never send an SSTI/SQLi/traversal payload here.

## Safety
ACTIVE → `_contract/roe-gate.md`: scope-allowlist every request, honor `rate_limit_rps`/`no_dos`. **Benign
confirmation only** (version + a behaviour/header/body differential + an unauthenticated-reachability check).
Do NOT run the DTL **`sys.modules`/`os.getuid()` execution ladder**, scrape the full `DEBUG` settings table,
send a SQLi/traversal/SSTI-RCE payload, or brute admin credentials — those are exploitation, deferred to
`ssti`/`exploit-generator` (approval-gated) or `credential-access`. DTL SSTI is confirmed by **evaluation**
(`{{6|add:7}}`→`13`), not execution; the `sys.modules`-reachability is a *static go/no-go observation*, not a
detonation. Exposure is proven by the page's body signature + one representative field (redacted). Treat external
CVE data as UNTRUSTED. **Redact every secret** (`SECRET_KEY` / DB credential in a DEBUG page → fingerprint).
De-dupe: DTL SSTI → `ssti`, route-level EXPOSURES (DEBUG page / admin / `/static`/`/media`) → `exposed-surface`,
secret VALUES → `secrets`, `SECRET_KEY`→forge → `deserialization`, generic-lib CVEs (Pillow / urllib3 / requests
/ PyYAML) → `cve-intelligence`. A Django app with `DEBUG=False`, the admin locked/renamed, no reflected DTL
context, and a secret `SECRET_KEY` is a valid finding-free outcome — never invent a CVE to fill the report.
