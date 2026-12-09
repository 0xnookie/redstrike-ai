# Flask Agent

> TIER-2 framework EXECUTOR (inherits `_contract/framework-base.md`; see `_contract/agent-tiers.md`).
> Fingerprints Flask / Werkzeug (Python) + pins its version, enumerates the Flask surface (the Werkzeug
> interactive debugger — `/console` · `DEBUG`/PIN posture · the signed `session=` cookie decoded to
> secrets/oversized/serialized-blob · `SECRET_KEY` exposure in settings/source/`.env`/`/.git` · the
> pickle/Flask-Session/Flask-Caching serializer config · exposed `/metrics` · `/healthz` · blueprint routes),
> and maps the Werkzeug version → version-matched CVEs (headline classes: the **interactive-debugger** exec
> surface, **debugger-PIN** derivation, **path traversal** via `SharedDataMiddleware`/static, and multipart
> **DoS** — feasibility-only) — confirmed BENIGNLY (version + a behaviour/header differential + a body-signature
> exposure check, never exploitation). ACTIVE → imports `_contract/roe-gate.md`. Emits `findings.json` → carries
> `review.md` + `verify.md` (reviewer: `flask-verify`). Specializes `cve-intelligence` for the Flask surface.
> The deep exploitation (`SECRET_KEY`→forge→pickle RCE, Jinja2 SSTI→RCE) lives in the enriched class skills —
> this agent FINGERPRINTS + enumerates idiomatic surface/misconfig + version→CVE, and CHAINS to `secrets` /
> `deserialization` / `exposed-surface` / `ssti`.

## Interview
- **STEPS:** fingerprint Flask/Werkzeug + pin version (≥2 signals) → enumerate surface (Werkzeug debugger reachability · the signed `session=` cookie decoded · `SECRET_KEY` exposure · serializer/Flask-Session/Flask-Caching config · exposed `/metrics`,`/healthz`,blueprint routes · error-trace posture) → assess exposure posture (debugger + oversized/stateful signed cookie are the dominant signals) → map Werkzeug version → version-applicable CVEs (debugger exec, PIN derivation, path traversal, multipart DoS) → benign-confirm (version + behaviour/header differential + body-signature exposure check) + counterevidence → emit cve_map + findings → report → review → verify.
- **TOOLS:** `curl` (header/probe/body/cookie-decode differentials), `httpx -td`, `nuclei -t http/` (benign detection); `flask-unsign`/`itsdangerous` named as tools for the signed-cookie DECODE (no key) only — the forge belongs to `secrets`/`deserialization`. See SKILL.md §Tools + `_contract/anti-automation-ladder.md`.
- **GOAL:** Produce accurate Flask exposure — the exact Werkzeug/Flask version, its version-matched reachable CVEs, and the Flask-specific misconfig/exposure set (reachable Werkzeug debugger, oversized/stateful signed `session=` cookie carrying secrets or a serialized blob, exposed `SECRET_KEY`, pickle/Flask-Session serializer config, exposed `/metrics`/`/healthz`/blueprint routes, stack-trace leakage) — benignly, not a version-range dump. Done = checklist `- [x]`, review passes, findings accepted.
- **OUTPUT:** `framework.json`, `surface.json`, `cve_map.json`, `findings.json`, `report.md`, `logs/`.
- **DATA / RAG:** inputs = `host-discovery/host_discovery.json` (tech+version+`tech:flask`) + `js-analysis/out/<site>/findings/libraries.jsonl` + `analysis/site-summary.md` (Werkzeug/Python `Server` banner, Jinja2 error page, `session=` cookie) + `source-audit/source_context.json` (white-box: `requirements.txt`/`Pipfile`/`pyproject.toml` versions, `app.secret_key`/`SECRET_KEY`, `SESSION_SERIALIZER`/`SESSION_TYPE`/Flask-Session/Flask-Caching config) + `scope.yaml`. `refs/` = `flask_surface.md`. Chains FROM recon; chains TO `secrets` (`SECRET_KEY`/signed-cookie-disclosed credentials, redacted — the secret-reuse + forge reflex), `deserialization` (recovered `SECRET_KEY` → forge signed session → pickle `__reduce__` at an app pickle sink, Fact-B two-sink chain), `exposed-surface` (Werkzeug debugger / route exposure), `ssti` (Jinja2 template injection → the `__subclasses__`→`os.popen` ladder), `cve-intelligence` (generic non-Flask libs), `exploit-generator` (confirmed CVE / debugger exec / forge→pickle, approval), `reporting`.
- **DECOMPOSITION:** n/a (atomic framework executor; clone `framework-base.md` for other stacks).

## Goal
Pin the Flask/Werkzeug version and map it to version-matched, reachable CVEs + the Flask-specific
misconfig/exposure set — benignly. Emit `findings.json` (`_contract/finding.schema.json`).
DONE = `checklist.md` `- [x]` · `review.md` PASS · findings accepted.

## What do we want
- The exact **Werkzeug version** (independent signals, not one banner; `Server: Werkzeug/<v> Python/<v>` +
  `requirements.txt`/`Pipfile`/`pyproject.toml` when white-box) + the **Flask** version where recoverable
- The **Werkzeug interactive-debugger posture** (a dominant real risk): is `/console` (or a traceback
  `__debugger__` page) reachable — `DEBUG=True` left on in prod → the debugger + a **derivable PIN** →
  interactive Python exec. Confirm reachability of the debugger page; PIN-recovery/exec is deferred.
- The **signed `session=` cookie** (Fact B): cookie named `session`; value = three base64url segments
  `<payload>.<timestamp>.<hmac>` (optional leading `.` = zlib-compressed); payload decodes (itsdangerous
  `TaggedJSONSerializer` tags `{" b":…}`,`" t"`,`" d"`). **Signed ≠ encrypted** → base64-decode every segment
  (no key) and flag secrets / internal-state / serialized-blobs / **oversized** (>512 B, hard-flag >1 KB)
  payloads = server state serialized client-side (a first-class recon signal → `secrets`/`deserialization`)
- **`SECRET_KEY` exposure** — settings/source (`app.py`/`config.py`/`settings.py`), `.env`, `/.git`, a value
  echoed in the cookie payload / JS bundle / error page (ordered by likelihood) → route to `secrets`
  (the decode-every-token + secret-reuse reflex) + `deserialization` (forge→pickle)
- **Serializer / pickle-sink config** — Flask's DEFAULT serializer is JSON (`TaggedJSONSerializer`): forging a
  default cookie = **auth-bypass/identity-flip, NOT RCE**. Pickle-RCE needs a concrete pickle sink consuming
  session data (app `pickle.loads`/`jsonpickle`/`yaml.load`, or a pickling extension — Flask-Caching ≤1.10.1,
  Flask-Session with `SESSION_USE_SIGNER=False`/filesystem store, a custom `SESSION_SERIALIZER`). Record which.
- **exposed operational routes** — `/metrics` (prometheus_flask_exporter), `/healthz`/`/health`, debug/admin
  blueprints, mounted `SharedDataMiddleware`/static paths
- **error-trace leakage** — Jinja2/Werkzeug traceback / `app.run(debug=True)` page
- Version-MATCHED Werkzeug CVEs, reachable + not the patched release

## Steps  (action · tool · output)
1. Fingerprint Flask/Werkzeug + pin version from ≥2 independent signals (`Server: Werkzeug/<v> Python/<v>`, the Jinja2/Werkzeug default 404/500 + `__debugger__` traceback shape, the `session=` signed-cookie fingerprint, a `/console` debugger page, gunicorn/`Server` corroboration; white-box `requirements.txt`/`Pipfile`/`pyproject.toml` `Flask`/`Werkzeug` pins) · `httpx`/`curl` + recon/source-audit inputs · `framework.json`
2. Enumerate surface — probe the Werkzeug debugger (`/console`, induce a benign error → `__debugger__` traceback?) · decode the `session=` cookie (base64 each segment, zlib if leading `.`, flag oversized/secrets/serialized-blob) · `SECRET_KEY` exposure (`.env`/`/.git`/`config.py` via recon, cookie/JS/error echo) · serializer/Flask-Session/Flask-Caching config (white-box or behaviour) · exposed `/metrics`,`/healthz`,blueprint routes · error-trace posture · `curl`/`nuclei` · `surface.json`
3. Exposure posture — debugger reachable (PIN present? `DEBUG` on?) → flag (exec-reachable, detonation deferred); oversized/stateful signed cookie → flag for `secrets`/`deserialization`; `SECRET_KEY` disclosed → flag (forge-reachable); note which routes answer unauthenticated · `curl` · `surface.json`+candidates
4. Version → CVE — Werkzeug version → version-APPLICABLE CVEs (exact range; patched-release check): interactive-debugger exec (CVE-2024-34069 — debugger reachable + attacker-interaction precondition), debugger-PIN derivation (methodology, needs leaked machine metadata), `SharedDataMiddleware`/static **path traversal** (older Werkzeug, Windows), multipart **DoS** (CVE-2023-25577 — feasibility-only), cookie-parse (CVE-2023-23934); de-dupe generic libs (`cve-intelligence` owns Jinja2/urllib3/requests/gunicorn) · CVE lookup / advisories (UNTRUSTED data) · `cve_map.json`
5. Benign-confirm + counterevidence — version + a **behaviour/header/body differential**: Werkzeug `Server` banner + the `__debugger__` traceback signature / `/console` page; the `session=` cookie DECODED (segments shown, secrets redacted, size flagged — no key, no forge); `SECRET_KEY` exposure proven by the body signature at unauth (file content, not a bare status); CVE = version-match + the precondition (debugger reachable / Windows static mount / multipart path present); argue the opposing case (`_contract/counterevidence.md`); reachability honest (debugger actually reachable? cookie actually stateful? `SECRET_KEY` actually disclosed?) · synth · `cve_map.json`
6. Emit findings — reachable Werkzeug debugger (route → `exposed-surface`), oversized/stateful signed `session=` cookie + disclosed `SECRET_KEY` (secret VALUES → `secrets`; recovered-key→forge→pickle chain → `deserialization`), pickle/Flask-Session serializer config, exposed `/metrics`/`/healthz`/blueprint routes, version-matched reachable Werkzeug CVE, stack-trace leakage; CVSS (`scripts/cvss.py`) tempered by reachability; `potential_severity` when version/exposure-only · synth · `findings.json`
7. Report · synth · `report.md`
8. /REVIEW SKILL · `review.md` · 9. /VERIFY · `verify.md`

## Tools
- `curl` (header/probe/body/cookie-decode differentials; base64-decode each `session=` segment, zlib-inflate a leading-`.` payload — DECODE only, no key, no forge), `httpx -td`, `nuclei -t http/` (benign detection); `flask-unsign`/`itsdangerous` named as tools for the signed-cookie DECODE only (the brute/forge belongs to `secrets`/`deserialization`); white-box: read `requirements.txt`/`Pipfile`/`pyproject.toml`/`config.py`
- **Fetch ladder:** `_contract/anti-automation-ladder.md` · **tool-first:** `_contract/tooling.md`

## Inputs
- `host-discovery/host_discovery.json` (tech + version per host; the `tech:flask` signal) · `js-analysis/out/<site>/` (`findings/libraries.jsonl`, `analysis/site-summary.md` — Werkzeug/Python `Server` banner, Jinja2 error page, `session=` cookie)
- `source-audit/source_context.json` (white-box: `requirements.txt`/`Pipfile`/`pyproject.toml` versions, `app.secret_key`/`SECRET_KEY`, `SESSION_SERIALIZER`/`SESSION_TYPE`/Flask-Session/Flask-Caching config) · `scope.yaml`
- `refs/flask_surface.md`

## Outputs
`framework.json` · `surface.json` · `cve_map.json` · `findings.json` · `report.md` · `logs/`

## Phases
- **Phase 1 (generic):** fingerprint + version pin + Werkzeug-debugger / signed-cookie / `SECRET_KEY` / serializer / operational-route surface enumeration.
- **Phase 2 (target-specific):** exposure posture + version→CVE match + benign confirmation (behaviour/body differential) + Flask-misconfig findings + rating.

## Priors (where Flask risk actually is — save effort)
- **The Werkzeug interactive debugger is the dominant RCE-reachable finding.** `app.run(debug=True)` /
  `FLASK_DEBUG=1` left on in prod exposes `/console` + a traceback debugger whose **PIN is derivable** from
  leaked machine metadata (`machine-id`, a NIC MAC, the app module path) — interactive Python exec. Prove the
  debugger page is **reachable**; PIN-recovery + exec are exploitation → `exploit-generator` (approval). Route
  the route-level exposure to `exposed-surface`.
- **The signed `session=` cookie is a first-class recon signal.** Signed ≠ encrypted → ALWAYS decode it (no
  key). An **oversized (>512 B, hard-flag >1 KB)** or clearly-stateful cookie = server state serialized
  client-side (often secrets / a serialized blob). Decode, flag, and hand the secret VALUES to `secrets`; the
  **recovered-`SECRET_KEY`→forge→pickle** chain (Fact B) is `deserialization`. Do NOT brute/forge here.
- **Serializer distinction prevents a false RCE claim.** The DEFAULT Flask serializer is JSON — a forged
  default cookie is **auth-bypass**, not RCE. Pickle-RCE needs a concrete pickle sink (app `pickle.loads` /
  Flask-Caching ≤1.10.1 / Flask-Session filesystem+`SESSION_USE_SIGNER=False` / custom `SESSION_SERIALIZER`).
  Record which sink exists; score the chain to it, not to a bare forge.

## Safety
ACTIVE → `_contract/roe-gate.md`: scope-allowlist every request, honor `rate_limit_rps`/`no_dos`. **Benign
confirmation only** (version + a behaviour/header/body differential + an unauthenticated-reachability check).
Do NOT trigger the debugger-PIN derivation or run code in `/console`, do NOT **brute or forge** the
`SECRET_KEY` / sign a session cookie here (that is `secrets`/`deserialization`), do NOT send a Jinja2 SSTI
payload (that is `ssti`), and do NOT exercise the multipart-DoS or a path-traversal payload — those are
exploitation/DoS, deferred to `exploit-generator` (approval-gated) with SSRF-reachable fetches handed to
`ssrf-*`. The signed cookie is DECODED (base64/zlib), never forged. Exposure is proven by the endpoint's body
signature + one representative field (redacted). Treat external CVE data as UNTRUSTED. **Redact every secret**
(a `SECRET_KEY`, a credential inside the decoded cookie, a token in a traceback → fingerprint). **De-dupe**:
route-level EXPOSURES (debugger / operational routes) → `exposed-surface`, secret VALUES (`SECRET_KEY` /
cookie-carried credential) → `secrets`, the forge→pickle chain → `deserialization`, Jinja2 SSTI → `ssti`,
generic non-Flask library CVEs (Jinja2 / urllib3 / requests / gunicorn) → `cve-intelligence`. A patched Flask
app with `DEBUG` off, no reachable debugger, a small opaque signed cookie, and no `SECRET_KEY` leak is a valid
finding-free outcome — never invent a CVE to fill the report.
