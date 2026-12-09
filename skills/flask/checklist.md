# Flask Agent — completion ledger
# `- [ ]` = NOT done, MUST be re-run · `- [x]` = done.

## Fingerprint
- [ ] Flask/Werkzeug confirmed + version pinned from ≥2 independent signals (`Server: Werkzeug/<v> Python/<v>`, the Jinja2/Werkzeug default 404/500 + `__debugger__` traceback shape, the `session=` signed-cookie fingerprint, a `/console` debugger page, gunicorn/`Server` corroboration; white-box `requirements.txt`/`Pipfile`/`pyproject.toml` `Flask`/`Werkzeug`) — a single-signal guess is `tentative`, not a finding
- [ ] Flask version recovered where possible (vs the Werkzeug version); serializer default (JSON) vs a pickling config noted
- [ ] Upstream inputs consumed (host-discovery tech+version + `tech:flask`; js-analysis libraries/site-summary — `Server` banner, Jinja2 error page, `session=` cookie; source-audit requirements/Pipfile/pyproject + `SECRET_KEY`/serializer config when white-box)
- [ ] framework.json written (framework, werkzeug_version, flask_version, serializer, signals[], confidence)

## Surface
- [ ] Werkzeug interactive debugger checked (`/console` reachable? induced benign error → `__debugger__` traceback? `DEBUG`/PIN posture)
- [ ] `session=` signed cookie decoded (base64 each of `<payload>.<timestamp>.<hmac>`, zlib-inflate a leading-`.` payload; no key, no forge) — oversized (>512 B, hard-flag >1 KB) / secrets / serialized-blob flagged
- [ ] `SECRET_KEY` exposure checked (settings/source `config.py`/`app.py`/`settings.py`, `.env`, `/.git`, a value echoed in the cookie payload / JS bundle / error page)
- [ ] Serializer / pickle-sink config checked (JSON default vs app `pickle.loads`/`jsonpickle`/`yaml.load`; Flask-Caching ≤1.10.1; Flask-Session `SESSION_USE_SIGNER=False`/filesystem; custom `SESSION_SERIALIZER`)
- [ ] Exposed operational routes checked (`/metrics`, `/healthz`/`/health`, debug/admin blueprints, `SharedDataMiddleware`/static mounts)
- [ ] Error-trace posture checked (induced benign error → Jinja2/Werkzeug stack trace returned?)
- [ ] surface.json written

## Exposure posture
- [ ] Werkzeug debugger: reachability recorded (exec-reachable if reachable; PIN-recovery/exec deferred to exploit-generator)
- [ ] Oversized/stateful signed `session=` cookie flagged for `secrets`/`deserialization`; disclosed `SECRET_KEY` flagged (forge-reachable); serializer distinction recorded (JSON=auth-bypass, pickle-sink=RCE)
- [ ] Per operational route: unauthenticated 200 + body signature recorded

## Map
- [ ] Werkzeug version → version-APPLICABLE CVEs (exact range; patched-release check; mismatches dropped)
- [ ] Interactive-debugger exec CVE-2024-34069 applicability assessed (debugger reachable + attacker-interaction precondition)
- [ ] Debugger-PIN derivation assessed (methodology — needs leaked machine metadata; detonation deferred)
- [ ] `SharedDataMiddleware`/static path-traversal (older Werkzeug, Windows) applicability assessed
- [ ] Multipart DoS CVE-2023-25577 noted FEASIBILITY-ONLY (no DoS) + cookie-parse CVE-2023-23934
- [ ] Reachability assessed (debugger actually reachable? cookie actually stateful? component actually present?)
- [ ] Generic non-Flask library CVEs left to cve-intelligence (de-dupe Jinja2/urllib3/requests/gunicorn)
- [ ] Exploit availability noted (advisory / exploit-db / PoC ref)
- [ ] cve_map.json written

## Confirm
- [ ] Benign confirmation per candidate (version + behaviour/header/body differential + unauth-reachability) — NO debugger-PIN derivation, NO `/console` exec, NO `SECRET_KEY` brute/forge, NO session forge, NO Jinja2 SSTI payload, NO multipart-DoS/path-traversal payload; cookie DECODED not forged; secrets redacted
- [ ] Counterevidence applied (`_contract/counterevidence.md`): opposing case argued, each candidate closed confirmed/ruled-out/open-proof-gap

## Emit
- [ ] findings.json (reachable Werkzeug debugger + oversized/stateful signed cookie + disclosed `SECRET_KEY` + pickle/Flask-Session serializer config + exposed `/metrics`/`/healthz`/blueprint routes + version-matched Werkzeug CVE + stack-trace leakage; schema-valid; CVSS tempered by reachability; potential_severity when version/exposure-only; route→exposed-surface, secret-value→secrets, forge→pickle→deserialization, Jinja2 SSTI→ssti de-dup honored)
- [ ] report.md

## Gates
- [ ] /REVIEW SKILL (mechanical) passes
- [ ] /VERIFY (semantic) — every finding accepted or rejected with reason
