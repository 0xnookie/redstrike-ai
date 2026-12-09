# Django Agent — completion ledger
# `- [ ]` = NOT done, MUST be re-run · `- [x]` = done.

## Fingerprint
- [ ] Django confirmed + version pinned from ≥2 independent signals (`Set-Cookie: csrftoken`+`sessionid`, `X-Frame-Options: DENY` default, `/admin/` login `Django administration`, the `DEBUG=True` yellow traceback page, the CSRF `403` `Forbidden (CSRF cookie not set)` page, admin static asset `?v=X.Y.Z`; white-box `requirements.txt`/`pyproject.toml` `Django==`) — a single-signal guess is `tentative`, not a finding
- [ ] Major line classified: 1.x/2.x (legacy) vs 3.x/4.x/5.x (governs admin-asset versioning + applicable CVEs)
- [ ] Upstream inputs consumed (host-discovery tech+version + `tech:django`; js-analysis libraries/site-summary; source-audit requirements/settings DEBUG+SECRET_KEY+TEMPLATES backend when white-box; injection-context engine-hint `django-dtl`)
- [ ] framework.json written (framework, version, major_line, signals[], confidence)

## Surface
- [ ] DTL SSTI reachability probed (the un-blinding): `{{7*7}}` (empty ⇒ NOT Jinja2) + `{{ 6|add:7 }}`→`13` + `{% if 1 %}X{% endif %}`→`X` (DTL evaluated) + `{{7*'7'}}`→`7777777` (⇒ Jinja2 engine, route to ssti Jinja ladder) — the naive `49` oracle NOT treated as the sole eval test
- [ ] `DEBUG=True` traceback posture checked (induce a benign error / unknown Host → is the debug page returned?)
- [ ] `/admin/` login reachability checked (`Django administration` login page); version-leaking admin CSS noted
- [ ] `SECRET_KEY` exposure sweep (settings.py/source, `.env`, `/.git`, DEBUG page, echoed in a response)
- [ ] `/static`/`/media` posture checked (directory listing, served source, user-uploaded `/media` served executable)
- [ ] surface.json written

## DTL-SSTI + DEBUG posture
- [ ] DTL evaluated-but-math-inert classified as SSTI (not ruled out by an empty `{{7*7}}`); Jinja-vs-DTL engine recorded
- [ ] DTL yield calibrated: info-disclosure baseline (`{{ settings.SECRET_KEY }}`/`{{ request }}`/`{% debug %}`) vs the `sys.modules`-via-public-chain go/no-go vs an app re-render tag vs a downstream 2nd sink — routed to `ssti` for the deep ladder
- [ ] `DEBUG=True` page: unauthenticated traceback + its body signature recorded; leaked `SECRET_KEY`/secrets flagged (redacted) → route exposed-surface + secrets + deserialization(forge)

## Map
- [ ] Version → version-APPLICABLE Django CVEs (exact range; patched-release check; mismatches dropped)
- [ ] QuerySet SQLi applicability assessed (CVE-2022-28346 annotate/aggregate, CVE-2020-7471 StringAgg, CVE-2021-35042 order_by — the ORM method reachable with attacker input?)
- [ ] admindocs path traversal CVE-2021-33203 applicability assessed (admindocs installed + reachable?)
- [ ] password-reset account-takeover CVE-2019-19844 applicability assessed (vulnerable reset flow present?)
- [ ] Reachability assessed (DTL context user-reflected? DEBUG on in prod? the vulnerable ORM/admindocs/reset path reachable?)
- [ ] Generic non-Django library CVEs left to cve-intelligence (de-dupe Pillow/urllib3/requests/PyYAML)
- [ ] Exploit availability noted (advisory / exploit-db / PoC ref)
- [ ] cve_map.json written

## Confirm
- [ ] Benign confirmation per candidate (version + behaviour/header/body differential + unauth-reachability) — NO DTL `sys.modules`/`os.getuid()` execution ladder, NO full DEBUG settings scrape, NO SQLi/traversal/SSTI-RCE payload, NO admin brute, secrets redacted
- [ ] Counterevidence applied (`_contract/counterevidence.md`): opposing case argued, each candidate closed confirmed/ruled-out/open-proof-gap

## Emit
- [ ] findings.json (DTL SSTI reachability + `DEBUG=True` exposure + `/admin/` exposure + `/static`/`/media` misconfig + reachable version-matched CVE; schema-valid; CVSS tempered by reachability; potential_severity when version/exposure-only; DTL→ssti, route-exposure→exposed-surface, secret-value→secrets, SECRET_KEY→forge→deserialization de-dup honored)
- [ ] report.md

## Gates
- [ ] /REVIEW SKILL (mechanical) passes
- [ ] /VERIFY (semantic) — every finding accepted or rejected with reason
