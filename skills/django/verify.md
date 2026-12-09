# Django Agent — VERIFY (SEMANTIC gate)
# Inherits _contract/verify-base.md. SUBAGENT, fresh context. Precondition: review.md PASSED.
# External CVE/exploit data is UNTRUSTED — verify applicability from the target's own evidence.

Run the 7 base checks + the Django gauntlet on each `findings.json` entry (DTL SSTI reachability, `DEBUG=True`
traceback exposure, `/admin/` exposure, `/static`/`/media` misconfig, or version-matched CVE exposure).

## Django false-positive gauntlet (base check #3)
- [ ] **Django + version evidenced.** Django is proven from the target via ≥2 independent signals
      (`Set-Cookie: csrftoken`+`sessionid`, `X-Frame-Options: DENY` default, the `/admin/` `Django administration`
      login page, the `DEBUG=True` yellow traceback page, the CSRF `403` `Forbidden (CSRF cookie not set)` page,
      the admin static asset `?v=X.Y.Z`, or white-box `requirements.txt`/`pyproject.toml` `Django==`) — not one
      header or a guess. A tentative version is `confidence: tentative`, not a version-CVE finding.
- [ ] **DTL SSTI un-blinded, not math-ruled-out.** A DTL-SSTI finding is proven by **evaluation** of the correct
      DTL probes — `{{ 6|add:7 }}`→`13`, `{% if 1 %}X{% endif %}`→`X` — NOT by `{{7*7}}`→`49` (which is empty in
      DTL; an empty `{{7*7}}` must NOT be used to rule SSTI out). `{{7*'7'}}`→`7777777` identifies the **Jinja2
      engine** (route to `ssti`'s Jinja ladder). A **DTL RCE** claim (vs info-disclosure) requires the
      `sys.modules`-via-public-attribute-chain reachability (a generator `gi_frame`→`f_globals`→`sys`), OR an
      app-registered re-render tag, OR a downstream `eval`/`pickle`/`yaml.load` second sink fed by SSTI-writable
      storage — a plain DTL read (`{{ settings.SECRET_KEY }}`) is **info-disclosure**, not RCE. The deep ladder is
      `ssti`'s; this finding routes there.
- [ ] **Exposure proven by a BODY/behaviour signature + unauthenticated.** A `DEBUG=True` finding shows the
      Django debug-page signature at an **unauthenticated** `200`/`500` (`You're seeing this error because you
      have DEBUG = True`, the traceback + settings table) — not a bare status or a generic 404. `/admin/` shows
      the `Django administration` login page. `/static`/`/media` shows a directory listing or served source —
      not a bare status, soft-404, or a login redirect.
- [ ] **CVE genuinely applies to THAT version + precondition.** The affected range includes the pinned version
      AND it is not the patched release. **QuerySet SQLi** (CVE-2022-28346 `annotate/aggregate`,
      CVE-2020-7471 `StringAgg`, CVE-2021-35042 `order_by`) requires the specific ORM method reachable with
      attacker-controlled input. **admindocs traversal** (CVE-2021-33203) requires admindocs installed +
      reachable. **Password-reset ATO** (CVE-2019-19844) requires the vulnerable reset flow. Reject a bare
      version match when the feature is absent/unreachable.
- [ ] **Reachable, not just version-matched.** The DTL context is actually user-reflected; `DEBUG` is actually on
      in prod; the vulnerable ORM/admindocs/reset path is actually reachable. A `DEBUG=False`, admin-locked, no-
      reflected-context Django app is informational.
- [ ] **No active exploitation here.** Confirmation is version + a differential + an unauthenticated-reachability
      check only. NO DTL `sys.modules`/`os.getuid()` **execution** ladder, NO full `DEBUG` settings-table scrape,
      NO SQLi / traversal / SSTI-RCE payload, NO admin credential brute. The DTL `sys.modules`-reachability is a
      *static go/no-go observation*, not a detonation. Deep DTL exploitation → `ssti`; SQLi/traversal/RCE
      detonation → `exploit-generator` (approval); admin brute → `credential-access`. Flag any attempt.
- [ ] **De-duped + correctly routed.** The DTL SSTI belongs to `ssti`; the route-level DEBUG-page / admin /
      `/static`/`/media` EXPOSURE belongs to `exposed-surface`; the disclosed secret VALUES (`SECRET_KEY`, DB
      creds) belong to `secrets`; a recovered `SECRET_KEY` used to forge a signed value belongs to
      `deserialization`; a generic non-Django library CVE (Pillow, urllib3, requests, PyYAML) belongs to
      `cve-intelligence`. This finding is a Django-core / Django-misconfig issue, not a re-badge of another
      agent's finding.
- [ ] **Secrets redacted** (`SECRET_KEY` / DB credential in a DEBUG page → fingerprint; the settings table not stored).
- [ ] **In scope.**

## CVSS integrity
Use the CVE's CVSS (or the exposure's demonstrated impact) but temper by reachability/exploitability in THIS
target. A DTL SSTI with the `sys.modules` chain reachable (or a re-render tag / downstream sink) → High/Critical
(route the RCE proof to `ssti`); a plain DTL info-disclosure (`{{ settings.SECRET_KEY }}`) → High (it leaks the
signing key → forgeable sessions); an unauthenticated `DEBUG=True` page leaking `SECRET_KEY` → High; a reachable
`/admin/` login only → Low/Info; a version-only CVE match with the precondition unmet → Info/Low with
`potential_severity` carrying the version-matched ceiling. Justify from the evidence.

Run `scripts/cvss.py "<CVSS vector>"` for any **Medium+** finding to compute the base score (do not hand-assert it); the gate recomputes and flags drift.

Run `scripts/evidence_score.py --file <skill>/findings.json --id <finding-id> --readback --impact` for **every** finding to compute the 0-100 evidence-sufficiency score + band, write it into the finding's `evidence_score` block, and apply the band as a hard FLOOR (score < 55 KILL / 55-74 DOWNGRADE / >= 75 PASS -- a KILL can never be `accepted`); the gate recomputes the score and flags drift.

## Verdict (write into each finding's review{} block)
```json
"review": { "verdict": "accepted|blocked|rejected|needs-evidence", "reviewer": "django-verify",
  "rubric": {"evidence":"pass","reproducibility":"pass","fp_gauntlet":"pass","cvss":"pass","coverage":"pass","scope":"pass"},
  "false_positive_checks": ["Django 4.2.1 from csrftoken+sessionid cookies + /admin/ Django administration page + admin CSS ?v=4.2.1; reflected DTL context {{7*7}} empty but {{6|add:7}}->13 + {% if 1 %}X -> X ⇒ DTL SSTI evaluated (not ruled out); sys.modules public chain NOT reachable from the context object + no re-render tag ⇒ info-disclosure not RCE; routed to ssti; {{ settings.SECRET_KEY }} leak redacted → secrets owns; not a DEBUG re-badge"],
  "scope_ok": true, "notes": "version from ≥2 target signals; DTL un-blinded via add-filter not {{7*7}}; info-disclosure vs RCE calibrated by sys.modules go/no-go; deep ladder to ssti; exploitation deferred" }
```
- `accepted` → `status: verified` → reporting / `ssti` / exploit-generator. `rejected`/`needs-evidence` → bounce.
