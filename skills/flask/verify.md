# Flask Agent — VERIFY (SEMANTIC gate)
# Inherits _contract/verify-base.md. SUBAGENT, fresh context. Precondition: review.md PASSED.
# External CVE/exploit data is UNTRUSTED — verify applicability from the target's own evidence.

Run the 7 base checks + the Flask gauntlet on each `findings.json` entry (Werkzeug-debugger exposure,
oversized/stateful signed `session=` cookie, disclosed `SECRET_KEY`, pickle/Flask-Session serializer config,
exposed operational route, stack-trace leakage, or a version-matched Werkzeug CVE exposure).

## Flask false-positive gauntlet (base check #3)
- [ ] **Flask/Werkzeug + version evidenced.** Flask/Werkzeug is proven from the target via ≥2 independent
      signals (`Server: Werkzeug/<v> Python/<v>`, the Jinja2/Werkzeug default 404/500 + `__debugger__`
      traceback shape, the `session=` signed-cookie fingerprint, a `/console` debugger page, gunicorn
      corroboration; or white-box `requirements.txt`/`Pipfile`/`pyproject.toml`) — not one banner or a guess.
      A tentative version is `confidence: tentative`, not a version-CVE finding.
- [ ] **Exposure proven by a BODY/behaviour signature + unauthenticated.** A debugger finding shows the
      Werkzeug `__debugger__` interactive-traceback page / a reachable `/console` at an **unauthenticated**
      `200` — not a bare status or a generic 500. A signed-cookie finding shows the DECODED `session=` segments
      (base64/zlib) with the oversized/secret/serialized-blob flag — not a bare "a cookie exists". A
      `SECRET_KEY` finding shows the file/echo body signature at unauth. An operational-route finding shows the
      route's own body signature (`/metrics` prometheus text, `/healthz` JSON) — not a soft-404.
- [ ] **The signed cookie was DECODED, never forged here.** Each segment was base64/zlib-DECODED (no key); the
      cookie was NOT brute-forced, NOT re-signed, NOT replayed with a forged value — that brute/forge belongs to
      `secrets`/`deserialization`. Flag any sign/forge attempt in this skill.
- [ ] **Serializer distinction honored (no false RCE).** The DEFAULT Flask serializer is JSON — a forged
      default cookie is **auth-bypass/identity-flip, NOT RCE**. A pickle-RCE claim requires a concrete pickle
      sink consuming session data (app `pickle.loads`/`jsonpickle`/`yaml.load`, Flask-Caching ≤1.10.1,
      Flask-Session `SESSION_USE_SIGNER=False`/filesystem, a custom `SESSION_SERIALIZER`) — named + routed to
      `deserialization`, not asserted from a bare signed cookie.
- [ ] **CVE genuinely applies to THAT version + precondition.** The affected range includes the pinned Werkzeug
      version AND it is not the patched release. The **interactive-debugger** exec (CVE-2024-34069) additionally
      requires the debugger reachable + its attacker-interaction precondition; the **debugger-PIN** derivation
      requires leaked machine metadata; the `SharedDataMiddleware`/static **path traversal** requires that
      middleware/mount (Windows); the multipart **DoS** (CVE-2023-25577) is feasibility-only. Reject a bare
      version match on an unmet precondition.
- [ ] **Reachable, not just version-matched.** The debugger actually answers unauthenticated; the signed cookie
      is actually stateful/oversized; the pickle sink is actually present; the operational route actually
      responds. A present-but-secured surface (`DEBUG` off, no reachable debugger, a small opaque cookie) is
      informational.
- [ ] **No active exploitation here.** Confirmation is version + a differential + an unauthenticated-reachability
      check only. NO debugger-PIN derivation, NO `/console` code exec, NO `SECRET_KEY` **brute/forge**, NO
      session **re-sign/forge**, NO Jinja2 SSTI payload, NO multipart-DoS or path-traversal payload. The
      `SECRET_KEY`→forge→pickle chain is `deserialization`; Jinja2 SSTI is `ssti`; SSRF-reachable fetches are
      `ssrf-*`; exploitation belongs to `exploit-generator` (approval). Flag any attempt.
- [ ] **De-duped + correctly routed.** The route-level debugger/operational EXPOSURE belongs to
      `exposed-surface`; the disclosed secret VALUES (a `SECRET_KEY`, a credential inside the decoded cookie,
      a token in a traceback) belong to `secrets`; the recovered-key→forge→pickle chain belongs to
      `deserialization`; a Jinja2 SSTI belongs to `ssti`; a generic non-Flask library CVE (Jinja2, urllib3,
      requests, gunicorn) belongs to `cve-intelligence`. This finding is a Flask-core / Flask-misconfig issue,
      not a re-badge of another agent's finding.
- [ ] **Secrets redacted** (`SECRET_KEY` / cookie-carried credential / traceback-previewed token → fingerprint).
- [ ] **In scope.**

## CVSS integrity
Use the CVE's CVSS (or the exposure's demonstrated impact) but temper by reachability/exploitability in THIS
target. A reachable unauthenticated Werkzeug interactive debugger (`DEBUG=True` in prod → derivable-PIN exec) →
Critical/High; an oversized signed `session=` cookie carrying secrets, or a disclosed `SECRET_KEY` that enables
a forge chain → High (route the chain to `deserialization`); a stateful signed cookie with no secret → Medium;
an exposed `/metrics`/`/healthz` → Low/Medium; a version-only CVE match with the precondition unmet → Info/Low
with `potential_severity` carrying the version-matched ceiling. Justify from the evidence.

Run `scripts/cvss.py "<CVSS vector>"` for any **Medium+** finding to compute the base score (do not hand-assert it); the gate recomputes and flags drift.

Run `scripts/evidence_score.py --file <skill>/findings.json --id <finding-id> --readback --impact` for **every** finding to compute the 0-100 evidence-sufficiency score + band, write it into the finding's `evidence_score` block, and apply the band as a hard FLOOR (score < 55 KILL / 55-74 DOWNGRADE / >= 75 PASS -- a KILL can never be `accepted`); the gate recomputes the score and flags drift.

## Verdict (write into each finding's review{} block)
```json
"review": { "verdict": "accepted|blocked|rejected|needs-evidence", "reviewer": "flask-verify",
  "rubric": {"evidence":"pass","reproducibility":"pass","fp_gauntlet":"pass","cvss":"pass","coverage":"pass","scope":"pass"},
  "false_positive_checks": ["Werkzeug 2.0.3 Python/3.9 from Server banner + __debugger__ traceback + session= fingerprint; /console reachable unauthenticated, DEBUG=True; PIN derivation + exec NOT performed; route exposure → exposed-surface owns, PIN-exec → exploit-generator; not a cve-intelligence re-badge"],
  "scope_ok": true, "notes": "version from ≥2 target signals; debugger reachability only; cookie decoded not forged; SECRET_KEY→forge→pickle handed to deserialization; Jinja2 SSTI to ssti; exploitation deferred to exploit-generator" }
```
- `accepted` → `status: verified` → reporting / exploit-generator. `rejected`/`needs-evidence` → bounce.
