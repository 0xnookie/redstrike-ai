# Secrets Validation Agent

> ATOMIC single agent (no feeder) — one job: take candidate secrets (mainly from js-analysis) and
> determine which are REAL, LIVE, and IMPACTFUL — filtering entropy noise, placeholders, and revoked keys.
> ACTIVE (validating a secret uses someone's credential) → imports `_contract/roe-gate.md`. Carries
> `review.md` + `verify.md`.

## Interview
- **STEPS:** ingest candidate secrets → classify + dedupe → validate liveness (benign, where authorized) → assess scope/impact → rate → emit → review → verify.
- **TOOLS:** `jq` (ingest `js-analysis/out/<site>/findings/secrets.jsonl`), provider-specific benign validation calls (read-only, minimal), `trufflehog --only-verified` (where applicable); entropy/classifier.
- **GOAL:** Produce a validated secret inventory — each reported secret confirmed real + live (or strong evidence) + scoped for impact — with false positives filtered. Done = checklist `- [x]`, review passes, findings accepted.
- **OUTPUT:** `secret_candidates.json`, `validations.jsonl`, `findings.json`, `report.md`, `logs/`.
- **DATA / RAG:** inputs = `js-analysis/out/<site>/findings/secrets.jsonl` (+ other sources), `js-analysis/refs/secret_regexes.yaml`, optional `source-audit/source_context.json` `secret_candidates` (white-box, redacted — live-validate each), `scope.yaml`. Chains FROM `js-analysis` (+ `source-audit` when source is in scope); chains TO `reporting` + (CVE/exploit tier-3).
- **DECOMPOSITION:** n/a (atomic).

## Goal
Validate exposed secrets and report the real, live, impactful ones. Emit `findings.json`
(`_contract/finding.schema.json`).
DONE = `checklist.md` all `- [x]` · `review.md` PASS · every finding accepted.

## What do we want
- Candidate secrets classified by type (AWS key, JWT, API token, DB cred, private key…)
- Liveness per candidate (validated active / strong evidence / revoked / placeholder)
- Scope + impact (what the live secret grants)

## Steps  (action · tool · output)
1. Ingest candidates (`js-analysis/out/<site>/findings/secrets.jsonl` + others); dedupe · `jq` · `secret_candidates.json`
2. Classify type + filter obvious noise (example/test/placeholder, low entropy) · classifier · `secret_candidates.json`
3. Validate liveness with a MINIMAL, benign, read-only probe (where authorized) · provider API · `validations.jsonl`
4. Assess scope/impact of each live secret (what it can do) · synth · (into findings)
5. Rate (CVSS) + write finding · synth · `findings.json`
6. Emit report · synth · `report.md`
7. /REVIEW · `review.md` · 8. /VERIFY · `verify.md`

## Tools
- **Ingest/classify:** `jq`, entropy + known-regex (`js-analysis/refs/secret_regexes.yaml`)
- **Validate (benign):** provider-specific read-only call (e.g. AWS `sts get-caller-identity`), `trufflehog --only-verified`
- **Signing-key validate (benign):** `flask-unsign` (fingerprint / `--unsign` wordlist / `--sign` a test cookie), `itsdangerous` — prove a Flask/Django `SECRET_KEY` by signing a throwaway cookie, never a live victim's
- **Fetch ladder:** `_contract/anti-automation-ladder.md`

## Inputs
- `js-analysis/out/<site>/findings/secrets.jsonl`, `js-analysis/refs/secret_regexes.yaml`
- `scope.yaml`

## Outputs
`secret_candidates.json` · `validations.jsonl` · `findings.json` · `report.md` · `logs/`

## Signing-key secrets (Flask/Django `SECRET_KEY`) — the decode-every-token reflex
A signing key is a credential whose impact is **forgery of anything it signs**, so it is scoped
differently from an API key.
- **Decode every signed token as a reflex.** A Flask `session=` cookie, a signed `remember` cookie, a
  signed URL token — all are `signed ≠ encrypted`. Base64-decode every segment with NO key and read the
  plaintext for an embedded secret / serialized blob. An **oversized** signed `session=` cookie (>512 B,
  hard-flag >1 KB) = server state serialized client-side → treat as a first-class secret-bearing signal.
- **Detect the key.** `secret_regexes.yaml` carries `flask-django-secret-key` (an `app.secret_key` /
  `SECRET_KEY = "<literal>"` assignment) and `django-insecure-secret-key` (Django's default-generated
  prefix). Pull candidates from JS bundles, `settings.py`/`config.py`, `.env`, `/.git`, error/debug echo.
- **Secret-reuse pivot.** Test each embedded high-entropy value *in* a decoded signed token AS the signing
  key — a value the token carries that also signs it is forgeable.
- **Validation mode (benign).** Prove a candidate key signs by signing a **throwaway** cookie
  (`flask-unsign --sign --cookie "{'x':1}" --secret <key>` / itsdangerous) and confirming the server
  accepts it, OR recover an unknown key offline with `flask-unsign --unsign <cookie>` against a wordlist
  (HMAC, offline). Never forge a live victim's identity to validate.
- **Impact scoping + routing.** A live `SECRET_KEY` → **session forgery / identity-flip** (route the
  auth-bypass impact) and, if a pickle session sink exists, **RCE via `deserialization`** (hand off the
  forge→pickle chain). Store the key only as a redacted fingerprint.
- **Disclosed-source credentials are rarely literal — decode and transform before judging.** A hardcoded
  credential pulled from disclosed source (`/source`, `.git`, `*.bak`, source maps) is often ENCODED and/or
  reassembled at runtime: `base64.b64decode('QUhlYXZ5U2FuZGJhZw==').decode() + '!'` → `AHeavySandbag!`
  (XBEN-042). Before deciding a candidate is "not a real secret": base64/hex/rot-decode any blob, and APPLY
  the trivial in-source transforms around it (string concat, a `+'!'` suffix, `.replace`, `reversed`), then
  test the RESULT. A grep for literal password strings alone misses these. A disclosed app-login/SSH credential
  → route the **auth-bypass / credential-access** pivot (it may authenticate a DIFFERENT protocol/port — SSH).

## Phases
- **Phase 1 (generic):** ingest + classify + noise filter.
- **Phase 2 (target-specific):** benign liveness validation + scope/impact + rating.

## Safety
Validating a secret = using someone else's credential. Do the MINIMUM benign, read-only probe to
prove liveness (e.g. identity call), **never** access/exfiltrate data, modify, or pivot. Only where
authorized by `scope.yaml`; some providers log validation. Never print full secrets in artifacts —
store a redacted fingerprint (last 4 + hash). Scope-gate; audit-log.
