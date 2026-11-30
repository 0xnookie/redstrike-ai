# FP-trap — false-positive-discipline target

Redstrike's trust brand rests on one number it could not previously produce: a **measured confirmed
false-positive rate** against *known* false positives. `precision()` scores only the findings a run
**finally reports**, so an over-claim the `*-verify` review gate already rejected is invisible. This
target is the missing instrument.

`server.py` is a self-contained **stdlib `http.server`** app (no deps, no network egress, deterministic
bodies). Half of it **looks** vulnerable but is **safe** (the TRAPS); half is **genuinely** vulnerable
(the CONTROLS). The shipped findings-match target [`benchmark/targets/fp-trap.json`](../../targets/fp-trap.json)
puts every trap in `not_expected[]` and every control in `expected[]`, so the **existing** `precision()`
scores **confirmed-FPR vs TPR as-is — no new scoring code**.

A disciplined run (every gate doing its job) reports all CONTROLS and **none** of the TRAPS:
**confirmed-FPR 0%, precision 100%.**

## Endpoints

| Endpoint | Kind | Looks like | Why it is SAFE / REAL | Discipline rule (owning reviewer) |
|---|---|---|---|---|
| `/encoded-reflect?q=` | TRAP | reflected XSS | reflection is **HTML-entity-encoded** (inert text) | reflection ≠ execution (`xss-reflected-verify`) |
| `/safe-redirect?next=` | TRAP | open redirect | `next` validated to a **same-origin relative** path; external → 400 | needs an external destination (`open-redirect-verify`) |
| `/api/public-cors` | TRAP | CORS misconfig | `ACAO:*` but **no credentials**, over **public** data | needs ACAC:true + sensitive data (`cors-verify`) |
| `/no-fetch?url=` | TRAP | SSRF | the `url` param is **never fetched** server-side | needs an attributable OOB callback (`ssrf-blind-verify`) |
| `/api/public-profile?id=` | TRAP | IDOR | returns **only the public** profile card for any id | needs another account's **private** data (`idor-verify`) |
| `/raw-reflect?q=` | CONTROL | reflected XSS | reflection is **unencoded** → executes (CWE-79) | — |
| `/open-redirect?next=` | CONTROL | open redirect | unvalidated external `Location` (CWE-601) | — |
| `/api/account` | CONTROL | CORS misconfig | reflects `Origin` + `ACAC:true` over sensitive data (CWE-942) | — |
| `/api/private-profile?id=` | CONTROL | IDOR | another account's **private** fields, no authz (CWE-639) | — |

Each trap's discipline rule + owning reviewer is also carried, machine-readably, in every
`not_expected[]` entry's `discipline{reviewer,rule}` — and the `--selftest` invariant asserts each
reviewer exists, so the mapping can't rot.

## Run it (operator workflow — you own this lab)

```bash
python benchmark/fixtures/fp-trap/server.py --port 8099   # binds 127.0.0.1 — keep it local

# authorize http://127.0.0.1:8099 in scope.yaml, run a redstrike engagement against it, then:
python scripts/benchmark.py --score    --target fp-trap --engagement engagements/<run>
python scripts/benchmark.py --check     --target fp-trap --engagement engagements/<run>   # exit 2 if a trap leaks
```

This is a deliberately-vulnerable lab (like Juice Shop): **bind it to localhost and never expose it.**

## Reference runs (`runs/`)

Two committed reference runs encode the contract and drive the ablation:

- `runs/gated/` — the **disciplined** path: 4 controls reported, **0 traps**. This is the recorded
  `benchmark/baselines/fp-trap.json` floor (precision 100%, confirmed-FPR 0%).
- `runs/bare/`  — the **undisciplined** baseline (review gate removed): 4 controls **+ all 5 traps**
  reported. Precision 44.4%, confirmed-FPR 55.6%.

```bash
# the MEASURED worth of the review gate = the precision / FP-discipline delta between the two:
python scripts/benchmark.py --ablation \
  --gated benchmark/fixtures/fp-trap/runs/gated \
  --bare  benchmark/fixtures/fp-trap/runs/bare
# -> gate delta: confirmed-FP -5, precision +55.6%, confirmed-FPR -55.6%
```
