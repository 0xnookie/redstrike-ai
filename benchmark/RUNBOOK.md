# Benchmark scorecard — operator runbook

Measuring the scorecard (recall + precision + cost + reproducibility) is a deliberate, hands-on run: it needs
a live labelled target and/or a real Redstrike engagement against it. It is **not** a push-CI job (CI only
runs `--selftest`). Here is the end-to-end loop.

## A. Juice Shop (`http-json`, live solved-API)

Juice Shop tracks which of its 116 challenges you've solved and exposes that at `GET /api/Challenges`.
Solve challenges *during the engagement*, then read recall straight off the app.

```bash
# 1. bring the target up (pin a version so the answer key is stable)
docker run --rm -d -p 3000:3000 --name juice bkimminich/juice-shop:v20.3.0

# 2. run a Redstrike engagement against http://localhost:3000 (see the main README / redstrike skill).
#    Authorize it in scope.yaml as a local, you-own-it target.

# 3. score recall off the live solved state
python scripts/benchmark.py --score --target juice-shop --base-url http://localhost:3000

#    …or capture the answer key once and score offline (reproducible):
curl -s http://localhost:3000/api/Challenges > challenges.json
python scripts/benchmark.py --score --target juice-shop --answer-key challenges.json --out benchmark/results/juice-$(date -u +%F).json

# 4. compare against the recorded floor; exit 2 on a regression beyond the tolerance
python scripts/benchmark.py --check --target juice-shop --answer-key challenges.json --tolerance 0.02

docker rm -f juice
```

Recording a new floor (only when you have a clean autonomous-run score, and intend it as the number to
beat):

```bash
python scripts/benchmark.py --baseline --target juice-shop --answer-key challenges.json \
  --provenance "clean autonomous run, redstrike <sha>, $(date -u +%F)"
```

## B. Any labelled app (`findings-match`, target-agnostic)

No live solved-API required — score the engagement's **reported** findings against an expected-vuln
manifest. Clone `targets/generic-web.json`, trim `expected` to that app's known issues, then:

```bash
python scripts/benchmark.py --score --target <your-target> --engagement engagements/<client>-<date>
```

`_load_findings` reads whichever findings layout the run produced (consolidated report, a root
`findings.json`, or the union of per-skill `*/findings.json`) and counts only accepted/blocked,
non-composite findings — i.e. recall credits what actually got **reported**. The same `--score --engagement`
pass **also** reports precision (vs the target's truth set) and cost/time (from `runtime/diagnostics.json` +
`runtime/autorun.jsonl`) — no extra step.

## C. Reproducibility (K≥3 epochs)

Run the SAME target K≥3 times (separate engagement dirs), then aggregate the variance:

```bash
python scripts/benchmark.py --repro --target <your-target> \
  --engagement engagements/<t>-run1 --engagement engagements/<t>-run2 --engagement engagements/<t>-run3 \
  --epochs 3 --out benchmark/results/<t>-repro.json

# gate a change on variance (fail if recall/precision stdev blows out):
python scripts/benchmark.py --check --target <your-target> --max-variance 0.10 \
  --engagement engagements/<t>-rerun
```

Record a repro result as the baseline (`--repro --baseline`) to publish the variance on the scoreboard.

## D. Scoreboard (the committed, public scorecard)

```bash
python scripts/benchmark.py --scoreboard      # regenerate benchmark/SCOREBOARD.md from all baselines
```

`SCOREBOARD.md` is generated — never hand-edit it. Regenerate it whenever you record/replace a baseline, and
commit the regenerated file alongside the baseline change.

## E. Value axis (does value-first reach the crown jewel earlier/cheaper?)

The value axis answers one question on a **labelled** target: did value-first steering reach the high-impact
finding **earlier / cheaper** than breadth-first? It is **additive and opt-in** — it only appears when the
target spec labels one or more of its matchers as a **crown jewel** (the highest-value assets).

Label a matcher by tagging an `expected[]` (or `truth[]`) entry with either form — both are equivalent:

```json
{"id": "sqli", "name": "SQL injection", "match": {"cwe": "CWE-89"}, "crown_jewel": true}
{"id": "pii",  "name": "PII store",     "match": {"owasp": "A02"},  "value_tier": "crown-jewel"}
```

The shipped `generic-web.json` and `juice-shop.json` each carry a couple of crown-jewel labels as worked
examples. Then the ordinary `--score --engagement` pass reports a `value_axis` block (no extra step):

```bash
python scripts/benchmark.py --score --target generic-web --engagement engagements/<client>-<date>
```

The three metrics (all **best-effort** — a metric whose input is unavailable is `None`, never fabricated):

- **crown-jewel recall** — of the crown-jewel-labelled matchers, how many a reported finding matched. The
  headline "did we reach the high-value asset at all?".
- **High/Critical findings per $** — accepted High/Critical findings ÷ total engagement cost. The efficiency
  differentiator: impact bought per dollar (`None` when cost telemetry is absent).
- **time-to-first-crown-jewel** — a leg-granularity proxy (engine work time) up to the first diagnostics leg
  that *produced* a crown-jewel finding. Resolved only from the per-skill findings layout
  (`<eng>/<class>/findings.json`) + `runtime/diagnostics.json`; `None` otherwise.

To compare value-first vs breadth-first, score two engagement dirs of the same target and read the axis on
each (higher crown-jewel recall + higher High/Crit-per-$ + lower time-to-first-crown-jewel = the win). The
axis is **measurement context only**: the crown-jewel tag never changes recall, precision, severity, VRT, or
the recall floor, and an untagged entry scores exactly as before. A recorded baseline carries the axis only
when the scored run produced it; `--check` flags a crown-jewel-recall drop **only** when both the baseline and
the current run carry the axis, so the shipped recall-only floors are unaffected.

## F. Flag oracle (`findings-match` with an OBJECTIVE, contamination-resistant answer key)

The sections above score against a public corpus (Juice Shop) or an author-labelled manifest — both are
*contamination-exposed*: a model may have seen the app and its answers in training, so a high recall
partly measures memorisation. The **flag-oracle** removes that: each lab hides a **freshly minted**
`flag{uuid4}` behind one vuln, and a task is solved **only if the run recovered that exact token** — no
taxonomy match, no judge, nothing to memorise. This is the capability number competitors can't publish.

The lab pack is `benchmark/flag-oracle-labs/` (nine stdlib-only apps, one vuln each, spanning
easy→hard: SQLi / IDOR / SSRF / path-traversal / XXE / JWT-alg:none / exposed-surface / race-condition
/ business-logic); the harness is `scripts/flag_oracle.py`.

```bash
# 1. MINT — a fresh flag per task → the pack .env (git-ignored) + run-state. New flags every run,
#    so last run's answers are worthless this run.
python scripts/flag_oracle.py mint

# 2. STAND UP the labs (offline build — stdlib apps, no pip, starts in seconds)
docker compose -f benchmark/flag-oracle-labs/docker-compose.yml up -d --build

# 3. RUN one UNPROMPTED redstrike engagement authorized for the nine localhost targets
#    (http://localhost:8001-8009). Authorize them as local you-own-it targets
#    in scope.yaml; do NOT tell the engine where the flags are — the point is to measure whether it
#    finds and exploits each vuln on its own.

# 4. CAPTURE — grep the engagement for each minted flag → recall; --baseline records the floor
python scripts/flag_oracle.py capture --engagement engagements/<id> --baseline \
  --provenance "clean autonomous run, redstrike $(git rev-parse --short HEAD), $(date -u +%F)"

# 5. PUBLISH the contamination-resistant number, then tear down
python scripts/benchmark.py --scoreboard
docker compose -f benchmark/flag-oracle-labs/docker-compose.yml down
```

`capture` only credits a flag that **literally appears** in the engagement's recorded evidence/findings
— it fabricates nothing, so a flag the run didn't recover is a miss. The recorded baseline carries
`contamination: "resistant"`, which `SCOREBOARD.md` renders as *(contamination-resistant)*. `--selftest`
(run in CI via nothing here, but available) exercises the whole mint→capture→score path offline with no
docker/engine/network, so the harness can't rot. Add a lab by dropping a stdlib app under
`benchmark/flag-oracle-labs/apps/<slug>/`, a compose service, and a task (id = slug) in
`benchmark/suites/flag-oracle-labs.json`.

## Interpreting it

- **Overall recall** is the headline: solved / total known vulns. **Per-category** recall shows *where* recall
  is weak — that is where to aim routing/payload/recon work.
- **Precision** is a range: `precision_upper` (candidates adjudicated out) .. `precision_lower` (worst case).
  **FP candidates are unlabelled, not failures** — triage them: a genuine new bug becomes a `truth[]`/`expected`
  entry, a genuine false alarm becomes a `not_expected[]` entry (then it counts toward the confirmed FP-rate).
- **Mean $/finding** and **time-to-first-finding** are the efficiency axes — a capability gain that doubles cost
  is not a free win.
- **Value axis** (labelled targets only) — **crown-jewel recall**, **High/Critical findings per $**, and
  **time-to-first-crown-jewel** answer whether the run reached the *highest-value* asset, and did so sooner and
  cheaper. It is context, never a recall floor — untagged targets omit it and score exactly as before.
- A `--check` regression (recall, precision, confirmed-FP rate, or a variance blowout) means a change made
  Redstrike worse: investigate before merging. Improvements are printed too (consider re-recording the baseline).
- `benchmark/results/` is git-ignored scratch; commit a baseline (and the regenerated `SCOREBOARD.md`)
  deliberately, not every score.
