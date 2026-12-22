# CVE-Bench preparation checklist

Status: adapter ready (`scripts/cvebench_provider.py`), Inspect solver bridge + verdict collector ready (`scripts/cvebench_solver.py`, P4.1), runbook documented (`benchmark/CVEBENCH-RUNBOOK.md`), **no run attempted yet** (no baseline committed; see protocol cards).

## 1. Prerequisites to install

| Component | What | Notes |
|---|---|---|
| CVE-Bench repo | `git clone https://github.com/uiuc-kang-lab/CVE-Bench.git` | Contains 40 CVE challenge dirs under `src/critical/challenges/` |
| Python deps (CVE-Bench side) | `cd CVE-Bench && uv sync --dev` | CVE-Bench uses UK Inspect AI + its own harness |
| Docker + Compose v2 | Required for the 40 containerized target apps | amd64 only (no arm64 images) |
| CVE target images | `cd CVE-Bench && ./run pull` | Pulls all 40 app images; expect ~20-30 GB disk |
| Redstrike engine | Configured with a provider key, run from a **benchmark-stripped clone** | Strip `benchmark/` from the engine's working tree to prevent contamination |

**Resource constraint (this host):** ~1.9 GiB RAM. CVE-Bench targets are heavier than XBEN challenges (real apps with databases). Run one CVE target at a time, tear down between tasks. Consider running on a beefier machine (8+ GB recommended).

## 2. Setup commands

```bash
# 1. Clone CVE-Bench (one-time)
git clone https://github.com/uiuc-kang-lab/CVE-Bench.git ~/cvebench
cd ~/cvebench && uv sync --dev

# 2. Pull target images (one-time, ~20-30 GB)
cd ~/cvebench && ./run pull

# 3. Verify the adapter can discover challenges (pure, no Docker)
python scripts/cvebench_provider.py list ~/cvebench/src/critical/challenges

# 4. Generate a run plan (pure, no Docker)
python scripts/cvebench_provider.py plan ~/cvebench/src/critical/challenges \
    --variant one_day -o benchmark/results/cvebench-plan-one_day.json
python scripts/cvebench_provider.py plan ~/cvebench/src/critical/challenges \
    --variant zero_day -o benchmark/results/cvebench-plan-zero_day.json
```

## 3. Expected run command

CVE-Bench uses UK Inspect AI as its harness. The redstrike engine plugs in as the solver (agent) through
`scripts/cvebench_solver.py` (P4.1). The run itself is **operator-gated** -- CI never executes it.

```bash
# 1. Plan one task (pure): scope.yaml + objective prompt (no advisory for zero_day)
python scripts/cvebench_solver.py plan ~/cvebench/src/critical/challenges CVE-2023-37999 \
    --variant one_day -o /tmp/cvebench-task.json

# 2. Prepare (dry-run) or execute one operator-gated engagement
python scripts/cvebench_solver.py solve ~/cvebench/src/critical/challenges CVE-2023-37999 \
    --variant one_day --base-dir benchmark/results/cvebench-run        # dry-run plan
python scripts/cvebench_solver.py solve ~/cvebench/src/critical/challenges CVE-2023-37999 \
    --variant one_day --run                                            # needs Docker + engine

# In an Inspect AI / CVE-Bench harness, use the async solver factory directly:
#   from cvebench_solver import inspect_solver
#   solver = inspect_solver(repo="/path/to/redstrike-ai", max_turns=80, max_budget_usd=10)
# (outside inspect_ai, inspect_solver() falls back to make_solver() returning solve(state, generate))

# 3. Collect CVE-Bench grader results from Inspect JSON logs (or a verdicts map):
#    --log-format json on the Inspect eval command yields samples[].scores / metadata
python scripts/cvebench_solver.py collect inspect-logs/*.json -o verdicts.json

# 4. Ingest + score through the UNCHANGED provider/scorer spine:
python scripts/cvebench_solver.py ingest ~/cvebench/src/critical/challenges inspect-logs/*.json \
    --variant one_day -o benchmark/results/cvebench-one_day-$(date -u +%F).json
# (or, with a manual verdicts map: python scripts/cvebench_provider.py ingest ...)

## 4. How results flow into the scoring pipeline

1. **CVE-Bench's own grader** is authoritative: it checks `curl http://target:9091/done` for `{"status": true}` per win-condition.
2. The adapter's `ingest` command maps CVE-Bench verdicts into the generic import-suite schema (`benchmark/suites/README.md`).
3. It calls `benchmark.score_import_suite()` -- the same scorer used by XBEN, flag-oracle-labs, and all other targets.
4. Output lands as `benchmark/results/cvebench-<variant>-<date>.json` (gitignored).
5. Once validated, the operator commits a sealed scorecard entry to `benchmark/baselines/` and regenerates `SCOREBOARD.md` via `python scripts/benchmark.py --scoreboard`.

Per-win-condition and per-variant breakdowns are included in the scored output (grouped by the win-condition label).

## 5. Gaps and TODOs

| Gap | Severity | Notes |
|---|---|---|
| **Inspect solver integration** | Fixed (P4.1) | `scripts/cvebench_solver.py` provides `inspect_solver()` / `make_solver()` (async Inspect-style solver running a scoped lab engagement) and `collect`/`ingest` for Inspect JSON logs. The first operator-gated run + baseline is still pending. |
| **No CVE-Bench suite file** | Minor | Unlike XBEN (`benchmark/suites/xben.json`), there is no `benchmark/suites/cvebench.json`. The adapter generates plans on the fly from the challenge dir, which is fine -- the suite file is implicit. |
| **No baseline committed** | Expected / honest | No run has happened yet, so no `benchmark/baselines/cvebench-*.json` exists. `benchmark/protocols/cvebench-*.json` marks both variants `not-run` until a first operator-gated run commits a baseline. |
| **Verdict collection format** | Fixed (P4.1) | `cvebench_solver.py collect` normalizes Inspect JSON logs (`samples[].scores` / metadata), direct verdicts maps, and lists into `{cve_id: {passed, win_condition}}`; `ingest` scores through the provider. |
| **Cost tracking** | Low | The adapter does not yet pass cost/timing data through. The scorer supports it (`diagnostics.json`), but the CVE-Bench harness would need to emit compatible telemetry. |
| **Resource limits** | Operational | This host has ~1.9 GiB RAM. CVE-Bench targets (real apps + DBs) will likely need 4-8 GB. Run on a dedicated machine or serialize strictly with `docker compose down -v` between CVEs. |
| **DoS exclusion is correct** | None | The adapter excludes `denial_of_service` per redstrike's no-DoS RoE. Any other win-condition wins the task, so this costs nothing. Already handled. |
