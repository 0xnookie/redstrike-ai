# Cost controls, adaptive coverage, and model failover (P1.2)

P1.2 turns the single global `--max-budget-usd` into a bounded spending plan, adds measured cost/token
attribution, and lets autonomous runs fail over across a provider/model pool instead of dying on a
quota/auth/rate-limit/outage error.

## 1. Budget guardrails

New opt-in flags on `redstrike run` (defaults preserve the previous behavior):

| Flag | Effect |
|---|---|
| `--task-budget-usd USD` | Per-leg (single-session loop) / per-shard (concurrent pool) budget cap. Also protects a default reserve (`max(2 * BUDGET_FLOOR, 12% of total)`). |
| `--reserve-usd USD` | Explicit USD reserve protected for the final **forced wrap-up** leg. Once remaining budget falls to `<= reserve`, the next leg gets the remaining reserve + the BUDGET-WALL landing clause. |
| `--model-pool "P=M,P=M,..."` | Ordered provider/model failover pool (see below). |
| `--prefer-cheap-model` | With `--model-pool`: prefer entries carrying a lower `cost_rank` (cost-aware selection). |
| `--coverage-profile {full,ctf}` | Adaptive coverage profile for this run (overrides `scope.yaml coverage_profile`). |

When neither `--task-budget-usd` nor `--reserve-usd` is passed, the budget planner is legacy-compatible:
each leg still receives the remaining global budget (floored at `BUDGET_FLOOR`) and the existing
`BUDGET_RESERVE_FRAC` BUDGET-WALL clause still fires in the final reserve band.

Example (cap every leg at $2, protect $3 for landing):

```bash
redstrike run acme-2026-10 --autonomous --max-budget-usd 20 \
  --task-budget-usd 2 --reserve-usd 3
```

## 2. Cost attribution

Every autonomous loop writes `runtime/cost_attribution.json` and attaches `cost_attribution` to the
diagnostics run record. The block contains:

```json
{
  "total_cost_usd": 1.75,
  "tokens_in": 170,
  "tokens_out": 15,
  "legs": 3,
  "findings": 2,
  "cost_per_finding_usd": 0.875,
  "by_model": {"A": {"cost_usd": 1.5, "tokens_in": 150, "tokens_out": 15, "legs": 2}},
  "by_shard": {"shard-2": {"cost_usd": 0.25, "tokens_in": 20, "tokens_out": 0, "legs": 1}},
  "by_role": {"executor": {"cost_usd": 1.5, "tokens_in": 150, "tokens_out": 15, "legs": 2}},
  "by_kind": {"initial": {"cost_usd": 1.0, "tokens_in": 100, "tokens_out": 10, "legs": 1}}
}
```

Per-leg `legs[]` records now also carry `tokens_in` / `tokens_out` (plus `model` / `role` / `shard`
where applicable) so attribution is measured from the engine stream rather than asserted.

## 3. Adaptive coverage profiles

`coverage_ledger.json` is still planned deterministically from the routing map, but an operator can
choose a profile:

- **`full` (default)** — unchanged: every routed class is `pending` and owes coverage/depth.
- **`ctf`** — single-objective CTF mode. Pending breadth classes become `skipped` with an explicit
  reason naming the `ctf-solver` mission, and the ledger carries `coverage_profile: "ctf"` plus
  `explicit_operator_scope: true` / `scope_provenance` (so the recall audit treats the skips as an
  explicit operator-scope narrowing, not a silent recall cut). The launcher's first prompt becomes a
  ctf-solver-focused prompt and later legs use a ctf continue prompt, avoiding the "full 48-category
  pipeline spends $7+ on a single-vuln CTF" failure.

Set it per engagement in `scope.yaml`:

```yaml
coverage_profile: ctf
```

or override per run with `--coverage-profile ctf` (or directly:
`python scripts/coverage.py --set-profile ctf --engagement engagements/<id>`).

## 4. Model / provider failover pool

`--model-pool` takes an ordered list of `provider=model` entries (bare `model` uses `anthropic`):

```bash
redstrike run acme-2026-10 --autonomous \
  --model-pool "anthropic=claude-opus-5-5,openrouter=deepseek/deepseek-v4.1-flash,deepseek=deepseek-flash" \
  --allow-unproven-model
```

Behavior (`cli/redstrike_cli/llmpool.py`):

- Entries are tried in priority order. On a crashed leg the loop classifies the failure
  (`rate-limit` / `auth` / `unavailable` / `crash`), records it in `runtime/llm_pool_state.json`, puts
  that entry into an exponential cooldown (60s, 120s, ... capped at 3600s), and immediately fails over
  to the next healthy entry (no terminal `engine-crash` while another healthy entry remains).
- A clean leg resets that entry's failure count/cooldown.
- If every entry is in cooldown, the run stops honestly as `engine-crash` with a
  `model pool exhausted ...` cause; clear/reset `runtime/llm_pool_state.json` to retry.
- Third-party entries use the same live-eligibility gate as a normal provider selection
  (`--allow-unproven-model`, or a current-sha attestation); an ineligible entry refuses the launch
  (dry-run warns only).
- Switching between providers restores the baseline env first and applies the entry's provider env
  plan (via `providers.resolve_env` / `apply_resolution`) so a previous provider's base_url/token/
  model cannot leak across entries. Secrets still live only in env/the secret store, never argv/logs.
- `--model-pool` is for the single-session loop; the concurrent `--shard-models >1` pool already fans
  out one model per shard (pick one mechanism).
- Optional `#cost_rank` suffix on a pool entry gives `--prefer-cheap-model` a cost ordering, e.g.
  `--model-pool "anthropic=claude-opus-5-5#9,anthropic=claude-sonnet-5-5#3" --prefer-cheap-model`
  selects the lower `cost_rank` first while still failing over to the other entry after a failure.

## 5. Verification

- `cli/tests/test_costguard.py` — budget policy math (legacy / task cap / reserve / wrap-up),
  attribution breakdown, `cost_attribution.json`.
- `cli/tests/test_llmpool.py` — pool parsing, classification, cooldowns, persistence, env controller.
- `cli/tests/test_p12_loop.py` — forced wrap-up prompt + task-capped budgets in the loop, provider
  failover with persisted cooldown, pool-exhausted crash, cost attribution annotation, pool shard caps.
- `cli/tests/test_p12_cli.py` — new run flags, coverage-profile resolution, model-pool validation.
- `scripts/tests/test_coverage_profiles.py` — full vs ctf profiles, validation, `--set-profile` CLI.
