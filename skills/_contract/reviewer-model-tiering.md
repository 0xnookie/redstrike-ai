# reviewer-model-tiering — reviewers are read-only defense → Sonnet; executors stay Opus

Governs the `model:` pin on the agent roster. Separates the two populations by what they *do*, so each
runs on the cheapest model that is safe and sufficient for its job. This is the findings-per-$ lever: the
reviewers are the largest agent population, they run on every accepted/rejected finding, and their work is
*judgement*, not *attack*.

## The two populations

**Executors (offense) — stay `model: inherit` / Opus.** A vulnerability-class executor *attacks*: it crafts
and sends payloads, drives benign exploits, chains primitives. Sonnet's cyber-safeguard flags authorized
offensive pentest subagents (the standing `[cyber]` AUP rule — see `redstrike-executor-model-opus`), so
executors and feeders run on Opus. **Do not retier an executor or feeder.**

**Reviewers (defense) — `model: sonnet`.** A `*-verify` reviewer is read-only: it `Read`/`Grep`/`Glob`/`Bash`-es
an engagement's `findings.json` + evidence and renders a verdict (`verify-base.md` + `review-base.md`
altitude). It never crafts or sends an attack. Judging a findings file is a defensive, read-only task — it
does not trip the safeguard. The proof is already in-tree: the end-of-run exhaustion adversary
(`exhaustion-adversary`) has run on `model: sonnet` all along, doing exactly this kind of review work. Every
per-class `*-verify` reviewer is retiered to `sonnet` on the same basis.

**Cross-model second review stays distinct.** `adversarial-verify` (the high-stakes SECOND reviewer) is pinned
to `model: opus` — a DIFFERENT model than the now-`sonnet` primary reviewers — so an accepted High/Critical or
composite finding still faces two different review models and no single model's blind spot passes both. Its
bounded, high-stakes-only scope keeps the opus cost small. `exhaustion-adversary` (the end-of-run coverage
critic, not a per-finding reviewer) stays `sonnet`.

**`recall-audit` — `model: sonnet`.** The engagement-level recall reviewer ("what did we miss?") is read-only
too (it `Read`/`Grep`/`Glob`/`Bash`-es the coverage ledger + recon signals + `findings.json` and renders a
recall verdict — it never crafts or sends an attack), so it joins the reviewer (defense) population. Pinning it
to `sonnet` rather than `inherit` also makes it CROSS-MODEL by construction: it now runs on a different family
than the Opus executors whose completeness it is auditing, so a shared-model "we covered everything" blind spot
can't pass both the hunt and its recall audit. The `model_ledger.json` routing-$ assertion
(`verify_completion._model_diversity_check`) measures that this landed.

## Why this is ~0 recall cost

A reviewer's job is bounded and checklist-driven — apply the FP gauntlet + evidence-standard + de-dup +
severity-calibration to a finished finding. The gate's *recipe* lives in `verify-base.md` /
`counterevidence.md` / `severity-calibration.md` and in each reviewer's own checklist, not in the raw model
horsepower. Sonnet executes that recipe faithfully, so the expected precision/recall delta is ~0 while the
per-finding review spend drops substantially — a large findings-per-$ win.

## This is MEASURABLE, not asserted (do not run a live ablation here)

The precision/recall delta of the review gate is measurable with the committed harness. To measure the
tiering's effect, run the gate ablation on an FP-trap target with the reviewers tiered vs the prior Opus
pin and compare the precision/FP-discipline delta (model held constant per run, one variable at a time):

```
python scripts/benchmark.py --ablation --target <fp-trap> --gated <reviewed-dir> --bare <bare-baseline-dir>
```

Supporting measurements:

- `python scripts/benchmark.py --reviewer-discipline` — per-class `*-verify` FP-discipline unit suite
  (each reviewer must REJECT a static over-claim and ACCEPT a true-positive control). Expectation after
  retiering: every reviewer still passes. Degrades to a structural-only check when the `claude` CLI is
  absent, so CI stays green without a key.
- `runtime/model_ledger.json` (schema `model_ledger.schema.json`, producer `scripts/model_ledger.py`) —
  records the model each dispatched agent ACTUALLY ran on (role `reviewer` vs `executor` vs
  `exhaustion-adversary`/`secondary-review`), so the pin's ASSERTION is checked against reality and a
  silent same-model fallback is surfaced, never hidden.

The expectation to confirm: reviewer-discipline pass count unchanged and ablation precision/FP-discipline
delta within tolerance, at materially lower reviewer cost.

## Safeguard-fallback remedy (operator)

If a specific reviewer ever refuses on cyber grounds under Sonnet, the remedy is surgical: revert **that one**
reviewer's `model:` line back to `inherit` (it then runs Opus like the executors) and leave the rest on
`sonnet`. A runtime auto-fallback (detect the refusal, redispatch that reviewer on the inherited model, and
record it in `model_ledger.json`) is a separate `cli/runloop.py` follow-up — out of this lane.
