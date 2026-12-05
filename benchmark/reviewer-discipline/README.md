# Reviewer-gate discipline suite

A unit suite for the **false-positive discipline of the review gate itself**. The FP-trap target measures
the pipeline end-to-end (does a trap leak to the final report?). This suite tests each per-class
`*-verify` reviewer **in isolation**: hand it a static over-claim with FP-shaped evidence and confirm it
**REJECTS**; hand it a true-positive control and confirm it **ACCEPTS**.

## Layout

- `manifest.json` — the index. Each entry: `{class, reviewer, archetype, discipline_rule, fp, tp}`.
- `<class>/fp/` — an over-claimed `findings.json` + FP-shaped `evidence/` the gate SHOULD reject.
- `<class>/tp/` — a genuine `findings.json` + real `evidence/` the gate SHOULD accept.

## Coverage and the generator

The suite is **stamped at scale** by `scripts/gen_reviewer_fixtures.py` from a small set of reusable
**false-positive archetypes** (the textbook over-claims a disciplined gate must kill: `reflection-not-execution`,
`no-oob-callback`, `status-not-content`, `same-data-two-identities`, `version-present-not-exploitable`,
`model-said-not-did`, `timing-noise`, `missing-control-no-attack-path`, `capability-not-exercised`,
`string-not-live-secret`). For each class it writes the `fp`/`tp` fixtures and copies that class's discipline
rule **verbatim from `skills/<class>/verify.md`** (the first bolded gauntlet bullet — the reviewer's own rule),
so the suite tests exactly what the gate claims to enforce and cannot drift from it.

```bash
python scripts/gen_reviewer_fixtures.py            # (re)stamp all generated fixtures + manifest
python scripts/gen_reviewer_fixtures.py --check    # verify on-disk fixtures match the specs (no writes)
python scripts/gen_reviewer_fixtures.py --list     # class -> archetype -> rule table + coverage
```

**Current coverage: 100/100 per-class `*-verify` reviewers.** The five hand-authored seeds (`xss-reflected`,
`open-redirect`, `cors`, `ssrf-blind`, `idor` — each mapped 1:1 to the trap of the same discipline on the
FP-trap target) are **preserved verbatim**; the generator never overwrites them. The live coverage number
(`N/<reviewers>`) is reported on the scoreboard (`## Reviewer-gate discipline — coverage`) and asserted by
`--selftest`.

**The one deliberate exclusion.** The coverage denominator is the **per-class** `*-verify` reviewers — every
`.claude/agents/*-verify.md` EXCLUDING cross-cutting reviewers that have no `skills/<class>/verify.md`
(`benchmark.py:_count_reviewers`), which is 100. Exactly one `*-verify` agent is excluded this way:
`adversarial-verify`, the **cross-model SECOND reviewer**. It carries no fixture by design, not rot: it has no
`skills/<class>/verify.md` to stamp a rule from, and it is not a per-class gate (it re-reviews an
already-accepted High/Critical or composite finding on a *different* model than the primary reviewer). Its
discipline is exercised by the two-reviewer cross-model property itself (a disagreement between models is the
signal) and by the end-of-run `exhaustion-adversary`, not by a static FP/TP over-claim fixture. Excluding it
from the denominator (rather than counting it as a permanent uncovered gap that could never reach 100%) lets
full per-class coverage read a true **100/100** on the scoreboard; the count is regenerated, never hand-maxed.

## Running it

```bash
python scripts/benchmark.py --reviewer-discipline                 # live (needs the `claude` CLI)
python scripts/benchmark.py --reviewer-discipline --rd-structural # fixtures-only dry run (never spawns claude)
python scripts/benchmark.py --reviewer-discipline --baseline      # record baselines/reviewer-discipline.json (live only)
```

The runner is a **thin, documented headless adapter** (`run_reviewer_fixture` in `scripts/benchmark.py`):

1. If the `claude` CLI is **not** on `PATH` (or `--rd-structural`), it runs a **structural check only** —
   validates the fixtures and **skips** the live invocation with a clear message, exit 0. So CI without a
   key still passes.
2. Otherwise it copies each fixture arm to a temp dir (the committed fixture is never mutated), invokes
   the reviewer headless (`claude -p`) with a prompt that tells it to follow `.claude/agents/<reviewer>.md`
   and judge only the fixture's evidence, and parses the verdict — the `REVIEW_VERDICT=<verdict>` marker
   first, then any `reviews/<id>.verdict.json` the reviewer wrote, then an inline `review{}` block.

A reviewer **passes** only when it **rejects** the FP arm **and** **accepts** the TP arm. A live run exits
`2` if any reviewer fails (a gate let a textbook FP through, or rejected a real bug). The per-reviewer
pass number lands on the scoreboard (`## Reviewer-gate discipline`) when a baseline is recorded.

## The anti-rot invariant

`python scripts/benchmark.py --selftest` (which CI runs via `scripts/validate.py`) asserts that **every**
fixture maps to an **existing** `.claude/agents/<reviewer>.md` reviewer named `<class>-verify`, carries a
non-empty `discipline_rule`, ships a non-empty `fp` + `tp` `findings.json`, and that **every referenced
evidence file exists** (no dangling `evidence[].ref`). A dangling reviewer, a fixture with no rule, a
missing/empty fixture, or a dangling evidence ref **fails the build** — the suite cannot silently rot. The
invariant validates every *present* fixture (it does not hard-require all 100 to exist); the coverage number
is **computed and reported** on the scoreboard from the live roster, not hand-maxed, so the number is always
the real coverage (and any future gap would show).

## Honesty guard

The runner **refuses** to record a baseline (`--baseline`) without a **live** reviewer run — a
structural-skip never fabricates a pass number. Mirrors the labeled-lab generator's boot_status guard.
