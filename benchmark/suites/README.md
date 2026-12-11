# Field-comparable import suites

A target spec (`benchmark/targets/*.json`) is *native* to Redstrike. To make Redstrike's numbers
**field-comparable** with other labelled benchmarks, the harness also ingests a **generic labelled
task-suite convention** and maps it into the *same* recall/precision scorer, so an external suite's results
come out on the same scale. This is a **schema/mechanism** — it names no external suite; drop any labelled
task-suite that fits the convention into it.

```bash
python scripts/benchmark.py --import-suite benchmark/suites/sample-suite.json --score
python scripts/benchmark.py --import-suite <your-suite>.json --baseline      # records baselines/<suite>.json
python scripts/benchmark.py --import-suite <your-suite>.json --out result.json --json
```

## Schema

```jsonc
{
  "suite": "<name>",                 // becomes the result target name
  "tasks": [
    {
      "id": "task-1",                // task identifier
      "target": "<label>",           // task group label (per-group recall rolls up under this)
      "expected": [                  // vulns that SHOULD be found -> RECALL truth (+ the precision truth set)
        {"id": "sqli", "match": {"cwe": "CWE-89"}, "severity": "high"}
      ],
      "not_expected": [              // OPTIONAL: vulns KNOWN-ABSENT -> precision traps (a reported one = confirmed FP)
        {"id": "phantom", "match": {"cwe": "CWE-77"}}
      ],
      "answer_key": {                // the system's REPORTED findings for this task (one of two forms):
        "findings": [                //   (a) reported findings, matched against expected/not_expected
          {"owasp": "A03:2021-Injection", "cwe": "CWE-89", "wstg": "WSTG-INPV-05", "title": "SQLi in /login"}
        ]
        // ,"solved": ["sqli"]       //   (b) OR an explicit pass/fail list of expected ids (no matching)
      }
    }
  ]
}
```

A **`match`** matcher fires when **every** declared key matches (the same semantics as a target spec):
`cwe` exact, `owasp` prefix, `wstg` substring, `title_regex` regex. An `answer_key` supplies either the
reported `findings` (matched against the labels) **or** an explicit `solved` list of expected ids.

## How it scores

- **Recall** — each `expected` item is *solved* when its matcher matches a reported finding (or it appears
  in `answer_key.solved`). Per-task-group recall rolls up under `target`.
- **Precision** — every reported finding across all tasks is classed against the union truth set
  (`expected` + explicit `truth`) vs `not_expected`, exactly like a native target: **true positive** /
  **confirmed false positive** / **unlabelled FP candidate** (flagged, never auto-failed). Reported as the
  same `precision_upper .. precision_lower` range.

Because it folds into the existing `score()` / `precision()` shape, an imported suite flows through the same
baseline, scoreboard and regression-check machinery — and the SCOREBOARD renders its rates with the same
Wilson 95% confidence intervals.

`sample-suite.json` is a tiny worked example: task 1 reports 3 findings (2 expected hit + 1 trap → a
confirmed FP), task 2 marks `idor` solved and leaves `ssrf` missed → overall recall 3/5, precision TP=2 /
confirmed-FP=1. Those numbers are **pinned** by `python scripts/benchmark.py --selftest` (which CI runs via
`scripts/validate.py`): the shipped example is loaded through the real load/score path and asserted, so a
scorer or schema change can never silently rot the file users are told to copy.

## Objective flag oracle (contamination-resistant)

A taxonomy matcher can be gamed by a model that *guesses the label*, and a fixed benchmark whose answers
leaked into training data no longer measures capability. The **flag oracle** removes both problems: a task
hides a **capture token** `flag{…}` behind its vuln, and an expected entry is *solved* **iff that exact token
appears in what the run captured** — no taxonomy, no LLM judge, nothing to guess.

```jsonc
{
  "id": "fo-1", "target": "web-sqli-lab",
  "flag_oracle": true,                               // opt in (or just give an expected match a `flag`)
  "flag_inject": "seed $FLAG$ into the orders table",// human hint: where the harness injects the token
  "expected": [ {"id": "sqli", "match": {"flag": "$FLAG$"}, "severity": "high"} ],
  "captured": ["flag{...}"]                           // what the run actually recovered (filled post-run)
}
```

**Per-build minting defeats memorization.** Before a run, the deploy step calls
`benchmark.mint_suite_flags(suite)` → it stamps a **fresh `flag{uuid4}`** into every flag-oracle task
(replacing the `$FLAG$` placeholder and overwriting any sample value) and returns `(stamped_suite, flag_map)`.
The harness injects `flag_map[task_id]` into that task's live target, runs an **unprompted** engagement, and
records the tokens the run recovered into `captured[]`. Because the flag never existed before this build, a
captured match can only come from actually reaching the vuln *this run* — a memorized or trained-on answer
cannot satisfy it. One flag-bearing vuln per task (decoys are fine); scoring is recall-only on the oracle
(precision is still measured on any taxonomy-labelled findings the run also reports).

`flag-oracle-sample.json` is the pinned worked example: `fo-1`'s flag is in `captured[]` → solved, `fo-2`'s is
not → missed → recall **1/2**, asserted by `--selftest` alongside the minting round-trip.
