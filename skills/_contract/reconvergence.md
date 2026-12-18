# re-convergence — feed findings BACK into recon until a fixpoint

The recall fixes so far add breadth and depth **within what recon found at the start**: the coverage
ledger proves which classes ran, the surface ledger proves how much of the *recon-time* surface each was
tested against, the escalation ladder keeps an empty high-prior surface open. All of them assume the
attack surface is fixed after recon. It is not.

**Hunting discovers new surface.** An SSRF reaches an internal host or cloud metadata; a finding leaks an
API base-url, a vhost, a subdomain, or new parameters; an auth bypass yields the second identity IDOR/BOLA
needed; a config leak exposes endpoints recon never saw. In a single-pass pipeline (recon → plan → hunt →
report) none of that flows back — the newly-found surface is never routed to the executors that should
test it, and a run can reach `report` having never re-converged. That is the single-pass recall leak (the
juice-shop-2026-10-20 shape: terminate before closure, half the surface never routed).

## The rule
A finding that reveals a new **signal** or new **surface** RE-OPENS the classes that signal/surface now
routes to, and the engagement is **DONE only at the fixpoint** — a re-convergence pass that adds nothing
new. Re-convergence is to *discovered-during-the-hunt breadth* what the escalation ladder is to depth and
the surface ledger is to recon-time breadth.

## The loop (engagement-level; the orchestrator drives it)
1. **Emit** — when any executor discovers new surface/signal, it appends an observation to
   `<eng>/reconvergence/inbox.jsonl`, one JSON record per line:
   `{"source":"ssrf","signals":["asset:cloud","param:url-fetching"],
     "surface":[{"kind":"endpoint","value":"http://169.254.169.254/latest/meta-data/","discovered_by":"ssrf"}]}`
   (`signals` use the `routing-map.json` vocabulary; `surface.kind` ∈ the surface-ledger kinds.)
2. **Plan** — `python scripts/reconverge.py --plan --engagement <dir>` diffs the inbox against the two
   ledgers and reports: `added_signals`, `added_surface`, `reopen` (terminal classes to re-run), and
   `replan_candidates` (out-of-phase classes a new signal matched — an operator scope decision).
3. **Apply + re-hunt** — `reconverge.py --apply` flips the reopened classes back to `pending`, folds the
   new signals/surface into the ledgers, then the orchestrator runs those classes against the new surface.
   New discoveries append more inbox records.
4. **Repeat to the fixpoint** — `reconverge.py --validate` passes (exit 0) when a pass adds nothing new.

## Scope safety
A new signal only auto-reopens a class whose phase is **already active** (`attempted`/`skipped`). A signal
that matches an **out-of-phase** (`n/a`) class — e.g. `asset:smart-contract` implying the whole web3 phase —
is surfaced as a `replan_candidate`/`replan_phase` for the operator, **never auto-activated** (a new phase
is a scope decision). `blocked` classes are left for the operator too.

## Termination (why the loop always ends)
Each pass processes only the **delta** — signals/surface not already in the ledgers — and `--apply` folds
that delta in, so the seen-set grows monotonically and never shrinks. Signals come from a finite vocabulary
and discoverable surface is finite, so the delta empties after finitely many passes and `--validate` goes
green. `MAX_ROUNDS` is a safety bound against a misbehaving emitter, not a feature limit.

## Gate posture (incremental, like surface started)
Once a consolidated report exists **and** a non-empty `reconvergence/inbox.jsonl` exists,
`verify_completion.py --engagement` **hard-fails** while a pass still has un-routed signals/surface — a
report may not ship over mid-hunt discoveries that were never re-converged. No inbox ⇒ no gate
(re-convergence is opportunistic: a clean engagement that discovered no new surface simply has none).

## Mechanical backstop — the narrated-only leak (`surface_observed.py`)
Step 1 (Emit) is the one **voluntary** seam in the framework: surface found mid-hunt is routed back only
if an executor chooses to append it. When a new endpoint is merely **narrated** — "found
`Account/ChangeEMail` (ATO vector)" in the run log — and never emitted, it slips past BOTH gates: the
surface gate covers recon-time surface only, and this gate is inbox-conditional ("no inbox ⇒ no gate").

The backstop closes that the way the write-gate closed the approvals gap — mechanically, keyed on
**evidence not memory**. To discover an endpoint at all, a request had to cross the chokepoint that logs
it: every bespoke request funnels through `rs_http` → `runtime/http_log.jsonl`, and proxied traffic is
exported to `proxy-context/http_history.json`. `scripts/surface_observed.py` reconciles those against the
surface ledger:
- `--apply` folds every in-scope, exists-status **endpoint** touched on the wire but absent from the
  ledger into this inbox as an `endpoint` observation (idempotent — never re-emits one already in the
  inbox or ledger). The autonomous loop runs it between legs, **before** the fixpoint, so the emission is
  routed + re-hunted in the same pass (`run_plan_steps` step 3b).
- `--validate` is the detect half: `verify_completion.py` runs it at close as a HARD gate, so a
  single-shot run that never reconciled still can't ship over a touched-but-untracked endpoint.
Endpoints only (paths) — the clean signal; wire params are fuzzing-noisy and stay the feeders' job.

## Advisory sibling — the probe journal (NOT a gate, never folded back)
The re-convergence inbox and its `surface_observed.py` backstop both fold **discovered surface** back into
the ledgers: authoritative, gated, and ingested by the fixpoint. The **probe journal**
(`scripts/probe_journal.py --append`; `counterevidence.md`) is the deliberate opposite number on the recall
axis: it records **negative probes** — "probed `<route>` for `<class>` → negative/inconclusive (reason)" —
purely as an **advisory re-probe-ORDER hint** a resumed run reads to try the un-journaled routes first.
Keep the two apart, by design:
- the inbox is **authoritative** (its surface becomes ledger fact) and **gated** (an un-converged inbox
  hard-fails the report); the probe journal is **advisory** and **un-gated**.
- a journaled negative is **never folded into any ledger**, **never ingested by the re-convergence
  fixpoint** (`reconverge.py` neither reads nor validates it), and **never satisfies or feeds a close-gate**.
  It is not proof of coverage and is no substitute for `coverage.py --mark` (depth) or `surface.py --mark`
  (per-element breadth).
Do **not** wire the journal into a gate: a recorded negative only LOWERS re-probe priority on resume — it
never hard-skips a route/class, and losing the journal entirely costs only recomputation, never recall.

## How it composes
- [`coverage.md`] accounts for every **class**; [`surface-ledger.md`] accounts for every **recon-time
  surface element**; **re-convergence** accounts for surface **found during the hunt** and routes it back
  (`surface_observed.py` makes the mid-hunt emission mechanical, not just voluntary).
- [`recall-audit.md`] — the "what did we miss?" reviewer also runs `reconverge.py --validate`; an
  un-converged inbox at close is a REAL-MISS to adjudicate, alongside `shallow-clear`/`untested-surface`.
- [`mid-engagement-ir.md`] accounts for surface that **changed BETWEEN RUNS** (the target moved): on a re-run /
  resume `scripts/surface_diff.py` diffs the recon surface and emits the *new / newly-reachable* delta
  (auth-gate-opened flips, new subdomains/hosts) straight into this inbox, while a *regressed / vanished* surface
  routes to investigation (report both states), not a silent close.
