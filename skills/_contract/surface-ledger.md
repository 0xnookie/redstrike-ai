# surface-ledger — track the attack SURFACE, not just the vuln CLASSES

The biggest recall leak the recall work found: **coverage is tracked per vuln category, but recall leaks
through the attack surface.** `coverage_ledger.json` proves which classes ran; it cannot see how much of
the real surface each class was tested against. Recon can discover 20 injectable params and the SQLi
executor test 2 — the category ledger still reads `sqli: attempted, 0 findings`, a clean-looking result
hiding 18 untested params. No category-level gate can see that gap. This ledger closes it.

## What it records
One row per **discovered** surface element (`surface_ledger.schema.json`): its `kind`
(endpoint / param / identity / form / api-operation / sink / header / upload / auth-flow), its `value`,
which recon feeder `discovered_by` it, which categories it is `routed_to`, and its `status`:
- `discovered` — enumerated by recon, **not yet fed to any executor** (a gap if still so at close);
- `tested` — an executor consumed it (recorded in `consumed_by`);
- `skipped` — deliberately not tested (needs a `reason`);
- `n/a` — routes to no in-scope category.

## White-box / source surface (the code-audit consumer)
When source access is granted, the same ledger also models the SOURCE surface so a white-box `code-audit` run
cannot silently finish having only looked at the leads `source-audit` routed. `surface.py --plan` additionally
reads `code-audit/app_model.json` + `source-audit/source_context.json` and enumerates these additional kinds, all
`routed_to` the `code-audit` consumer:
- `entry-point` — a route/handler/CLI/job/queue-consumer/webhook from the app model;
- `source-lead` — a `source_context.json` candidate (`sa-*`) / structural fact (`sf-*`) / chain candidate
  (`scc-*`) / privileged op;
- `high-risk-file` — a file hosting any of that surface (derived from the leads/entry points, so it is bounded
  by the surface, not by repo size — a 29k-file repo still yields a finite inventory);
- `state-op` — a state-changing operation + the invariant it must hold (single-use / limit / quota / stock /
  price-integrity / ownership / idempotency), enumerated into `app_model.state_ops`; the business-logic &
  concurrency pass (check-then-act without a lock = TOCTOU, double-spend, client-trusted value). A FIRST-CLASS
  enumerated surface grep can't see ("no lock" is not a pattern);
- `authz-route` — a route/handler × its required privilege (one authorization-matrix cell), enumerated into
  `app_model.authz_routes`; flags a state-changing/sensitive route with NO authz, or one that bypasses a central
  authz backstop. A FIRST-CLASS enumerated surface grep can't see ("no authz annotation" is an absence);
- `multiplex-seam` — a batch/multiplex/middleware seam + its validate-key vs execute-key, enumerated into
  `app_model.multiplex_seams`; the validation/execution-desync pass (§3d — "validated on A, executed on B"). A
  FIRST-CLASS enumerated surface grep can't see ("the keys drift on an error/continue branch" is not a pattern);
- `dispatch-site` — a computed hook/callback/method/route dispatch + the source of its name, enumerated into
  `app_model.dispatch_sites`; the dynamic-dispatch pass (§3f — the attacker SELECTS the code path via the
  assembled name, so taint-to-sink is blind);
- `cache-rw` — an app-internal object/request-cache setter↔privileged-reader pair crossing a trust boundary,
  enumerated into `app_model.cache_ops`; the object/request-cache-poisoning pass (§3e — distinct from the
  HTTP/edge shared cache owned by `cache-poisoning`).
When `app_model.json` is thin or absent, the `source-audit` feeder is the FALLBACK producer for the
structural-fact kinds only — `surface.py --plan` seeds `source-lead` / `state-op` / `authz-route` (and typed
`entry-point`) rows from `source-audit/source_context.json` `structural[]`, so the business-logic and
authorization passes still have an enumerated surface to close instead of a vacuous empty slice. (The three
compositional-family kinds `multiplex-seam` / `dispatch-site` / `cache-rw` come ONLY from `app_model` — they have
no structural-fact fallback, so they are enumerated when the executor models those constructs.)
`code-audit` closes each (`--mark … --status tested --reason "<confirmed|ruled-out|open-proof-gap>: …"`, or a
reasoned `skipped`) and gates its OWN slice with `--validate --routed-to code-audit --strict`, so in a combined
grey+white-box engagement it isn't blocked by a sibling's pending black-box surface in the same shared ledger.

## Lifecycle
1. **Plan** (after recon — ALWAYS, every engagement): `python scripts/surface.py --plan --engagement <dir>`
   reads the feeders (host-discovery, content-discovery, js-analysis, authz-context — and, with source access,
   app_model.json + source_context.json) and enumerates every
   element as `discovered`, routing each by kind to the categories that should test it. **`--plan` is
   idempotent**: re-running it preserves every element's progress (`tested`/`skipped`/`consumed_by`) and
   appends only newly-discovered elements, so it is safe to emit early and re-emit as late feeders
   (authz-context identities, js-analysis) — and any surface found mid-hunt — are added.
   (`--fresh` forces a clean rebuild.)
2. **Mark** (during the hunt): as an executor consumes an element,
   `surface.py --mark <id> --status tested --by <skill>` (or `--status skipped --reason …`). Mark
   **incrementally — each route / sub-surface the moment it is actually cleared, not batched to the end of
   the class** (`coverage.py --mark <class> --subsurface <leg>` likewise for a family class), so a crash
   loses at most the last unmarked unit and a resumed run's breadth gate does not re-owe the already-tested
   routes. This per-element `tested`/`consumed_by` row is the **authoritative, durable** breadth record —
   distinct from the advisory probe journal (`counterevidence.md`), which adds only the negative REASONING
   and the `inconclusive` state on top and carries no coverage weight: the ledger mark is the breadth fact,
   the journal is a re-probe-ORDER hint only and never a coverage substitute.
3. **Validate / gate**: `surface.py --validate --engagement <dir>` — a `discovered` routed element, or a
   `skipped` one with no reason, is a gap (exit 2).

## How it composes (why it is the capstone)
It upgrades the two prior recall fixes from inference to fact:
- **Recall audit (#4)** previously inferred "high-prior" from category-level signals. Now it reads this
  ledger and reports each discovered-but-untested element as a concrete **`untested-surface`** miss — not
  "this class probably had surface", but "THIS param was discovered by content-discovery and tested by
  nobody".
- **Escalation ladder (#3)** closes an empty surface only after its ladder; this says WHICH surfaces
  existed to close.

## Gate posture (strict — universal emission)
The surface ledger is emitted on **every** engagement (step 1 is mandatory after recon and idempotent),
so the gate is now strict. Once a consolidated report exists, `verify_completion.py --engagement`:
- **hard-fails if the ledger is MISSING** — a report with no surface ledger means surface coverage was
  never tracked (the juice-shop-2026-10-20 blind spot), no longer a soft warning;
- validates a present ledger **strict**, so an untested routed element, a `skipped`-without-reason
  element, **or an empty-but-present ledger** (feeders didn't populate it) all fail.
During the hunt (before a report exists) a missing ledger is a soft nudge to emit it, not a failure. This
mirrors how `_coverage_hard_errors` treats the coverage ledger: soft while hunting, hard at report time.
