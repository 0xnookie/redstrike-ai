# Fresh-context handoff + durable state (P1.3)

P1.3 adds an explicit context policy for long autonomous runs and an optional shared SQLite store for
cross-engagement target knowledge.

## 1. Context modes

Set per run with `--context-mode` (or env `REDSTRIKE_CONTEXT_MODE`; default `resume`):

| Mode | Behavior |
|---|---|
| `resume` (default) | Legacy: the first leg honors `--resume`, later legs resume the same session (prompt-cache win). Handoff files are still written each leg. |
| `fresh` | Every leg starts a **new engine session** seeded only from on-disk state (`runtime/handoff.json` + `runtime/handoff.md`); no reliance on remembered prior conversation. In the concurrent pool (`--shard-models >1`) every shard gets a new session each wave. |
| `auto` | Reseeds when the current session reaches a token threshold or a leg count: `--context-token-threshold N` (default 250000; env `REDSTRIKE_CONTEXT_TOKEN_THRESHOLD`) and/or `--context-reset-every LEGS` (0 = off; env `REDSTRIKE_CONTEXT_RESET_EVERY`). The first leg honors `--resume`; a reseed mints a new session id, sets that leg `resume=False`, and resets the session counters. |

A fresh leg's prompt includes a short `FRESH CONTEXT HANDOFF (...)` clause with the key counts and
pointers to `runtime/handoff.json` / `runtime/handoff.md`, followed by the normal continue prompt /
ctf prompt and budget clause. All scope, approval and completion gates are unchanged.

## 2. File-backed handoff

Before every leg/wave the loop writes (atomically):

- `runtime/handoff.json` — compact deterministic snapshot of authoritative on-disk state:
  - `context`: `{mode, leg, fresh, fresh_reason, session_id}`;
  - `objective`: `{coverage_profile, mission, coverage_profile_source}`;
  - `coverage`: counts (`attempted`/`pending`/`blocked`/`skipped`/`n/a`/`pipeline`), first N
    outstanding `pending`/`blocked` class ids + `outstanding_total`;
  - `findings`: total / accepted count + accepted findings sorted by severity (id, severity, title,
    host, category);
  - `pending_work`: `chain_pending`, `probe_journal_groups`, last-run outcome/loop_reason;
  - `budget`: spent/remaining/reserve/wrap_up;
  - optional `prior_knowledge` (see §3).
- `runtime/handoff.md` — readable twin for the agent/operator.
- `runtime/context_policy.json` — resolved policy (`mode`, `token_threshold`, `reset_every_legs`)
  and handoff file pointers.

The handoff is an ORDER/CONTEXT artifact only: it never marks coverage, skips a class or asserts a
gate result. The ledgers, findings, evidence and scope remain authoritative.

## 3. Optional shared SQLite state store

Disabled by default (no file I/O). Enable with `--state-db PATH` on `redstrike run` or env
`REDSTRIKE_STATE_DB=PATH` (default path when a path is resolved:
`~/.redstrike/state/redstrike.sqlite3`).

The store keeps **non-secret summaries only** — engagement id, scope hash, coverage profile,
mission; target hosts per engagement (scope/surface/findings); finding id, host, category, severity,
status/verdict, truncated title. No evidence bodies, raw traffic or credentials are stored.

- At each leg/wave (and at close) the loop calls `state_store.sync_engagement(eng_dir, db_path=...)`
  and, for `--state-db`, `state_store.prior_knowledge(eng_dir, db_path=...)`: prior findings from
  OTHER engagements whose host matches this engagement's in-scope domains/URLs. They appear under
  `prior_knowledge` in `handoff.json` / `handoff.md` as read-only context (re-verify on this target).
- CLI:

```bash
# upsert an engagement's summary into the shared store
redstrike state sync acme-2026-10 --db ~/.redstrike/state/redstrike.sqlite3

# show prior targets/findings recorded for a host
redstrike state lookup app.acme.com --db ~/.redstrike/state/redstrike.sqlite3 --json
```

`prior_knowledge()` and `list_engagements()` are read-only and return `[]` when the DB does not
exist (they never create a DB as a side effect).

## 4. Verification

- `cli/tests/test_handoff.py` — context policy modes/thresholds, handoff build/markdown/clause,
  atomic writes, malformed-artifact safety.
- `cli/tests/test_state_store.py` — sync/lookup/prior-knowledge, idempotence, no secret/evidence
  storage, missing DB read-only, scope URL/wildcard matching.
- `cli/tests/test_p13_loop.py` — fresh mode new session per leg + handoff clause, auto reset-every /
  token threshold reseed, legacy resume prompt unchanged, pool fresh wave reseeds shards, state DB
  prior knowledge in handoff + close sync, CLI parser + `redstrike state` handler.
