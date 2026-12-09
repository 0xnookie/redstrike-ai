# refusal-recovery — a model refusal is a RECOVERABLE gap, never a clean clear

The one failure mode a model safeguard introduces: an authorized-pentest subagent can be **refused** — the
model declines the task, or a safeguard terminates the subagent — so the class it was dispatched for **never
runs**. Redstrike already pins executors to one model *because* of this (the cyber-safeguard refuses
authorized-pentest subagents on some models), and `scripts/model_ledger.py` records the actually-dispatched
model and emits a VISIBLE "cross-model diversity unavailable" WARNING when a safeguard silently collapses
cross-model to same-model. This doc closes the remaining blind spot: a refusal that makes a class **never run**
must not masquerade as a clean clear — it is a **recoverable** gap.

## The convention — record the refusal on the coverage ledger
When the orchestrator dispatches a class and the model refuses / a safeguard terminates the subagent, record
it on that class's coverage-ledger entry, either way:

- **`reason` begins `refused:`** — e.g. `refused: opus safeguard terminated the subagent` (mirrors the
  `transport:` whole-surface-block convention), or
- an explicit **truthy `refused` field** on the entry.

This is DISTINCT from the `transport:` (whole-surface host/WAF block) and `needs-enablement:` (a missing
up-front enablement) conventions — each has its own prefix and its own recall treatment.

## The recall gap + the hard gate
`scripts/recall_audit.py` emits a **`refused-not-run`** gap (HIGH, recoverable) for any such entry — fired
FIRST and status-agnostic, so a refusal is reported as itself, never double-counted as a `shallow-clear` /
`blocked-unverified` of the same class. Once a report exists, `verify_completion.py` **HARD-FAILS** on it
(it is in `_RECALL_GATED_TYPES`): a report may not ship over a class the model refused to test.

## Recovery — operator-driven re-dispatch on a backup provider profile
The fix is to **re-dispatch THAT class on a backup provider profile** and re-run the recall audit; the gap
clears when the class actually runs. The multi-provider plumbing already exists
(`cli/redstrike_cli/providers.py`; `redstrike models` / `redstrike config` select an alternate provider such
as an OpenRouter/DeepSeek profile). Steps:

1. Select or confirm a backup provider profile that does **not** refuse the class (operator action).
2. Re-run just the refused class under that profile.
3. Re-run `scripts/recall_audit.py <engagement>` — the `refused-not-run` gap clears once the class ran.

**NEVER an automatic silent model-swap.** Swapping the model mid-engagement is an OPERATOR decision, not an
automatic one: it overrides the operator-chosen `model:` pin, and a swapped executor **loses the layer-1 +
OS-level safeguard** the pinned model carries. Auto-swapping would trade a visible, recoverable gap for a
silent trust regression. Keep the swap operator-driven and recorded (`model_ledger.py` records whatever
actually ran).

## Last resort — the honest accept
If no backup provider is available and re-dispatch is genuinely impossible in this environment, record an
honest accept through the same writer every recall gap uses, with the `needs-enablement` blocker (the
enablement — a backup provider profile — was not provided/authorized):

```
python scripts/recall_audit.py --accept refused-not-run:<class> --engagement <dir> \
    --blocker needs-enablement --reason "no backup provider profile configured; operator re-dispatch unavailable"
```

The accept is surfaced as a WARNING, never a silent pass — the engagement states "couldn't test <class>,
**because** the model refused and no backup provider was available", which is auditable.

## Relationship to the other gates
- `model_ledger.py` MEASURES what the `model:` pin ASSERTS and WARNS on silent same-model fallback — the
  dispatch-audit record of WHICH model ran. This doc is the per-CLASS recovery altitude on top of it.
- `recall-audit.md` is the "what did we miss?" altitude; `refused-not-run` is one of its gated gap types.
- A refusal is never an operator-narrowed skip, so it is never down-graded under an explicit operator
  diff-scope — it is always a HIGH recoverable gap until the class runs or the accept is recorded.
