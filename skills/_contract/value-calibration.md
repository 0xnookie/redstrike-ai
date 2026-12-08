# value-calibration — tag what an asset is WORTH, so the hunt reaches the crown jewels first

Inherited by the `strategist` skill (ranking input #9, "Asset value (HVT)", and the "Target-value ordering"
section) and by `target_model.py` / `value_rank.py` when they tag an asset's value. Value is computed
deterministically by `scripts/value_rank.py` (NAMED weights → 100, authoritative) — this doc governs the
**metric choices** that feed it; it does not re-derive the score. Value is **ORDER + DEPTH only**: it may
reorder a class sooner and deepen its depth-budget — it NEVER marks a class skipped, writes a ledger, routes
a class, or lowers the recall floor. Rule: when a value tag feels wrong, **correct the inputs to
`value_rank.py` and re-derive** — never hand-override the computed score.

## The governing test
Would a serious pentest / bug-bounty firm agree this flow is a crown jewel — that breaking it moves money,
returns regulated/sensitive data, or crosses the privilege/tenant/payment boundary — and would that ranking
survive a client debrief? Value answers "what is worth hunting first and deepest", **never** "what is
allowed to be skipped".

## The value lexicon (neutral cues → data_classes — NO source names)
Classify an element's value from source-agnostic, structural cues only (methodology, never a named
feed/tool/dataset):
- **path cues:** `/admin`, `/internal`, `/billing`, `/payment`, `/invoice`, `/export`, `/download`,
  `/account`, `/settings`, `/token`, `/key`, `/oauth`, `/sso` — an administrative / payment / export / auth
  path raises value.
- **param / returns-field cues:** `ssn`, `dob`, `card` / `pan` / `cvv`, `iban`, `account`, `password`,
  `secret`, `token`, `api_key`, `email`, `phone`, `address`, `tax` / `gov-id`, medical/health fields — a
  sensitive param or a response that returns such fields raises the `data_classes`.
- **scope / boundary cues:** payment · privilege · tenant · auth trust boundaries; a flow whose
  `break_impact` is money-movement / account-change / data-export / privilege-change.

Map the cues to the 9 `data_classes` tokens (`pii` · `pci` · `phi` · `credential` · `secret` · `financial`
· `health` · `gov-id` · `proprietary`) and the 4 value tiers (`crown-jewel` · `sensitive` · `standard` ·
`low`). A cue is **EVIDENCE for a value tag, never a routing decision** — value is orthogonal to the closed
`signals` router vocabulary (do NOT add `value:*`/`data:*` tokens to `signals`; a non-routing token "routes
to nothing and masks a recall gap").

## The value weights (authoritative in value_rank.py — cited here, not re-derived)
`scripts/value_rank.py` sums NAMED, capped components to 0–100 and bands them into tiers; see that script
for the exact arithmetic and `--selftest` (same discipline as `cve_prioritize.py` / `evidence_score.py` —
deterministic, pure, stdlib-only, `rank()` ORDERS never DROPS):
- **data_sensitivity** (cap 40) — regulated/credential/secret data at the top; `low` mid; `none` zero.
- **trust_boundary** (cap 25) — payment / privilege / tenant / auth crossings highest; network mid;
  none/unknown zero.
- **reachability** (cap 20) — internet-unauth highest; authed mid; internal-only lowest.
- **exploitability_prior** (cap 15) — `high` highest; `unknown` a recall-safe mid-high; `low` lowest.

Tier bands: **crown-jewel ≥70 · sensitive 45–69 · standard 20–44 · low <20.**

## unknown = NEUTRAL (the floor, not the score, guarantees recall)
An unknown or absent value input scores as **neutral (`standard`)**, NOT as high. This is deliberately the
*opposite* of the "unknown ⇒ high" recall-safe default used by routing/ranking-recall inputs — and it is
safe for exactly that reason: **value can only reorder and deepen, never skip or lower the floor**, so a
mis-low value tag can only cost ordering budget, never cause a miss. Recall-safety is owned by the
escalation floor + `recall-audit`, **not** by the value score. A missing or empty value model therefore
makes the hunt **value-blind** (it ranks on structure alone), never **value-suppressed**.

## Provenance — derived vs operator-asserted
Tag every value record with its provenance: **derived** (inferred by `value_rank.py` from recon cues) vs
**operator-asserted** (the operator named a crown jewel in scope objectives or a `focus` steer). An operator
assertion is higher-confidence context and may raise a tier, but it is still ORDER + DEPTH only — it never
authorizes a skip, a ledger write, a routing change, or a lowered floor. Record the cue evidence +
`confidence` so the ranking is auditable.

## Anti-inflation / anti-deflation
- **Anti-inflation:** do not stamp everything `crown-jewel`. An inflated model wastes the deepest budget on
  low-value surface and starves the real crown jewels of early passes — the harm of over-tagging is ordering
  waste, not a miss.
- **Anti-deflation:** do not under-tag a genuine crown jewel to "save budget" — but if you do, the
  degenerate-case guarantee below still catches it. "Could not confirm the data class" → lower
  **confidence**, not the tier to `low`.

## The degenerate-case guarantee
A crown-jewel element whose owning class ranks LOW is still a **routed surface element**: the per-element
surface-breadth gate requires every routed element to be consumed before the class reads "covered", so the
crown jewel is hunted regardless of the class's value rank. Value ordering only changes WHEN the crown jewel
is reached, never WHETHER — the breadth gate + the recall floor own "whether". A value model can be wrong in
either direction and still never cause a silent miss.
