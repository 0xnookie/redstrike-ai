# counterevidence — argue the opposing case BEFORE you file (and before you call a surface clean)

Inherited by every **executor** (consult before emitting a finding, and before marking a surface
tested-and-clear) and by `verify-base.md` (base check #3 false-positive gauntlet + #5 coverage audit).
It is the inverse of a per-skill gauntlet: that one stops false **positives**; this also stops false
**negatives** — dismissing a real candidate for an invalid reason. "Missing information is not proof of safety."

## Before you emit a finding
1. Switch to skeptic and try to DISPROVE your own claim. Falsification is worth as much as confirmation.
2. Re-trigger through a **different** path / an independent command — not by restating the original
   output. One observation is a hypothesis; a second, mechanistically-different one is evidence.
3. State your **assumptions** and the real **constraints** you hit (auth, WAF, env, timing).
4. Set confidence honestly: a static / inference-only trace is at best medium until dynamically shown.

## Not proof of a vulnerability (do NOT mark these "confirmed")
- a version / CVE match — reachability is still unproven (that is `tentative` / `cve-intelligence`, not a hit).
- "looks injectable" / reflected metacharacters — reflection, or a 500, is not execution.
- circular evidence — the "proof" just restates the claim in other words.
- querying a CVE database / diffing patch versions as a substitute for actually triggering it.
- a scanner line with no corroborating request/response you can reproduce.
- a **validation-shaped 400/422 read as an auth bypass** — a malformed/injection body that errors out before
  the auth check looks like "auth never ran", but it is the SANITISER rejecting input. **Disprove by layer
  ordering:** re-send a minimal WELL-FORMED body — a `401`/`403` then proves auth sits BEHIND the sanitiser
  (not bypassed). Only a well-formed request reaching a protected state without valid auth is the finding.
- a **delivered request read as a landed exploit** — a sent POST / a `200`/`302` is DELIVERY, not EFFECT.
  Follow redirects and confirm the VICTIM-SIDE final state (rendered DOM / stored record on re-read / the
  second identity's view) before calling it confirmed.

## Before you call a high-prior surface clean — exhaust the ladder
0 findings on a surface recon flagged as a real candidate is a **shallow clear**, not safety, until the
class's escalation ladder is tried. Consult [`escalation.md`](escalation.md) (deterministic:
`scripts/escalation.py assess(...)`): `verdict == "escalate"` ⇒ try the `remaining` techniques (e.g. SQLi
`derive-not-assume`, XSS `browser-render`, JWT `token-cookie-and-header`) before closing the surface. Only
`clear-ok` (low-prior) or `clear-after-escalation` may close an empty surface.

## Does NOT rule a candidate out (invalid reasons to call it clean)
- "a library/helper handles it" — without checking THAT call in ITS context.
- a control on a **different** route / caller / job than the one in question.
- a control that runs **too late** (after the fetch / redirect / write already happened).
- fail-open inside a `try/except` or error path.
- a **safe sibling** call site — it says nothing about the others; each instance is its own candidate.
- "internal-only" / "needs auth" — lowers severity or confidence, it does not unmake the finding.
- "couldn't build the PoC / missing creds / blocked by WAF" — that is an OPEN PROOF-GAP, not safety.

## Negative control (corroboration)
A payload that SHOULD work if the bug were real is rejected, while a benign variant of the same request
succeeds → the difference is attributable to the bug, not to noise.

## Three closure states for every candidate
- **confirmed** — demonstrated per the skill's `verify.md`.
- **ruled out** — disproven WITH evidence (a negative control, or a verified in-path control). "I didn't
  see it" is not ruling out. This is now **mechanically enforced**: a finding `rejected` with
  `review.rejection_class: false-positive` must carry a non-empty `review.false_positive_checks[]` AND cite
  at least one control — a **negative-control artifact ref**, or a **`decisive` / control note** (not an
  arbitrary fixed number of "dimensions"; the model is a *cited control*). A false-positive rejection that
  cites no control is DOWNGRADED by the completion gate (`verify_completion.py`) to `open-proof-gap` —
  surfaced, never a silent reject (warned while hunting, a hard fail once a report exists).
- **open proof-gap** — real-looking but undemonstrable here (env / creds / WAF / time). Carry it as a caveat:
  finding `status: blocked` when you are confident it is real, or `rejected` with
  `review.rejection_class: open-proof-gap` when unsure — the engagement gate surfaces the open-proof-gap
  count so it stays visible. **Never a silent `rejected` as false-positive** (`verify-base.md` recall audit) —
  and an unsupported one no longer *can* stand silently: the gate converts it to an open-proof-gap.

> **Journal the negative before a crash eats it (advisory ONLY).** When you conclude a route/param **ruled
> out** (→ `verdict negative`) or **open proof-gap** (→ `verdict inconclusive`) and have NOT yet landed the
> class-level `coverage.py --mark`, append the conclusion to the probe journal so a crashed / resumed run
> does not recompute the same analysis from scratch:
>
> ```
> python scripts/probe_journal.py --append --engagement <dir> --class <id> --route <path> \
>     --verdict negative|inconclusive --reason "<what you tried / what blocked it>" \
>     [--subsurface <leg>] [--param <name>] [--source <slug>]
> ```
>
> This is an **advisory re-probe-ORDER hint, nothing more.** It never hard-skips the route/class, never
> satisfies or feeds a close-gate, and is NOT proof of coverage — it does **not** substitute for
> `coverage.py --mark` (which still owes the class's depth substance) or `surface.py --mark` (which still
> owes per-element breadth). All it buys on resume is ordering: the re-test starts with the routes that were
> never journaled, and a journaled negative is simply re-probed later rather than first — never skipped.

## Mark breadth as you clear it — incrementally, not batched (authoritative, distinct from the journal)
Separate from the advisory journal above, the surface ledger's per-element `consumed_by`/`tested` is the
**authoritative, durable** breadth record. Land `surface.py --mark <element> --status tested` (and, for a
family class, `coverage.py --mark <class> --subsurface <leg>`) as each route / sub-surface is actually
cleared — **incrementally, not batched to the end of the class**. A crash then loses at most the last
unmarked unit, and on resume the breadth gate does not re-owe the already-tested routes — strictly stronger
than an advisory hint for the *breadth* dimension, because it is ledger fact, not a priority nudge. Keep the
two ideas apart: this ledger mark is the authoritative breadth fact; the probe journal only adds the negative
REASONING and the `inconclusive` state on top, and carries zero coverage weight.

## Measure the impact; don't adjective it
An impact stated as a number with a denominator is far harder to inflate than one stated as a word. When the
demonstration produced a count, record it on the finding: `measured_impact: {numerator, denominator, unit,
blocked_by}` — e.g. *3 of 20 payload variants returned another tenant's rows; 17 rejected* (`numerator:3,
denominator:20, unit:"payload-variants"`), with `blocked_by` naming the control that capped it (rate-limit,
unseeded DB) when the demonstrated number is below the potential. Also stamp `proof_basis`: `executed-live`
(the real in-scope target this engagement), `executed-lab` (a reconstructed/benchmark copy), or
`static-unexecuted` (argued from code/config/version with no dynamic proof — which cannot be `confirmed` on
dynamic grounds). Both fields are OPTIONAL and additive: the `*-verify` reviewer READS them to calibrate
confidence and sharpen the write-up, but never blocks a finding for omitting them. A measured ratio + an
honest proof-basis is exactly the receipts-not-adjectives discipline the benchmark scorecard reports at scale.
