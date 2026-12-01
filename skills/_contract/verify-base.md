# verify-base — the semantic finding gate (inherited by every `verify.md`)

A `verify.md` exists ONLY for skills that emit `findings.json`. It runs as a
**subagent with its own fresh context** (an executor grading its own work inherits
its own blind spots — independence is the whole point). It consumes `findings.json`
+ the evidence vault and writes the `review{}` block of each finding
(see `finding.schema.json`), plus a verdict the orchestrator can act on.

> Precondition: the mechanical gate (`review.md` / `verify_completion.py`) has already PASSED.
> `verify.md` assumes the artifacts exist and are well-formed; it judges whether they're *true*.

## The 7 base checks (run per finding)

1. **Evidence sufficiency** — every finding cites a reproducible artifact in the vault (request/response, tool output, screenshot, DOM capture, PoC). No artifact ⇒ `verdict: rejected`. This single rule kills most hallucinations. Prefer the **raw** request/response (headers + the decisive body bytes) saved to the vault over a prose summary of it: a hand-written "the title X was present" note is weaker evidence and forces the reviewer to re-fetch — the executor should capture the real artifact.
2. **Reproducibility & independent evidence** — the reproduction steps are concrete and re-runnable; a working PoC exists for Medium+. When feasible, **re-execute** the PoC and confirm the claimed effect. **Independent-evidence rule (enforced by `verify_completion.py --engagement`, R1):** a `confirmed` OR Medium+ finding must cite **≥1 INDEPENDENT, reproducible artifact** — a `request_response`, `poc_script`, `screenshot`, `dom_capture`, or (white-box) a `code_citation` (verbatim source bytes at `file:line`). Evidence that is ONLY the executor's own `log`/`tool_output` (or an `analysis/*.jsonl`) **inside the producing skill's own dir is circular** — the thing that produced the finding is not proof of the finding — and **caps `confidence` at `probable` (it cannot read `confirmed`)**. A `confirmed`/Medium+ finding resting solely on such circular evidence ⇒ add the independent artifact, or lower `severity`/`confidence` to what the evidence actually proves (a warning while hunting; a HARD gate once a report exists). **Execution-provenance (enforced by `verify_completion.py --engagement`, T1.1):** a DYNAMIC artifact (`request_response`, `oob_callback`, `dom_capture`) MUST be captured through the sanctioned STAMPING path — `scripts/rs_http.py` for an HTTP exchange, `scripts/evidence_capture.py` for a browser `dom_capture` / OOB record — which mints an execution RECEIPT (`receipt_id` + `outcome:success` + a request fingerprint) into `runtime/audit.jsonl` and returns the `receipt_id` on the evidence object. A dynamic artifact that was hand-captured instead of minted through the helper carries no receipt, so a confirmed/Medium+ finding resting on it **HARD-fails the completion gate once a report exists** (routed to needs-evidence / open-proof-gap, never reject-FP) — the absence means *the sanctioned proof path was not used*. The ONLY exemptions are a genuinely hand-captured artifact with **no automated send** (e.g. an operator-posted comment), marked `operator_captured` (receipt_id sentinel `operator-captured`, a human-attestation trust basis), and a white-box `code_citation` (never a wire artifact — exempt by construction).
3. **False-positive gauntlet** — domain-specific sanity checks (defined per skill in the inheriting `verify.md`) **plus the shared `counterevidence.md`**: a version/CVE match, "looks injectable", reflected metacharacters, a benign 500, or circular evidence are NOT proof. Is the effect real, or an inert reflection / benign error / honeypot / already-neutralized-by-a-filter case?
4. **Severity / CVSS integrity** — recompute the vector from the evidence per `severity-calibration.md`; do not trust the executor's number. Flag inflation, and guard against deflation (lower confidence, not severity, for unconfirmed reachability).
5. **Coverage audit** — cross-check against the executor's filled `OUT/checklist.md`: every item is `done`, or `skipped`/`blocked` **with a stated reason**. A silent gap is a finding against the executor. A candidate closed as "no issue" must be ruled out WITH evidence per `counterevidence.md` — the invalid-dismissal reasons there (a safe sibling, a too-late control, "internal-only", "couldn't build the PoC") do not count; missing information is not proof of safety. If `OUT/checklist.md` is absent, mark coverage `n/a` and flag that the executor didn't record it. **Also audit `hypotheses.jsonl` when present** (`escalation.md` / `hunter-base.md` → "Hypothesis-driven depth"): every record must be resolved `confirmed` (→ a finding or a ladder step) or `refuted` (ruled out WITH evidence). An **`unresolved` hypothesis is an open-proof-gap** — it counts exactly like an un-exhausted escalation-ladder step, so a surface that still carries one **cannot read as a clean clear**: fail coverage for that surface and, if the executor nonetheless closed it as "no issue", treat the clear as a `blocked`/`open-proof-gap` (never `accepted`-with-clean-coverage). This is the per-finding slice of recall; the engagement-level counterpart is the [`recall-audit`](recall-audit.md) altitude (the independent "what did we miss?" reviewer that runs before reporting) — an unresolved hypothesis is the per-surface analogue of its `shallow-clear`.
6. **Scope & safety compliance** — `asset` ∈ engagement scope: read `scope.yaml` (typically `OUT/../scope.yaml`); the action that produced it was within RoE; no destructive action occurred without approval. Out-of-scope ⇒ hard fail + flag. If `scope.yaml` is absent, mark scope `n/a` and flag it — never silently assume in-scope.
7. **Verdict + rework** — write a structured decision per finding.

### Per-attempt proof micro-loop (reproducibility gate — check #2)
A finding must prove the WHOLE causal path, not just that a request left the building. Audit each confirmation
attempt against three questions, and FAIL reproducibility when any is unanswered:
- **Was the expected observable named BEFORE firing?** A real proof states its success signal up front — the
  exact status+location, the victim-side rendered DOM, the stored record on re-read, the attributable OOB token —
  then shows it. A finding that reports only "the request was accepted" / "the payload was sent" has proven
  DELIVERY, not EFFECT. **A delivered POST ≠ a landed exploit.** For any state-change / stored / cross-user class,
  demand the receiving-side confirmation: follow every redirect to the FINAL response, and read the effect from the
  VICTIM'S view (the second identity, the rendered page, the re-read record) — not the immediate 200/302. This is
  the gate that kills the recorded "delivered-but-unconfirmed XSS" accept.
- **Did the attempt loop change a variable after repeated identical failure?** An executor that fired the SAME
  probe N≥3 times with the identical negative result and then filed (or closed the surface) has not demonstrated
  anything — after 2 identical failures the next attempt must change a variable (context/encoding/parameter/
  identity/sink) or climb the escalation ladder. A log of identical repeats with no variation is an open-proof-gap,
  not a clear.
- **Does the evidence show the victim-side final state, not an intermediate hop?** Cross-check the cited
  request/response pair against the claimed effect: the artifact must capture where the effect actually LANDED.

### Evidence-sufficiency score — the measured accept/downgrade FLOOR (compute it, write it, apply it)

Checks #1–#2 decide evidence sufficiency by judgment; this turns that judgment into a NUMBER so the
engagement emits measured evidence. **Every reviewer MUST compute the quantified evidence-sufficiency score
with `scripts/evidence_score.py`, write it into the finding's `evidence_score` block (see
`finding.schema.json`), and apply it as a HARD FLOOR on the verdict.** It is a 0–100 score from INDEPENDENT
components (named, documented weights): a real HTTP `request_response` pair (for a white-box finding a
`code_citation` substitutes), in-band read-back / confirmation, a browser-driven confirmation, a distinct
harm/impact artifact (not a mere trigger/reflection), a RELIABILITY contribution from
`reliability_runs`/`reliability_hits` (a hit-rate < 0.8 is flagged **"race/timing — needs chaining"**), and a
CHAIN-DEPTH bonus (depth ≥ 2).

Compute it from the facts you observed — e.g. a finding with a captured request/response, a confirmed
read-back, and a distinct impact artifact:

```
python scripts/evidence_score.py --file <skill>/findings.json --id RS-YYYY-NNN --readback --impact
# -> {"score": 75, "decision": "pass", "components": {...}, "reliability_runs": 0, "reliability_hits": 0}
```

The mechanical components (`request_response`, browser `dom_capture`, the independent-artifact axis) are
derived from the finding's evidence types; you assert the SEMANTIC ones (`--readback`, `--impact`) and the
chain depth (`--chain-depth D`) from the chain. **The reliability counts are MEASURED, not asserted — see
below.** Copy the tool's JSON verbatim into the finding's `evidence_score` block.

**Reliability is PRODUCED by re-running the finding's own benign probe — do not hand-assert the counts.**
For a finding whose confirmation probe is **safely repeatable — READ-ONLY or IDEMPOTENT** — do not type a
`reliability_runs`/`reliability_hits` number you estimated. RUN the reproducibility harness
(`scripts/reproduce.py`): it re-executes the SAME benign probe the finding already passed, K times (small +
bounded, rate-limited, honouring engagement scope + rate limits), and counts hits by the finding's OWN
success criterion — an attributable OOB callback token, the confirmation status/effect, a controlled timing
differential, or the finding's own checker predicate — **never a payload reflected in the response body
(reflection is not execution)**. Pipe its measured `{runs, hits}` straight into the score:

```
python scripts/reproduce.py --spec <probe>.json -k 5 --rate-rps 2 \
  | python scripts/evidence_score.py --file <skill>/findings.json --id RS-YYYY-NNN --readback --impact --reliability-json -
```

A measured hit-rate < 0.8 is the scorer's **"race/timing — needs chaining"** flag — now a MEASURED fact, not
an impression. This only MEASURES an already-accepted probe's reproducibility: it never re-probes a rejected /
false-positive finding to rescue it, never raises `confidence`, and never lowers an evidence standard.

**Safety carve-out — do NOT auto-repeat a state-changing probe.** The harness REFUSES any probe that is not
read-only/idempotent: **state-changing, destructive, and single-use** confirmations are never auto-fired K
times (re-firing them could double-spend, burn a one-shot token, or destroy state). Those keep the existing
manual / bounded handling — e.g. the `race-condition` skill fires its own benign, bounded burst under its
reviewer and records the counts that way, which you then pass as `--reliability-runs N --reliability-hits M`.
For a DETERMINISTIC finding (no probabilistic element) leave `reliability_runs` at 0 — it earns full
reliability credit by nature.

**Decision bands are a FLOOR, not a replacement for your judgment** (you remain the authority — a PASS score
does NOT force an accept; a KILL score FORBIDS one):
- **score < 55 → KILL** — the evidence is too thin; the finding **cannot be `accepted`**. Bounce it
  (`needs-evidence` for a producible artifact) or, if it is real but undemonstrable here, `blocked` /
  `rejection_class: open-proof-gap`. Never `accepted`.
- **55 ≤ score < 75 → DOWNGRADE** — real but under-proven; **drop the severity** to what the evidence proves
  (adjust `severity`/`cvss_vector`, keep the best case in `potential_severity`) before accepting.
- **score ≥ 75 → PASS** — sufficiently proven; you may accept at face severity (subject to the other checks).

**Composition with the probable-cap (check #2) — two distinct axes, both apply.** The score is a floor on the
accept/downgrade VERDICT; the probable-cap is a ceiling on CONFIDENCE. A finding whose only evidence is the
skill's own `log`/`tool_output` has no independent artifact, so the scorer sets `probable_cap: true` and
`confidence` **cannot read `confirmed`** — independently of the numeric score. They do not contradict (a
circular-only finding also scores low → KILL), but enforce BOTH: the score never overrides the probable-cap,
and the probable-cap never rescues a KILL score.

### Reversion is structured, not prose (post-ex/persistence)
A finding from a class that PLANTS or MODIFIES state — **persistence and the AD/credential post-exploitation
classes** (`persistence`, `credential-access`, `ad-initial-access`, `ad-kerberos`, `ad-acl-abuse`, `ad-adcs`,
`ad-lateral-movement`, `sccm-exploitation`) — must carry a `cleanup` object in `finding.schema.json`
(`mechanism`, `removed:true`, `verified_by`, `ref` to the proof), not just a `cleanup.md` note. The mechanical
gate HARD-FAILS such a finding when `cleanup` is absent, `removed` is not `true`, or the `ref` proof is
missing — so "we reverted it" is verifiable, not asserted. Ordinary web findings change nothing and omit it.

### A reconstructed lab / replica is NEVER an oracle (replica evidence is development-only)
A finding whose ONLY proof is an observation on a locally reconstructed lab or replica (e.g. the
`lab-reconstruct` white-box bench) is **NOT acceptable**. A replica can diverge from production — different data,
config, patch level, WAF, build flags — so a replica result is **development-only**: it must be **RE-CONFIRMED
BENIGNLY on the live authorized target** before it can be a finding, cited by an independent artifact captured
against the TARGET (not the replica). Treat replica-only evidence like circular evidence (check #2): it cannot
satisfy the independent-evidence rule and cannot carry a finding to `accepted`/`blocked` on its own — bounce it
`needs-evidence` (re-confirm on the target) or hold it as an `open-proof-gap`. Equally, a replica **NEGATIVE
never marks a vuln class exhausted**: a class that looked clean on the lab may still be live on the target, so a
"nothing on the replica" result is not a clean clear and cannot close coverage for that surface. This is an
additive guardrail on top of the checks above; it does not relax any of them.

## Verdict

A review emits a `review{}` object per finding, conforming to `finding.schema.json` → `review{}`.
It is a **closed** object (`additionalProperties:false`): the ONLY allowed keys are `verdict`,
`reviewer`, `reviewed_at`, `rubric`, `false_positive_checks`, `rejection_class`, `scope_ok`, `notes`.
`rubric` values are exactly `pass | fail | n/a`. The engagement gate (`verify_completion.py
--engagement`) HARD-fails any other key or value — so copy this shape exactly, and write the SAME
object to both the `reviews/<id>.verdict.json` file (below) and the inline `review{}` block.

```json
{
  "verdict": "accepted | rejected | needs-evidence | blocked",
  "reviewer": "<skill>-verify",
  "reviewed_at": "<ISO-8601>",
  "rubric": { "evidence": "pass", "reproducibility": "pass", "fp_gauntlet": "pass",
              "cvss": "pass", "coverage": "pass", "scope": "pass" },
  "false_positive_checks": ["<what you ruled out>"],
  "scope_ok": true,
  "notes": "<terse — include your recomputed severity rating + its rationale here>"
}
```

When `verdict` is `rejected`, add `"rejection_class"` (`false-positive | out-of-scope | duplicate |
open-proof-gap` — see below). **Do not invent keys or values the schema forbids** — that is the single
biggest cause of rejected review blocks. The recurring offenders and their schema-valid homes:
- a recomputed severity rating has **no key of its own** → put it in `notes`, or (preferred, per
  `severity-calibration.md`) correct the finding's `severity` / `cvss_vector` / `potential_severity`
  and re-derive. There is **no `severity_opinion`** key.
- a half-met check is `fail` (name the weakness in `false_positive_checks` / `notes`), never
  `rubric: "weak"` / `"partial"`.
- "reachability confirmed, impact inferred" is the finding's `confidence: "probable"`, never `"firm"`.
- the finding id lives in the file name `reviews/<id>.verdict.json` and on the finding itself —
  **not inside `review{}`** (no `id` key).

### Independent review is mandatory — no self-attestation

`reviewer` MUST name the **independent `<class>-verify` agent** that reviewed the finding in its own
fresh context — never the orchestrator, the executor, or a human operator. This is the property the whole
feeder→executor→verifier split exists to protect: a candidate is not a finding until something **other than
the thing that produced it** confirms it. A finding "verified" by the orchestrator itself (reviewer
`orchestrator-self-verify`, a person's name, blank, or any name that is not a real `*-verify` agent) is
self-attestation, and the engagement gate (`verify_completion.py --engagement`) enforces this:

- **Once a report exists it is a HARD gate** — every reportable finding (verdict `accepted`/`blocked`) whose
  `reviewer` is not a roster `*-verify` agent FAILS the gate (exit 2). Before a report it is a warning.
- **The only way to ship a self-verified finding** is an explicit, recorded operator-accept in
  `<eng>/reviews/self_verified_accepts.json` — `{"RS-YYYY-NNN": "why no independent reviewer covers this
  class"}` (or a list of `{id, reason, by}`). This mirrors the [`recall-audit`](recall-audit.md) REAL-MISS
  accept: a self-verification is never a **silent** pass. The accept is surfaced as a visible warning that
  names the missing reviewer class, so the roster hole gets **backfilled** rather than quietly repeated.

If a finding's class has no matching reviewer in the roster, that is a gap to fix (add the `<class>-verify`
agent, or route the finding to the closest existing reviewer), not a license to self-verify — the accept file
is a temporary, auditable exception, not the normal path.

**An executor run inside a `fork`/subagent cannot gate itself — it hands back, the PARENT gates.** A subagent
executor (the autonomous parallel-hunt mode) **cannot spawn its `<class>-verify` reviewer** (no nested
delegation) and **cannot write `report.md`** (the harness blocks subagent report writes). So it emits its
`findings.json` with the `review{}` block **UNSET** (never self-attesting a verdict) and hands those findings
back to the orchestrator, which **runs the independent `<class>-verify` reviewer AND writes `report.md`** on
its behalf. This is not a loophole in the no-self-attestation rule — it is the same rule: an un-reviewed fork
finding has no roster `*-verify` `reviewer`, so the engagement gate above HARD-FAILS it before a report. The
missing `review.reviewer` is therefore the mechanical flag "this executor ran in a subagent — its reviewer has
not run yet". See the orchestrator's §2b "A FORK/SUBAGENT-RUN EXECUTOR CANNOT SELF-GATE".

### Two axes: `review.verdict` (the decision) vs finding `status` (the lifecycle)

These are **not** two names for the same thing — they are different axes, and conflating them is a recurring
confusion. `review.verdict` is the reviewer's **authoritative** decision (the `reviews/<id>.verdict.json`
file is the canonical record and the tiebreaker on any discrepancy). The finding's `status` is **derived**
from the verdict — do not set it independently. `duplicate`/`remediated` are lifecycle-only states (no
verdict equivalent), set downstream of review (de-dupe / retest).

| `review.verdict` | → finding `status` | reaches reporting? | meaning |
|------------------|--------------------|--------------------|---------|
| `accepted`       | `verified`         | yes                | confirmed |
| `blocked`        | `verified`         | yes, WITH a caveat | real, but full demonstration is prevented by env/target state |
| `rejected`       | `rejected`         | no                 | not real / out-of-scope / duplicate — set `rejection_class` |
| `needs-evidence` | `open`             | no — bounced back  | a missing artifact the executor can still produce |

The per-verdict rules below elaborate each row.

- `accepted` → finding `status: verified`.
- `rejected` → finding `status: rejected`; **set `rejection_class`** and state why. A `rejected` means *not a
  real vuln here*: `false-positive` (disproved WITH evidence), `out-of-scope`, or `duplicate` — a clean drop.
  It must **not** be used for a real-looking finding you simply could not prove here (missing PoC / creds /
  WAF / time): that is a `blocked` (when you are confident it is real) or `rejection_class: open-proof-gap`
  (when unsure). An **open-proof-gap is reported as a known gap / recall caveat — never silently dropped.**
  **Recall audit (the mode-6 guard):** when genuinely unsure between `false-positive` and `open-proof-gap`,
  choose **open-proof-gap**. A false positive is caught by a later reviewer; a false negative is invisible.
  `counterevidence.md`: "missing information is not proof of safety." The engagement gate
  (`verify_completion.py --engagement`) surfaces the open-proof-gap count so these stay visible.
- `needs-evidence` → a missing artifact the **executor can still produce** → bounce back and re-run that step.
- `blocked` → **confirmed real, but full demonstration is prevented by target/environment state the executor
  cannot change** (e.g. an unseeded DB blocking SQLi extraction). Set `status: verified`, record the
  demonstrated `severity` plus a `potential_severity`, and report it WITH a caveat — do **not** bounce it
  like `needs-evidence` (the re-run would be unsatisfiable).

### Where the verdict is written (concurrency-safe)

The orchestrator fans reviewers out in **parallel**. The race to avoid is two reviewers writing the **same**
`findings.json`. In Redstrike each skill owns its **own** `findings.json`, reviewed by its **own** dedicated
verifier — so a reviewer patching the `review{}` block + `status` of **its own skill's** `findings.json` is a
single-owner write and is race-free. The rules:

1. The reviewer ALWAYS writes `reviews/<id>.verdict.json` (one per finding) — the **canonical, authoritative**
   verdict record and the tiebreaker on any discrepancy.
2. The reviewer MAY also patch **its own skill's** `findings.json` (`review{}` + `status`) in the same pass
   (single-owner → safe), which is what each `verify.md`'s "write into the review{} block" step means. It
   MUST NOT write another skill's `findings.json` or any shared file.
3. The **orchestrator reconciles** (single authority across the engagement): it confirms every finding's
   `review{}`/`status` matches its verdict file (the verdict file wins), fills any the reviewer left
   unpatched, and sets `status` (accepted/blocked→verified, rejected→rejected, needs-evidence→open).

A reviewer MAY review **several findings in one pass** (e.g. all findings of a class) to cut cost — it still
writes one `reviews/<id>.verdict.json` per finding, and when it independently re-runs a benign PoC it logs
that request to `audit.jsonl` and respects the shared `rate_limit_rps`.

**Safeguard-safe framing (credential / token / crypto confirmations).** When re-confirming a weak-secret
finding (predictable/forgeable token, reused key/nonce, weak hash), confirm it via the DETERMINISTIC or
DISCLOSED value — e.g. show `hash(disclosed_preimage) == token` and that the recomputed value is accepted —
rather than framing the re-run as brute-forcing / forging / cracking. Same benign result, but phrasing a
credential check in weaponization terms can trip automated safety filters and abort the reviewer mid-run.
Keep payloads benign and read-only; prefer the smallest deterministic proof over search/enumeration.

### CVSS integrity

Recompute the vector deterministically with `scripts/cvss.py` — do not eyeball the score, and apply
`severity-calibration.md` to the metric choices (the High/Critical acceptance checklist + the anti-inflation
and deflation guards). If the computed rating differs from the declared `severity`, reconcile the two axes
honestly (see `severity-model.md`): a **deflation** (demonstrated `severity` BELOW the vector) is the
demonstrated-vs-potential gap — set `potential_severity`; an **inflation** (demonstrated `severity` ABOVE
the vector) is NOT excused by `potential_severity` — either fix the metrics and re-derive (never
hand-override the score) or, when the demonstrated business impact genuinely exceeds the CVSS arithmetic,
set `severity_basis: argued-elevation` with a non-empty `severity_rationale`. The consolidated gate
(`verify_completion.py --engagement <dir>`) surfaces unexplained drift automatically.

Only `accepted` and `blocked` findings flow to the reporting skill (`blocked` strictly with its caveat).
