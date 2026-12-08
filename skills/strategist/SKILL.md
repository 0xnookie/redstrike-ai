---
name: strategist
description: Run the Redstrike strategist / hunt-planner capability — read the post-recon state (coverage_ledger.json, surface_ledger.json, the *_context.json feeders, notebook.json, cve_intel.json) and emit a ranked hunt_plan.json (hunt queue + per-class depth budget + rationale) that ORDERS the orchestrator's pending-class loop. Re-invokable to re-rank the REMAINING queue as findings arrive. Tier-3 capability skill (review.md only, emits NO findings, writes NO ledger). ORDER + DEPTH-BUDGET only — it can never skip a class or lower the recall floor.
---

> TIER-3 CAPABILITY agent (see `_contract/agent-tiers.md`). A shared PLANNING SERVICE: reads the
> post-recon engagement state and emits a ranked hunt queue + per-class depth budget the orchestrator
> consumes to ORDER its pending-class loop. Emits NO findings → `review.md` only, no `verify.md`,
> no reviewer. It is a thin wrapper over existing state — it re-ranks, it does not re-derive recon.

## ABSOLUTE INVARIANT — read this first (the whole point of the skill)
The strategist controls **ONLY two things: the ORDER classes are hunted in, and the per-class
DEPTH-BUDGET** (how much effort ABOVE the mandatory escalation floor each class is worth). It is a
ranking artifact, not a control plane. In particular it **MUST NEVER**:
- mark any class `skipped` (or `n/a`, or any coverage status). `hunt_plan.json` has no `skipped`
  queue-state — only `coverage.py` may record a skip, and only with a reason.
- write `coverage_ledger.json`, `surface_ledger.json`, or **any** ledger. **`coverage.py` stays the
  SOLE ledger owner.** The strategist reads ledgers; it never patches them.
- **lower the deterministic recall floor.** The depth-budget can only ADD effort, never remove it.
  Even the lowest budget tier (`floor`) means "exhaust the full escalation ladder and no more" — it
  does **not** mean "do less than the ladder". The floor (`escalation.py` + `verify-base.md` check #5
  + the `recall-audit` gate) is unconditional and outside the strategist's control.

**Why this is safe:** if the strategist mis-ranks a real class low, or gives it only `floor` budget,
that class is still **routed** in the coverage ledger and still owes the full escalation ladder. An
under-hunted class therefore still surfaces as a **shallow-clear** and is caught by the existing
recall gate before any report ships. The worst a bad plan can do is change the ORDER work happens in
and waste budget — it can never create a silent miss. Ranking is an optimization on top of a
recall-safe floor, never a replacement for it.

## Interview
- **STEPS:** read the post-recon state (coverage ledger = what's routed, surface ledger = how much
  surface, the `*_context.json` feeders = sink richness, notebook = leads, cve_intel = version-matched
  reachable CVEs) + the session-liveness signal (`runtime/session_status.json` / `redstrike session
  status`) and each class's `session_dependence` → **surface the enablement preflight (one consolidated
  up-front ask — see "Enablement preflight" below)** → score each `pending` class → rank into a hunt queue
  (front-loading session-independent classes + annotating the dependent queue `needs: fresh-session` when
  the session is dead/expiring) → assign a depth budget bounded BELOW by the escalation floor → write
  rationale per class → emit `hunt_plan.json` → review. On re-invocation: read the findings so far + the
  current plan + the current session liveness, drop `done` classes, re-score and re-rank only the
  REMAINING queue (incremented `iteration`).
- **TOOLS:** none beyond file I/O + JSON — this is PURE reasoning over on-disk state (no network, no
  target traffic). Reuses `scripts/escalation.py` (read-only) to know each class's ladder floor.
- **GOAL:** Produce a ranked `hunt_plan.json` the orchestrator consumes to order its pending-class
  loop, raising the chance that the highest-impact, most-evidenced classes are hunted first and
  budgeted deepest — WITHOUT ever changing WHICH classes run or how shallow any clear may be. Done =
  checklist `- [x]`, review passes.
- **WHEN:** right after `coverage.py --plan` (and `surface.py --plan`) build the ledgers, before the
  orchestrator starts the pending-class loop; then **re-invoke** after each wave of findings to re-rank
  the remaining queue (a confirmed finding can raise a related class for chaining, or let an exhausted
  class fall).
- **OUTPUT:** `hunt_plan.json` (schema `skills/_contract/hunt_plan.schema.json`), `summary.md`, `logs/`.
- **DATA / RAG:** inputs = `coverage_ledger.json`, `surface_ledger.json`, the `*_context.json` feeders,
  `notebook.json`, `cve_intel.json`, `scope.yaml`, `routing-map.json` (`session_dependence`), the
  OPTIONAL `runtime/session_status.json` session-liveness signal, the OPTIONAL read-only
  `target_model.json` value model (ranking input #9 / "Target-value ordering"), the OPTIONAL read-only
  REPO-LEVEL `skills/_contract/stack_priors.json` cross-run first-probe pack (ranking input #11 /
  "Cross-run stack priors"), and (on re-rank) the engagement findings. Chains FROM the recon feeders +
  coverage/surface ledgers + the session-liveness signal + the value model + the cross-run stack priors;
  chains TO the orchestrator (ordering) and, via the depth-budget, to the executors + `parameter-optimization`.
- **DECOMPOSITION:** n/a (capability service).

## Goal
Emit a ranked, reviewable `hunt_plan.json` (hunt queue + per-class depth budget + rationale) that
orders the orchestrator's pending-class loop, and re-rank the remaining queue on re-invocation.
DONE = `checklist.md` `- [x]` · `review.md` PASS (`hunt_plan.json` present, valid vs the schema, every
routed `pending` class represented, no `skipped` state, no ledger written).

## What do we want
- **A ranked hunt queue** over the `pending` classes in `coverage_ledger.json` — highest expected
  value first — so the orchestrator spends its earliest, freshest budget where it matters most.
- **A per-class depth budget** (`floor` / `standard` / `deep`), bounded BELOW by the escalation ladder,
  that tells the executor how much breadth beyond the floor (proactive `parameter-optimization`,
  diversity passes) a class is worth.
- **A rationale per class** — the reviewable reasoning (priors, surface breadth, CVE matches, feeder
  richness, severity ceiling, chaining potential) that justifies the rank and budget.
- **Re-rankability** — a later pass re-scores the REMAINING queue from the findings that have landed.

## Engine contract — the keys the hunt pool reads (match EXACTLY)
The orchestrator's resume / `continue_prompt` loop and the concurrent **wave-batcher** consume
`hunt_plan.json` and read exactly three per-class values, so EVERY queue entry MUST carry all three on
every (re-)emit — no missing keys, no fallback guessing (full table + the access snippet live in
`refs/engine-contract.md`):
- **`rank`** (`queue[i].rank`) — int, `>= 1`, **lower = hunted sooner**; it orders both the pending-class
  loop and the order waves are batched in.
- **`depth_budget`** (`queue[i].depth_budget.tier`) — `floor` \| `standard` \| `deep`; how much breadth
  ABOVE the escalation floor each wave spends.
- **`diversity_pass`** (`queue[i].depth_budget.diversity_pass`) — bool; whether the wave-batcher schedules
  a second, differently-seeded pass (a cheap recall boost; typically `true` for `deep`).

These two budget keys are **nested inside the `depth_budget` object** (not flat entry keys) because that is
the shape `skills/_contract/hunt_plan.schema.json` defines and `scripts/validate.py` enforces
(`additionalProperties:false` closes both the entry and `depth_budget`). Give every entry's `depth_budget`
**all of** `tier`, an EXPLICIT `diversity_pass` (`true`/`false`, never omitted), and `min_ladder_steps`, so
the engine reads `rank` / `depth_budget.tier` / `depth_budget.diversity_pass` on every class without ever
hitting a missing key. If `hunt_plan.json` is absent/stale the engine falls back to coverage-map order with
every class at `floor` + `diversity_pass=false` — recall-safe, because the floor is still owed in full.

## Ranking inputs (how a class is scored — all read-only)
Combine, per `pending` class (none of these may ever *remove* a class or lower its floor):
1. **Recon prior** — did recon signal this class's surface as a real candidate? (high/unknown/low;
   unknown is treated as high, matching the recall-safe default.)
2. **Surface breadth** — how many `surface_ledger.json` elements route to the class (more surface ⇒
   more to test ⇒ usually higher).
3. **CVE intel** — a version-matched, reachable CVE on a component the class covers (`cve_intel.json`)
   is a strong boost and typically warrants `deep`. The cached CVE knowledge base `cve_kb.jsonl`
   (cve-intelligence's cache-once, retrieve-many corpus) is the same intel's durable, offline-capable
   form — a read-only retrieval input you may consult when `cve_intel.json` is thin or stale. When such
   a CVE also carries a `technique_seed` (a technique-class first-probe hint), that is a further signal
   the class has a concrete, evidenced first benign probe ready — rank it sooner so the executor reaches
   the seeded probe early.
4. **Feeder richness** — how much the class's `<class>_context.json` found (confirmed reflections,
   injectable params, object refs, URL-fetch sinks, auth flows).
5. **Notebook leads** — open/promoted leads in `notebook.json` pointing at the class.
6. **Severity ceiling** — the worst plausible impact if it lands (a ranking input, never a report cap).
7. **Chaining potential** (re-rank) — an accepted finding that could compose with this class raises it.
8. **Session dependence × session liveness** — each class's `session_dependence` (from `routing-map.json`:
   `independent` / `dependent` / `mixed`) crossed with the engagement's live web-session liveness
   (`runtime/session_status.json` / `redstrike session status`). When the session is DEAD/EXPIRING this
   becomes a **dominant ordering key** (see "Session-dependence-aware ordering"): session-independent
   classes rank first, session-dependent ones fall to the back of the queue with a `needs: fresh-session`
   annotation. When the session is live/unknown/absent it has NO effect (rank on value alone).
9. **Asset value (HVT)** — `asset_value(class)` = the MAX over the class's routed surface elements of their
   `value.score` (from `target_model.json`'s `crown_jewels` / `sensitive_flows` `surface_refs` intersected
   with the class's routed surface, falling back to each `surface_ledger.json` element's own `asset_value.score`
   tag, when present — `asset_value` is the surface element's additive value-object, since `value` on a
   surface element is already the element string).
   A high `asset_value` raises rank (the crown-jewel-touching class is hunted SOONER) and justifies
   `depth_budget=deep` + `diversity_pass` — the **IDENTICAL mechanic to the CVE-intel→deep rule (#3)**: a
   strong value signal, like a reachable version-matched CVE, is a reason to rank earlier and spend more
   breadth, never a reason to skip anything. It is **ORDER + DEPTH only** (see "Target-value ordering"): a
   low `asset_value` NEVER removes a class, routes it, or lowers its floor. Absent/empty/unknown value ⇒
   NEUTRAL (ranks on inputs 1–8 — recall-safe, value-blind not value-suppressed).
10. **Target-hypothesis belief** — the belief-updated theses in `target_hypotheses.json` (which YOU author;
    see "Target-hypothesis loop" below). A `supported` high-value thesis anchored to a class raises that
    class's rank (same mechanic as #3/#9 — a reason to hunt it SOONER + `deep` + `diversity_pass`); a
    `refuted` thesis re-ranks its class DOWN. An `open` thesis an exhaustion/recall gap re-opened is
    raised to re-confirm it. Belief is ORDER + DEPTH only: a low/refuted thesis NEVER skips its class or
    lowers its floor. Absent/empty ledger ⇒ NEUTRAL (ranks on 1–9).
11. **Cross-run stack prior (first-probe)** — the REPO-LEVEL, stack-GENERIC `stack_priors` pack
    (`skills/_contract/stack_priors.json`, via `scripts/stack_priors.first_probe_order`) gives, for the
    detected tech-stack SHAPE (e.g. `spa-js`, `server-rendered`, `api-rest`, `api-graphql`, `php-cms`,
    `java-enterprise`, `node-ssr`), a first-probe ORDER among the ALREADY-routed pending classes — it moves a
    class EARLIER within the queue (same mechanic as the CVE-intel/value/belief nudges #3/#9/#10), never
    skips one, adds one, or lowers a floor. It is a cross-run, structurally LEAK-FREE prior (carries NO
    host/url/id/secret — only generic stack tokens + routing-map class ids + neutral rationale), and it is
    the LOWEST-priority tie-/order-nudge, applied AFTER inputs 1–10 and strictly BELOW the deterministic
    recall floor and the per-class depth floor. Absent/unknown stack ⇒ NEUTRAL (no reorder). See
    "Cross-run stack priors" below.

## Steps  (action · tool · output)
1. Load the post-recon state (coverage + surface ledgers, `*_context.json`, notebook, cve_intel, scope) · read/JSON · (in memory); record what was read in `inputs_seen`
2. Select the classes to rank = every `pending` (and, on re-rank, not-yet-`done`) category in the coverage ledger · filter · (in memory)
3. Consult session liveness (`runtime/session_status.json` / `redstrike session status`) + read each class's `session_dependence` from `routing-map.json`; classify the aggregate (live/expiring/expired/dead/unknown) and record it in `session_state` · read/JSON · (in memory)
4. Score each selected class from the ranking inputs above · reasoning · `logs/scoring.md`
5. For each class, read its escalation-ladder floor (`scripts/escalation.py` ladder_for) and assign a depth budget AT OR ABOVE that floor (`floor`/`standard`/`deep`) · escalation.py (read-only) · (in memory)
6. Rank into a queue (ascending `rank` = hunt order) with a per-class `rationale`; when the session is expiring/expired/dead, front-load `independent` classes ahead of `dependent` ones and annotate each `dependent` entry `needs: ["fresh-session"]` (ORDER + annotation only — never a skip/drop) · synth · `hunt_plan.json`
7. Emit `hunt_plan.json` conforming to `skills/_contract/hunt_plan.schema.json` — every queue entry carries `rank` + a `depth_budget` with `tier` + an explicit `diversity_pass` + `min_ladder_steps` (the exact keys the engine reads — see "Engine contract" / `refs/engine-contract.md`); `ledger_owner` stays `coverage.py`; no `skipped` state; no ledger touched · write/JSON · `hunt_plan.json`
8. Emit summary · synth · `summary.md`
9. /REVIEW SKILL · `review.md`

## Re-invocation (re-rank the remaining queue)
On a later call: read the current `hunt_plan.json` + the engagement findings, mark hunted classes
`done`, increment `iteration`, re-score the REMAINING classes (now weighting chaining potential from
accepted findings), and re-emit. It never resurrects a `done` class's coverage obligation or changes
the ledger — it only re-orders what is still queued.

**Re-ranking after a mid-engagement state change (re-run / resume).** When a resume runs `scripts/surface_diff.py`
and it reports a surface delta (`skills/_contract/mid-engagement-ir.md`) — an `auth-gate-opened` flip, a new
subdomain/host, a tech-stack drift — those classes are re-opened in the coverage ledger (via the re-convergence
inbox) and you are re-invoked. Treat the newly-reachable/changed surface as high-priority re-opened work and rank
it toward the FRONT of the remaining queue (a tech-drift host warrants re-ranking cve-intelligence sooner). The
`surface_diff` report is a READ-ONLY input, exactly like the ledgers — you still never skip a class, write a
ledger, or lower the floor; you only re-order the re-opened work.

**Re-ranking after the exhaustion adversary.** When the cross-model `exhaustion-adversary` (redstrike SKILL
§3.5) returns `found_gaps` at pre-report, `coverage.py` re-opens the categories those gaps name and the
orchestrator re-drives them. If you are re-invoked at that point, treat each adversary `found_gap`'s
category as a high-priority re-opened class and rank it to the FRONT of the remaining queue (with a
depth-budget at least as deep as the gap's remediation implies) — so the re-drive hits the named gap first.
You still never skip a class or lower the floor; you only re-order the re-opened work.

**Re-ranking after an operator steer (mid-run steering inbox).** The operator can hand you mid-run guidance
without stopping the run: `redstrike steer <eng> "<text>" --kind focus|deprioritize|note|enablement|scope-fact`
appends to `runtime/steering_inbox.jsonl`, and the resume loop folds it at the LEG BOUNDARY into the
continue-prompt (`runloop._steering_clause`). Treat a folded steer as a **READ-ONLY re-rank input, exactly
like the ledgers and the `surface_diff` report** — never a control signal:
- a **`focus`** (e.g. "api.* is the crown jewel — hunt it deepest") raises that surface/class toward the
  FRONT of the remaining queue and may justify a deeper depth-budget;
- a **`deprioritize`** (e.g. "the marketing subdomain is a CDN") ranks that surface/class LOWER / samples it
  — it is **ORDER ONLY, never a skip**: the class stays routed and owed its full escalation floor;
- a **`note`** / **`scope-fact`** is CONTEXT to fold into your scoring rationale (it does not by itself move a
  rank unless it changes a scoring input);
- an **`enablement`** declares a capability now available (a 2nd identity / OOB endpoint / browser), so its
  gated classes stop being deprioritized in the Enablement-preflight sense below and return to value rank.

This honors the ABSOLUTE INVARIANT in full — **ORDER + SURFACING only, exactly like the dead-session
front-load and the host ranking**: a steer NEVER marks a class `skipped`, writes a ledger, lowers the recall
floor, or authorizes a gated/destructive exploit (approvals stay the sole approval path). A steered-down
class is still routed in `coverage_ledger.json`, still owes the full ladder, and is still caught by the §2c
coverage gate + §2d recall audit if left under-hunted — so a bad or adversarial steer can only waste budget
on ordering, never cause a silent miss or an un-approved action.

## Enablement preflight (surface the up-front ask — ORDER + SURFACING only)
The highest-value classes are gated behind enablements the operator alone can grant, and discovering that
*after* a class comes up empty wastes the first pass. On the FIRST plan, read the recorded enablement state
(scope `oob.collaborator`, the test-identity count, browser availability, held-probe authorization — from
`scope.yaml` / `notebook.json`) and **surface ONE consolidated enablement ask** to the operator alongside the
plan, listing exactly what unlocks which classes (redstrike SKILL §1 owns the authoritative ask):
- **a 2nd / elevated identity (account B)** → cross-user authz: idor/privesc, bola-bfla, mass-assignment;
- **an OOB / collaborator endpoint** → blind ssrf/xss/xxe/sqli (no callback sink ⇒ no blind proof);
- **a real browser for write-confirmation** → stored-xss / state-changing / business-logic proofs;
- **held-probe authorization** → the approval-gated exploitation / post-ex probes.

Until an enablement is provided OR explicitly WAIVED, **do NOT rank its gated classes as ready-to-run-clean
high priority** — order them behind the classes that can make real progress now, and note the missing
enablement in each one's `rationale`. This is **ORDER + SURFACING only** — exactly like the dead-session
front-load: the strategist NEVER marks a class `skipped`, writes a ledger, or lowers a floor. Every
enablement-gated class is still **routed** in `coverage_ledger.json` and owed in full; the orchestrator (not
the strategist) records the `blocked: needs-enablement` coverage status, and the class runs in full the
moment the enablement arrives, or is caught by the §2c coverage gate + §2d recall audit if it is not.

**Default-ON for autonomous runs (D4).** An AUTONOMOUS launch now turns this gate ON by default even when
`scope.yaml` declares no `enablements:` block: a class needing an enablement is honestly `blocked:needs-enablement`
up front instead of shallow-tested into a false clean. The launcher auto-detects the needs and writes the ONE
consolidated ask to **`runtime/enablement_ask.md`** (named per enablement + its classes). The recall-safe FLOOR
is the **waiver**: `scope.yaml` `enablements.waive: [identity-B, …]` keeps the gated class **routed** (a shallow
single-identity / in-band pass still runs, annotated `enablement_waived` = limited-faithfulness) — never a silent
skip. So each gated class ends in exactly one of three honest states: PROVIDED → full pass · WAIVED → routed
shallow pass (re-run to deepen) · neither → `blocked:needs-enablement` (re-drivable gap, surfaced in the ask).
Interactive runs with no declaration keep the gate OFF (a human is in the loop to supply a 2nd identity live).

## Session-dependence-aware ordering (dead-session reorder — ORDER + ANNOTATION only)
The real failure this guards against: a short-lived (~1h) web user token expires mid-run, and the
orchestrator keeps burning AUTHED leads into a dead token while **session-INDEPENDENT** classes
(JWT/auth-forge — you forge a token, you never reuse the live one; recon; CVE; and every unauthenticated
web class) could have run fine. Nothing reordered the hunt around the dead session. The strategist fixes
that **purely by ordering** — it never drops, skips, or lowers the floor of a single class.

**The two inputs (both read-only).**
- **Per-class `session_dependence`** from `routing-map.json` (`queue[i].class` → that category's field):
  - `independent` — runs fine with a dead/expiring session (unauthenticated probing, or it forges/bypasses
    its own session): jwt/auth-forge, cve-intelligence, exposed-surface, security-headers, tls, cors,
    clickjacking, open-redirect, crlf, cache-poisoning, host-header, subdomain-takeover, secrets,
    forbidden-bypass, request-smuggling, supply-chain, code-audit, the framework/CVE classes, and host/
    content/js recon (recon feeders run pre-hunt anyway).
  - `dependent` — needs a LIVE authenticated user session: authz (idor/privesc), api (bola-bfla/graphql),
    file (path-traversal/upload-rce), business-logic, race-condition, browser-exploit (and mass-assignment,
    which lives inside idor/bola-bfla).
  - `mixed` / **absent** — some sub-techniques need a session and some do not (xss, sqli, injection, ssrf,
    xxe, nosql/ldap/prototype/parameter-pollution, crypto, email, websocket, …). **Treated as unknown:
    never force-front-loaded, never annotated.** A category with no `session_dependence` key is `mixed` by
    default (backward-compatible — an un-annotated map still ranks exactly as before).
- **Session liveness** = the aggregate of the engagement's stored web identities, from
  `<engagement>/runtime/session_status.json` (if present) or the `redstrike session status` result
  (exit 1 ⇒ an identity needs re-capture). Classify as `live` / `expiring` / `expired` / `dead` /
  `unknown`. **Record what you consulted in the plan's `session_state`** (`status`, `source`,
  `needs_recapture`, `checked_at`) so the reorder is auditable — WHY the independent classes were
  front-loaded this pass.

**The ordering rule.**
- **Session `live` / `unknown` / signal ABSENT ⇒ do nothing differently.** Rank on value alone (inputs
  1–7). `unknown`/absent is treated as live so a missing or opaque-session signal can NEVER block or
  shrink the hunt (recall-safe default). Emit no `needs` annotations.
- **Session `expiring` / `expired` / `dead` ⇒ front-load the session-independent work.** Partition the
  remaining queue into `independent` → `mixed`/absent → `dependent`, and assign `rank` so that **every
  `independent` class ranks ahead of every `dependent` class** (ties inside a band broken by the normal
  value score). Give each `dependent` entry `needs: ["fresh-session"]` — it is **surfaced to the operator
  as "awaiting a fresh session", NOT skipped**: its `queue_state` stays `queued` (or `deferred`), it still
  owes the full escalation ladder, and it runs in full the moment a session returns. `mixed`/absent
  classes keep their value rank between the two bands (they can still make progress on unauthenticated
  surface, so they are neither front-loaded as guaranteed-safe nor annotated).

**This is reorder + annotation ONLY — it honors the ABSOLUTE INVARIANT above.** A dead session NEVER:
removes a class from the queue, marks it `skipped`, writes a ledger, or lowers any recall floor. Every
`dependent` class is still routed in `coverage_ledger.json` and still owed in full; if it never runs
because the session never came back, it surfaces as a normal `pending`/shallow-clear and is caught by the
§2c coverage gate + §2d recall audit before any report ships — exactly as if the strategist had never run.
`needs: fresh-session` is an operator-facing annotation, not a coverage status.

**Re-rank when the session changes.** On a re-invocation after a fresh session is captured (session back to
`live`), drop the `needs: fresh-session` annotations and re-rank the remaining queue on value alone — the
previously-deferred dependent classes return to normal priority. (Symmetrically, a session that dies
mid-run re-triggers the front-load on the next re-rank.)

## Per-host ordering (host-ranking — ORDER + DEPTH-BUDGET only)
The class ranking answers "which class first"; the **host dimension** answers the orthogonal "which host
first/deepest" — so a multi-host engagement spends its earliest budget on the richest hosts and only
*samples* the long tail, instead of pouring every wave onto the first host while a dozen subdomains go
untouched (or, worse, firing every concurrent shard at one host a WAF is already throttling).

**The input (read-only).** `coverage.py --host-plan` writes `<engagement>/host_plan.json`: a ranked host
list, each `{host, rank, surface_count, blocked, tier}` with `tier ∈ {deep, standard, sample}` — the
richest hosts (most `surface_ledger.json` elements) are `deep`, transport-**blocked** hosts (from the latest
`runtime/diagnostics.json` transport health) and zero-surface hosts are `sample`, the rest `standard`. Read
it exactly like the ledgers: a read-only ranking input.

**The ordering rule.** When a `host_plan.json` exists, bias the hunt so the `deep` hosts are worked first and
deepest and the `sample`/`blocked` hosts get **floor coverage only** this early — and, in the concurrent
pool, the deep hosts are **sliced across shards** (`runloop.host_focus_clause`) so N shards don't all pile
onto host #1. A blocked host demoted to `sample` is an **ADAPT-TIMING** reaction to the live transport block
(don't pour depth into a WAF wall right now), not a coverage decision.

**This is ORDER + DEPTH-BUDGET ONLY — it honors the ABSOLUTE INVARIANT exactly like the class ranking.**
Every in-scope host is still **listed** in the plan and still owes its **FULL class coverage**; `sample`
means *floor* coverage (the deterministic recall floor is untouched), never a skip. `host_plan.json` writes
**no ledger** — `coverage.py` stays the sole ledger owner — so a host under-ranked or marked `sample` is
still routed and still caught by the coverage + recall gates if it is left under-hunted. A bad host plan can
only waste budget on ordering, never cause a silent miss.

## Target-value ordering (HVT ranking — ORDER + DEPTH-BUDGET only)
The class ranking answers "which class first", and the host dimension answers "which host first"; the
**value dimension** answers the orthogonal "which class is worth the most if it lands" — so a multi-class
engagement spends its earliest, deepest budget on the classes that touch the crown jewels (the flows that
move money, return regulated/PII data, or guard the privilege boundary), instead of burning its first
passes on a low-value class whose worst outcome is cosmetic while the admin/payment surface waits. It is the
VALUE axis of the same optimization the class and host rankings perform — it never changes WHICH class runs.

**The input (read-only).** `scripts/target_model.py` writes `<engagement>/target_model.json`: a thin
post-recon value model — `crown_jewels[]` (each with a full `value {score,tier,data_classes,signals,
confidence}`), `sensitive_flows[]`, and `trust_boundaries[]`, each carrying `surface_refs[]` into the
surface ledger. Read it exactly like the ledgers: a read-only ranking input. It writes **no ledger**
(`coverage.py` stays the sole ledger owner). Absent/empty ⇒ every class is value-NEUTRAL (treated as
`standard`) and this dimension does nothing — a recall-safe default, exactly like an absent `host_plan.json`.

**The ordering rule — `asset_value(class)`.** For each `pending` class compute `asset_value(class)` = the
MAX over the class's routed surface elements of their `value.score` — the elements the class is routed over
(`coverage_ledger.json` / `surface_ledger.json`) intersected with the `surface_refs` of `target_model.json`'s
`crown_jewels` / `sensitive_flows`, falling back to each surface element's own `asset_value.score` tag, when
present (`asset_value` is the element's additive value-object; a surface element's `value` key is the element
string). A high
`asset_value` raises rank (the crown-jewel-touching classes are hunted SOONER) and justifies
`depth_budget.tier = deep` + `diversity_pass = true` — the **IDENTICAL mechanic to the CVE-intel→deep rule
(ranking input #3)**: a strong value signal, like a reachable version-matched CVE, is a reason to rank a
class earlier and spend more breadth on it. The OPTIONAL informational `asset_value {score,tier,hvt_refs}`
the hunt_plan entry carries (alongside `severity_ceiling`) records WHY — it is a rationale annotation, never
a cap and never an engine control key.

**This is ORDER + DEPTH-BUDGET ONLY — it honors the ABSOLUTE INVARIANT exactly like the class and host
ranking.** Value may ONLY reorder a class sooner and deepen its depth-budget. A **low-value class keeps its
rank and stays ROUTED** — it still owes the FULL escalation ladder; `low` value is a sample-for-order hint,
**never a skip** (exactly like `host_plan.json`'s `sample` tier means *floor* coverage, not omission). Value
writes **no ledger**, and it can **never lower the recall floor**: a class that ranks low on value is still
routed in `coverage_ledger.json` and still caught by the §2c coverage gate + §2d recall audit if left
under-hunted. **Value is NOT a routing signal** — it never decides WHICH class runs, only the order and
depth; the router (`routing-map.json` / `signals`) is untouched (value lives as an additive field on
surface/context elements + the `target_model.json` artifact, orthogonal to the router). So a bad or empty
value model can only waste budget on ordering — it can never cause a silent miss. Recall-safety comes from
the FLOOR, not from the value score.

**The degenerate case (a crown jewel whose class ranks low) is still caught by the per-element surface
breadth gate.** If a crown-jewel element belongs to a class that nonetheless ranks low — a thin-surface or
low-prior class that happens to own one high-value element — the element is NOT lost: it is a **routed
surface element**, and the per-element surface-breadth gate requires **every routed element to be consumed
before the class reads "covered"**. So the crown jewel is hunted regardless of the class's value rank; value
ordering only changes WHEN it is reached, never WHETHER. Value ordering is an optimization for reaching the
crown jewels sooner — the breadth gate + the recall floor, not the value score, are what guarantee they are
reached at all.

## Target-hypothesis loop (belief-updated theses — ORDER-only; writes NO ledger)
Value ordering (above) asks "which class is worth the most if it lands". The **target-hypothesis loop** asks
the sharper, testable question: **"what, concretely, might break on THIS target — and how strongly do I
believe it right now?"** It is the engagement-level generalization of the per-hunter, class-local
`hypotheses.jsonl` (`hunter-base.md`'s hypothesis → test → outcome): instead of a class executor forming a
hypothesis about one surface, the strategist states the crown-jewel / attack theses for the WHOLE engagement,
assigns each a prior, and **belief-updates** them on every re-rank so the hunt keeps probing its
highest-belief, highest-value hypotheses first.

**You AUTHOR `<engagement>/target_hypotheses.json`** (schema `skills/_contract/target_hypotheses.schema.json`)
on the first plan and re-rank it on every later pass. Source the theses from `target_model.json`
(crown_jewels / sensitive_flows / trust_boundaries → the end-states worth attacking) + the `*_context.json`
feeders + `notebook.json` leads. Each thesis is:

```json
{"id":"TH-1","claim":"the /api/transfer money-movement flow lacks a server-side idempotency guard → double-spend",
 "anchor":{"host":"api.acme.com","path":"/api/transfer","class":"race-condition"},
 "prior":0.55,"belief":0.55,"value_tier":"crown-jewel","evidence":[],
 "test":"benign: fire 5 concurrent identical transfers, read the balance before/after",
 "status":"open","updated_at":"…"}
```

- **`prior`** — your starting belief (0..1), seeded from the asset value / feeder richness / recon prior.
- **`belief`** — the updated posterior after the evidence seen so far.
- **`status`** — `open` (test it) · `supported` (evidence raised belief) · `refuted` (evidence lowered it).
- **`anchor.class`** ties the thesis to a coverage category so the belief folds into THAT class's rank.
- **`evidence[]`** — observations / artifact refs / finding ids; a cited finding id is the prior fact that
  motivated the thesis (the reasoning_trace overlay emits a `derived_from` edge for it).

**Folding belief into the rank (ORDER + DEPTH only).** On each (re-)rank, after scoring inputs 1–9, adjust by
the belief of any thesis anchored to a class — the **IDENTICAL mechanic to the CVE-intel→deep rule (#3) and
the value→deep rule (#9)**:
- a **`supported`** high-value thesis raises its class toward the FRONT and justifies `depth_budget=deep` +
  `diversity_pass=true` (the hunt should confirm the thing you now believe breaks, soonest);
- a **`refuted`** thesis re-ranks its class DOWN — **never a skip**: the class stays routed in
  `coverage_ledger.json` and still owes its FULL escalation ladder (a refuted crown-jewel thesis just means
  "not via THIS claim" — the class is still hunted to the floor and caught by the §2c/§2d gates if under-hunt);
- an **`open`** thesis stays queued to be tested; a high-prior/high-value open thesis ranks its class sooner.

**Belief feedback (the update step — read-only inputs, re-rank only).** On a re-invocation, update each
thesis from what the hunt learned, then re-rank:
- a reviewer-**accepted finding** that proves a thesis → `status:supported`, raise `belief`, set
  `resulted_in` to the finding id (the finding is the proof — a thesis is NEVER itself a finding);
- a **`refuted`** test (ruled-out-with-evidence) → `status:refuted`, lower `belief`, re-rank its class down;
- when **`reconverge`** re-opens a class (new/newly-reachable surface) **or** the cross-model
  **`exhaustion-adversary`** / **recall-audit** names a gap on a class, flip the matching thesis back to
  `open` (**"needs-work"**) and RAISE it in the next rank so the re-drive re-confirms it first — exactly the
  "re-ranking after the exhaustion adversary / after a mid-engagement state change" rules above, applied to
  the thesis ledger. The runloop surfaces these gap-flagged theses first in its `_hypothesis_clause` resume
  directive; you consume the gap report (`runtime/exhaustion_review.json`) the same read-only way you consume
  the ledgers.

**This honors the ABSOLUTE INVARIANT in full — ORDER + DEPTH + SURFACING only.** The thesis ledger is a
RANKING artifact + a reasoning overlay, **never a control plane**. A thesis is a LEAD, never a finding (its
proof is a reviewer-accepted finding) and never an authority to skip a class or approve an exploit — the
executor + its `*-verify` reviewer + the approvals queue stay the sole paths to a finding and to any gated
action. `target_hypotheses.json` writes **NO ledger** (`coverage.py` stays the sole owner), is **NEVER a
routing signal** (orthogonal to `routing-map.json` / `signals`, exactly like value), and can **NEVER lower
the recall floor** — a refuted or low-belief thesis only re-orders its class, which is still routed and still
caught by the §2c coverage gate + §2d recall audit if left under-hunted. A bad/empty thesis ledger can only
waste ordering budget — never cause a silent miss.

## Cross-run stack priors (first-probe ordering — ORDER-ONLY; writes NO ledger)
The class, host, value, and hypothesis rankings all answer "which first" from THIS engagement's recon. The
**cross-run stack prior** adds one more, orthogonal, order-only nudge: for the detected tech-stack SHAPE,
which already-routed classes are usually worth probing FIRST — distilled source-agnostically ACROSS runs. On
a server-rendered stack reflected/stored XSS, SQL injection, and template/command injection are the usual
first probes; on a REST/GraphQL API the dominant first risk is broken object/function-level authorization;
on a JS single-page app the DOM/client surface and prototype pollution lead. It is a first-probe
*tie-breaker*, strictly BELOW every ranking input above and below both floors — it only reorders, it never
decides WHICH class runs.

**The input (read-only, REPO-LEVEL — NOT per engagement).** `skills/_contract/stack_priors.json` is a
committed, cross-run, stack-GENERIC pack: for a small set of generic stack tokens (`spa-js`,
`server-rendered`, `api-rest`, `api-graphql`, `php-cms`, `java-enterprise`, `node-ssr`) it lists a short
ORDERED first-probe class hint + a one-line neutral rationale. It is **structurally leak-proof**: a CLOSED
schema (`stack_priors.schema.json`, `additionalProperties:false`) whose fields can carry ONLY a generic
stack token (a fixed enum), routing-map class ids (a tight lowercase pattern), and neutral rationale strings
— never a host, url, id, secret, email, IP, or engagement/PII value — and `scripts/stack_priors.assert_leak_free`
rejects any leak-shaped value or out-of-schema key, which `scripts/validate.py` runs over the committed pack
so a leak fails CI. Read it exactly like the ledgers.

**The ordering rule — `first_probe_order(stack_tokens, pending_classes)`.** For the detected stack token(s),
`scripts/stack_priors.first_probe_order` reorders the pending-class queue so the pack's first-probe classes
(that are ALREADY routed + pending) come first, in hint order, then every remaining pending class in its
existing order. It **ORDERS, it never DROPS/ADDS**: every pending class is returned exactly once (the
IDENTICAL orders-never-drops contract as `value_rank.rank`), a hinted class that is not pending is never
added, and a pending class the pack does not name is never dropped. An unknown/absent/empty stack ⇒ the queue
is returned UNCHANGED (NEUTRAL — prior-blind, never prior-suppressed). Apply the nudge AFTER ranking inputs
1–10, as the LOWEST-priority tie-break, so a prior can only break a tie between otherwise-equal classes — it
can never outrank a real CVE/value/belief signal, and it never reorders across the recall or depth floors.

**This is ORDER-ONLY — it honors the ABSOLUTE INVARIANT exactly like the class/host/value/hypothesis ranking.**
The stack prior may ONLY move an already-routed class earlier within the queue. It is **NOT a routing signal**
(it never decides WHICH class runs — the router `routing-map.json` / `signals` is untouched), writes **NO
ledger** (`coverage.py` stays the sole owner), and can **NEVER skip a class, add a class, or lower a floor**: a
class the prior ranks late is still routed in `coverage_ledger.json`, still owes the FULL escalation ladder,
and is still caught by the §2c coverage gate + §2d recall audit if left under-hunted. The pack is
stack-GENERIC and cross-run — it carries no per-target data — so a bad or stale prior can only waste a little
ordering budget, never cause a silent miss. Recall-safety comes from the FLOOR, not from any prior.

## Tools
- File I/O + JSON only (no network, no target traffic).
- `scripts/escalation.py` — READ-ONLY, to read each class's ladder floor so a depth budget can't fall below it.
- `scripts/coverage.py --host-plan` (optional, READ-ONLY input) — writes/refreshes `host_plan.json`, the
  ranked HOST dimension you consult for per-host ordering (above). It writes NO ledger and never skips a host.

## Inputs
- `coverage_ledger.json` (routed classes), `surface_ledger.json` (surface breadth), the `*_context.json`
  feeders (sink richness), `notebook.json` (leads), `cve_intel.json` (CVE matches) + optionally
  `cve_kb.jsonl` (the cached CVE corpus, as a read-only retrieval input), `scope.yaml`, and —
  on re-rank — the engagement findings (`<eng>/*/findings.json` or `findings.json`).
- `routing-map.json` per-class `session_dependence` (independent/dependent/mixed) + the session-liveness
  signal `<engagement>/runtime/session_status.json` (OPTIONAL — or the `redstrike session status` result);
  both read-only. Absent ⇒ `mixed`/live default (no reorder). Drives the dead-session front-load above.
- `target_model.json` (OPTIONAL, read-only) — the thin post-recon value model (`crown_jewels` /
  `sensitive_flows` / `trust_boundaries` with `surface_refs` + per-element `value`), from
  `scripts/target_model.py`. Drives ranking input #9 + the "Target-value ordering" section. Absent/empty ⇒
  value-NEUTRAL (ranks on structure alone — recall-safe). Writes NO ledger.
- `target_hypotheses.json` (read-only INPUT on re-rank; you AUTHOR it — see "Target-hypothesis loop") +,
  for the belief-feedback update, `runtime/exhaustion_review.json` (the cross-model adversary's gaps) and
  the reconverge-reopened classes. Drives ranking input #10. Absent ⇒ belief-NEUTRAL. Writes NO ledger.
- `skills/_contract/stack_priors.json` (OPTIONAL, read-only, REPO-LEVEL — NOT per engagement) — the
  cross-run, stack-GENERIC first-probe prior pack, via `scripts/stack_priors.first_probe_order`. Drives
  ranking input #11 + the "Cross-run stack priors" section. Structurally leak-free (closed schema +
  `assert_leak_free`). Absent/unknown stack ⇒ NEUTRAL (no reorder). Writes NO ledger.

## Outputs
`hunt_plan.json` (schema `skills/_contract/hunt_plan.schema.json`) · `target_hypotheses.json` (schema
`skills/_contract/target_hypotheses.schema.json` — the belief-updated thesis ledger, ORDER-only, writes no
ledger) · `summary.md` · `logs/`

## Phases
- **Phase 1 (generic):** load state + score each pending class from the ranking inputs.
- **Phase 2 (target-specific):** assign depth budgets at/above the escalation floor, rank, emit, re-rank.

## Safety
Read-only planning — the strategist sends no payload, touches no target, and changes no engagement
state. It is **scope-gated + audit-logged** like every skill, but it is the LEAST invasive skill in the
framework. Its single hard rule is the ABSOLUTE INVARIANT above: **order + depth-budget only; never a
skip, never a ledger write, never a lowered recall floor.** `coverage.py` owns the ledger; the
escalation ladder + the recall-audit gate own the floor; the strategist only orders the work on top of
them. A mis-ranked plan wastes budget at worst — it can never cause a silent miss. The **dead-session
front-load** is the same thing: a `needs: fresh-session` annotation + a reorder, never a drop — every
session-dependent class stays `pending` and owed in full, so it is re-driven when the session returns and
caught by the coverage + recall gates if it is not.
