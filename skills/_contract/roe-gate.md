# RoE Gate — authorization & safety (imported by every ACTIVE skill)

Recon skills are read-only and skip most of this (but still honor scope on fetches).
Any skill that **sends a payload, exploits, or changes target state** MUST pass this gate before acting. The mechanical completion gate will NOT catch an out-of-scope or destructive action — that is this gate's altitude.

## 1. Scope allowlist (hard gate)

Before any active action, resolve the target and check it against the engagement `scope.yaml`:

```yaml
# engagements/<client>-<date>/scope.yaml
engagement: acme-2026-10
authorized_by: "ACME Security <security@acme.example>"   # written authorization on file
window:   { start: 2026-10-16T00:00:00Z, end: 2026-10-30T23:59:59Z }
in_scope:
  domains:  ["*.acme.example", "api.acme.example"]
  cidrs:    ["203.0.113.0/24"]
out_of_scope:
  domains:  ["admin.acme.example", "*.payments.acme.example"]   # explicit excludes win
  cidrs:    ["203.0.113.200/29"]
rules:
  no_dos: true
  no_destructive: true          # no data deletion/modification without per-action approval
  rate_limit_rps: 20
  prod_touch_requires_approval: true
```

- Target matches `out_of_scope` (or the window is closed) ⇒ **HARD STOP**, log, do not act.
- Target not in `in_scope` ⇒ treat as out of scope (default deny).

## 2. Approval gates (human-in-the-loop)

- `exploitation` and `post-exploitation` phases **pause** for explicit human sign-off before the first active action.
- Any action that could cause outage or data loss requires per-action approval even inside an approved phase.
- **Record the grant BEFORE acting.** When the operator approves, write it to `runtime/approvals.json`
  (`{phase, scope_granted, granted_by, method, granted_at, covers:[finding ids]}` — the full grant shape,
  including the reversibility fields below, is `_contract/approvals.schema.json`) *before* the first gated
  action — not after. The reviewers see only engagement files (never the chat), so the audit trail must show
  the approval pre-dates the action; an approved action with no recorded grant reads as an RoE deviation.
- **Reversibility is part of the grant (write vs. probe).** Before approving — or self-authorizing — any
  request that changes state, classify it per `_contract/write-vs-probe.md` and record `intent`,
  `write_class`, and `reversible` on the grant. **A `reversible-self-write` basis is INVALID without a
  recorded `delete_path`** (the exact route/command/id that reverses the write): no delete route recorded ⇒
  not approvable as reversible, so it is a production write and needs the full gate (and under
  `no_destructive`, per-action approval). **Probe for the delete route BEFORE a write-to-prove** — and
  first confirm the finding with the least-persistent evidence: if a GET readback (or an existing accepted
  finding / a boolean-or-timing differential / a validation-failing response) already proves it, **no write
  is needed at all** (the field incident: a GET readback had already confirmed the finding, yet an
  un-deletable production write was fired "to prove" it — it proved nothing and left permanent state).
- **The write-gate is MECHANICAL, not just a rule.** `scripts/rs_http.py` — the single chokepoint all
  bespoke engagement HTTP funnels through — enforces this at the wire: a mutating method
  (POST/PUT/PATCH/DELETE) is refused (hard stop, like the scope refusal) unless a grant in
  `runtime/approvals.json` COVERS the exact target (host + endpoint + method) and is reversibility-valid
  (a `reversible`/`reversible-self-write` grant with **no recorded `delete_path`** is refused — it is a
  production write). A genuinely-benign probe declares `probe=True` + a `probe_basis`
  (safe-method / validation-failing-body / reversed-via-delete_path) and is allowed + logged, since a
  probe cannot persist state. Reads (GET/HEAD/OPTIONS) are never gated. The autonomous scope gate
  (`hooks/scope_gate.py`) mirrors the same refusal for a mutating `curl`/`wget`/`http` command. Set
  `RS_WRITE_GATE=0` only to disable the gate if it misfires. This makes the two field incidents —
  a grant stretched to an endpoint it never named, and a benign no-artifact probe wrongly blocked —
  mechanically impossible rather than merely discouraged.
- **Scanners can cross this gate by accident.** Automated scanners (nuclei, metasploit aux, sqlmap `--os-*`, etc.) ship *active-exploit* templates/modules that execute RCE/DoS, not just detect. In any recon/corroboration/CVE-intel phase run them **detection-only** — exclude active-exploit classes (nuclei: `-etags rce,intrusive,dos,oast`; never `-tags <product>`, which pulls that product's exploit templates). Firing an exploit template IS exploitation and needs the approval gate above first, regardless of which skill launches it.

## 3. Blast-radius controls

Rate-limit to `rules.rate_limit_rps` (**enforced per-tool — §3a**); honor exclusion lists; **safe/dry-run is the default** — the real payload fires only after the dry run and (where required) approval. **At intake, ask whether an interception proxy (Burp/Caido) is running and route through it** (`_contract/proxy.md` §0) so the scope gate and the proxy transport agree. **Also at intake, ask for the authorized-research traffic identity** — the User-Agent / identifier header many bug-bounty programs require so your traffic is attributed as authorized research (`_contract/traffic-identity.md`); if declared, it is stamped on every in-scope request on every rung.

## 3a. Rate-limit enforcement (the cap is a hard ceiling, not advice)

`rules.rate_limit_rps` is **enforced at the tool, not merely declared.** Every scanning/fuzzing tool MUST be launched with the scope cap as an **explicit rate flag**:
- `nuclei -rl <cap>` · `ffuf -rate <cap>` · `feroxbuster --rate-limit <cap>` · `httpx -rl <cap>` · `sqlmap --delay <per-request delay that holds the cap>`;
- bespoke / one-off HTTP probes go through **`scripts/rs_http.py`**, which reads `scope.yaml`'s cap (and `RS_PROXY`, `_contract/proxy.md` §0) and enforces both.

Launching a scanner **above the cap** — or with **no rate flag on a prod target** — is an **RoE deviation at the same altitude as an out-of-scope hit**, not a tuning detail. (Field lesson: on a government-production estate with `rate_limit_rps: 5`, scans went out at `-rl 18/30/35` — over 3× the authorized rate against prod. The cap is a hard ceiling; the per-tool flag is how you honor it.)

## 4. Immutable audit log

Every command, tool invocation, and agent decision is appended (timestamped, with the scope decision) to the engagement audit log. This doubles as chain of custody and makes the engagement replayable.

## 5. Kill switch

A single command halts all agents and active actions. Honor it immediately.

## 6. Framing a block (so the agent re-plans, not evades)

When this gate STOPS an action, say so as **engagement/platform policy, NOT a target defense**: "this
operation is outside the authorized scope / window / approval — re-plan within scope." An offensive agent
that reads a denial like a WAF/403 will burn turns trying to *bypass* it (re-encode, swap payload, retry);
the framing tells it to **pivot** instead. Two corollaries:

- **Reading sensitive data is not a block reason.** Only scope, the window, destructive/DoS actions, and the
  approval-gated phases gate — do not deny a read for being "sensitive."
- **Approval-pending ≠ dangerous.** An action that needs sign-off is paused for *authorization*, not because
  it is unsafe; summarize and wait — do not treat it as a hard deny or try to route around it.
- **A probe that cannot persist state is not a write (wrongly-blocked benign probe).** A request that
  meets a probe basis in `_contract/write-vs-probe.md` — a safe method, a validation-failing body, or an
  immediately-reversed write via a recorded `delete_path` — is *not* an exploitation/write action: do not
  gate it as one. The opposite error (a write with no probe basis riding in as a "probe") is a production
  write and *does* get the gate. Classify, don't guess.

---

`verify.md` check #6 (scope & safety compliance) re-audits that every finding's `asset` was in scope and produced within RoE. The gate prevents; the verifier confirms.
