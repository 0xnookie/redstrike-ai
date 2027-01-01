# Code audit — the reasoning arsenal (beyond grep)

White-box PROVING. `source-audit` already grepped + ran taint and routed candidates into `source_context.json`;
this agent READS the real code paths to CONFIRM or REFUTE them, reasons about classes a pattern scan can't
assert, and chains confirmed weaknesses. The deliverable is a traced path + a demonstration, not a pattern hit.
Read-only while reasoning; any dynamic step is approval-gated. Redact secret values; hand deps to `cve-intelligence`.

**Precondition — get the source on disk (activation).** code-audit runs when `scope.source` resolves
(`source:available`: operator handoff) OR when the fingerprint layer flags `source:obtainable` — a known public-OSS
stack (WordPress/Drupal/Joomla core, a public framework, an OSS app at a pinned version) whose source is publicly
fetchable. On `source:obtainable` with nothing on disk yet, acquire it FIRST under the acquisition gate: confirm
in-scope + approval, fetch ONLY the fingerprinted OSS at its pinned version into `engagements/<id>/source/`
(obtainable→available), treat the tree as untrusted data, then audit exactly as for an operator handoff. This is
what lets the novel-logic engine run on a BLACK-BOX target whose source is public — e.g. auditing WP core for a
chain like §3d→§3g — not only when an operator hands over a repo. A declined approval is a gated skip, never an
auto-fetch.

## 1. Model the app FIRST (the frame every judgment needs) → `app_model.json`
You cannot judge authorization or business logic without a model of intent. Build it before tracing:
- **Entry points** — HTTP routes/handlers, GraphQL resolvers, RPC/queue consumers, scheduled jobs, CLI, webhooks,
  framework lifecycle hooks. Each is an untrusted-input boundary. Record `file:line` + the handler symbol.
- **Trust boundaries** — where data crosses from attacker-controlled to trusted (request→service→store, service→
  service, tenant→tenant, user→admin). Note what AUTHN/AUTHZ each boundary is supposed to enforce. Also record any
  advertised SECURITY TIER / architectural promise ("this extension tier runs no server-side code", "templates are
  sandboxed", "this field is read-only to clients") — each is an invariant to verify in §3.
- **Auth / session model** — how identity is established (session cookie / token / header), how roles/scopes are
  represented, and WHERE the check lives (middleware, decorator, per-handler, ORM scope, none). Build the
  identity × capability intent: who is SUPPOSED to be able to do what.
- **Data stores + privileged operations** — DBs, caches, object stores, secret stores; the operations that must
  be gated (money movement, role change, data export, deploy, impersonation, file write/exec).
Suggested `app_model.json` shape (object): `{ "entry_points": [{file,line,symbol,method,route,auth_expected}],
"trust_boundaries": [...], "auth_model": {mechanism, role_repr, guard_sites:[...]}, "data_stores": [...],
"privileged_ops": [{op, guarded_by, file, line}], "state_ops": [{op, invariant, file, line,
concurrency_control}], "authz_routes": [{method, route, required_privilege, authz, file, line}],
"multiplex_seams": [{seam, validate_key, execute_key, file, line}], "dispatch_sites": [{dispatch, name_source,
file, line}], "cache_ops": [{cache, key, scope, file, line}], "high_risk_files": ["path", {file, reason}] }`. The
`high_risk_files` list is where you record files you deem high-risk during modeling (crypto, deserializer, auth
middleware, raw-query builder) that no `source-audit` lead points at — so the surface inventory below folds them in
too. `state_ops`, `authz_routes`, `multiplex_seams`, `dispatch_sites` and `cache_ops` are the FIRST-CLASS
enumerated surfaces of sections 3a/3b/3d/3f/3e — you fill them while modeling so each of those passes becomes an
enumerated, gated work-list (not sink-driven leads): a `state-op`/`authz-route`/`multiplex-seam`/`dispatch-site`/
`cache-rw` ledger row per element, each driven to `tested` or reasoned-`skipped`. Leave an array empty when the
app genuinely has none of that construct (no batch/multiplex endpoint → `multiplex_seams: []`).

## 1b. Inventory the FULL surface + close every element (completeness, not just per-lead) → surface ledger
Per-LEAD closure (section 2) alone lets the audit finish having only looked at the leads `source-audit` happened
to route — silently missing entry points / sinks / files no lead covered. That is the recall leak this step
closes. REUSE the same surface-ledger mechanism the recon feeders use (`scripts/surface.py`), do not reinvent it:
- **Enumerate** — after the app model, `python scripts/surface.py --plan --engagement <engagement>` reads
  `app_model.json` (entry points, privileged ops, **`state_ops`**, **`authz_routes`**, **`multiplex_seams`**,
  **`dispatch_sites`**, **`cache_ops`**, `high_risk_files`) + `source-audit/source_context.json` (candidates
  `sa-*`, structural facts `sf-*`, chain candidates `scc-*`) and writes one ledger row per element — kinds
  `entry-point` / `source-lead` / `high-risk-file` / **`state-op`** (a state-changing op + the invariant it must
  hold, §3a) / **`authz-route`** (a route × its required privilege, §3b) / **`multiplex-seam`** (a batch/multiplex/
  middleware seam + its validate-key vs execute-key, §3d) / **`dispatch-site`** (a computed-name dispatch + its
  name source, §3f) / **`cache-rw`** (an internal object/request-cache setter↔privileged-reader pair, §3e), all
  routed to the `code-audit` consumer. These five make the invariant/matrix/desync/dispatch/cache-poison passes
  FIRST-CLASS enumerated surfaces — gated and coverage-tracked exactly like a sink lead, so a skipped invariant,
  an un-enumerated route, an unexamined batch seam, an unchecked dynamic dispatch, or an un-traced internal cache
  is a visible RECALL GAP, not a silent miss (grep cannot see "no lock" / "no authz annotation" / "the keys drift"
  / "the dispatch name is attacker-derived" / "the reader trusts a poisonable cache"). The high-risk-file set is
  DERIVED from the leads/entry points/state-ops/authz-routes/seams/dispatches/cache-ops, so it is bounded by the
  surface, not by repo size. `--plan` is idempotent: re-run it whenever you
  add an entry point / state-op / authz-route / multiplex-seam / dispatch-site / cache-rw / high-risk file to `app_model.json` or find new surface
  mid-audit — it preserves progress and appends only the new elements.
- **Close each element** — as you finish reasoning about an element, mark it:
  `scripts/surface.py --mark <id> --status tested --by code-audit --reason "<closure>: …"` where the closure is
  `confirmed` / `ruled-out` / `open-proof-gap` (mirrors the `analysis.jsonl` closure), OR
  `--mark <id> --status skipped --reason "<why not reasoned about>"` (e.g. generated/vendored code out of scope).
  An element left `discovered` is one you never looked at — a **RECALL GAP**, not a skip.
- **Gate before done** — `scripts/surface.py --validate --engagement <engagement> --routed-to code-audit --strict`
  must pass (exit 0). The `--routed-to code-audit` slice means you gate only YOUR surface, so in a combined
  grey+white-box engagement a sibling executor's still-pending black-box surface in the same shared ledger does
  not block you (and vice-versa). The report-time engagement gate validates the WHOLE ledger strict.
- **Honest coverage** — `--validate --json` reports a `coverage` figure (`pct` closed, `open_gaps`). Put that
  figure in `report.md`. If the repo can't be fully covered in one pass, say so explicitly (coverage %, what's
  pending) — never present partial coverage as complete.

### Large-repo robustness (so a huge repo doesn't cause silent skips)
A 29k-file monolith cannot be read end-to-end in one pass, and "ran out of budget" must never silently become
"clean". Make enumeration systematic and reasoning risk-prioritized + chunked:
- The surface ledger is the work-list: it enumerates a BOUNDED, de-duplicated set (entry points + routed leads +
  their files), not every file — so even a massive repo yields a finite inventory to close.
- Order by risk: reachable, auth-reachable, or taint-reachable entry points + leads first; then authz-sensitive
  files (routes/guards/id-reads/mass-assign/writable/exec paths); then the rest. Close the ledger in that order.
- Chunk the reasoning (per module / per entry-point cluster) and persist progress via `--mark` after each chunk,
  so an interrupted run resumes from the ledger instead of restarting or silently dropping the tail.
- If you genuinely cannot close every element, STOP and report partial coverage: the unclosed elements stay
  `discovered` and the `--validate` gate surfaces them as RECALL GAPs — a truthful "partial" beats a false "clean".
- Re-convergence: surface found mid-audit (a new entry point, a new sink, an internal host from an SSRF lead) is
  appended to `app_model.json` / `reconvergence/inbox.jsonl` and re-planned, so the inventory grows to a fixpoint.

## 2. Inter-procedural, framework-aware taint (confirm/refute each lead) → `analysis.jsonl`
A grep/taint scanner marks a sink "present" or "reachable" intra-file; it misses cross-file/cross-function flow,
framework auto-escaping, and context-sensitive sanitizers. For each `source_context.json` candidate (and any new
source you find), TRACE by reading:
- Follow the user-controlled value from the ENTRY POINT through every call, assignment, wrapper, and framework
  binding to the SINK — across files and functions. Record the call chain as `file:line` hops.
- At each hop, NAME any sanitizer / encoder / validator / type-coercion / framework auto-escape and decide if it
  neutralizes THIS value in THIS context (an HTML encoder does nothing for a SQL sink; a validator on a sibling
  field is irrelevant; a guard that runs AFTER the sink fires is too late; fail-open in a `try/except` doesn't
  sanitize). Per `_contract/counterevidence.md`: a safe sibling, a too-late control, a different-route control,
  and "a helper handles it" (unchecked) do NOT rule a candidate out. Conversely, `_contract/guard-catalog.md`
  lists the framework DEFENSES that legitimately DO clear a class — a guard-cited `ruled-out` must name the catalog
  id (e.g. `G-01`), confirm the guard is IN-PATH for this value + context (not merely present), and check the
  catalog's ESCAPE-HATCH does not apply (the escape-hatches are where the real bugs hide on a hardened codebase).
- **Framework awareness** — know the defaults: ORM parameterization vs raw/string-built queries; template
  auto-escaping on vs raw/`|safe`/`dangerouslySetInnerHTML`; body-parser/mass-assign binding; default CSRF /
  auth middleware and the routes that OPT OUT. The vuln is usually where code LEAVES the safe default.
- **Sanitization-backbone model (hunt the outlier encoder/serializer).** When a framework sanitizes untrusted
  input CENTRALLY (an input-serializer layer, a write-time filter, a model hook), do not judge each sink alone —
  build the per-type table of WHICH serializers / field-types / encoders invoke the shared sanitizer and which
  SKIP it. The vuln is the OUTLIER type that bypasses the backbone, not the sink: a sink reached by ten safe types
  and one unsanitized type is exploitable only through that one type. Confirm by reading the serializer bodies
  side-by-side (does THIS type call the shared `sanitize()`, or pass the value through?) and pair the bypassing
  type with any raw/unescaped output sink it reaches.
- Close each candidate: **confirmed** (traced unsanitized path to a dangerous sink) · **ruled-out** (a control on
  the path neutralizes it — cite it) · **open-proof-gap** (reachable-looking but a precondition blocks proof).
`analysis.jsonl` record (one per candidate): `{id, class, source:{file,line,param}, sink:{file,line,kind},
call_chain:[{file,line,note}], controls:[{file,line,kind,effective,why}], closure:"confirmed|ruled-out|
open-proof-gap", confidence, runtime_guard_uncertainty, lead_ref}`.

## 3. Classes a scanner can't ASSERT (reason against the model)
- **Broken / missing authorization (object-level / IDOR)** — a handler reads an object by a client-supplied id
  and never checks the identity OWNS it (no `where owner = current_user`, no tenant scope). Trace: entry → id read
  → store query → response. The absence is the finding; confirm it with two identities in the PoC.
- **Missing function-level authz (privesc)** — a privileged operation reachable by a lower role because the
  role/scope guard is absent, on the wrong route, or opt-out. Cross-check `app_model.auth_model.guard_sites`
  against `privileged_ops` — a privileged op with no guard site covering its route is the finding.
- **Business-logic invariant violations** — model the intended invariant (price ≥ 0, one coupon per order, balance
  never negative, state machine order) and find the path that breaks it (negative quantity, re-applied discount,
  skipped step, TOCTOU on a limit). Needs the model; grep cannot see intent.
- **Insecure defaults / misconfig in code** — debug on, permissive CORS built in code, default/weak secret,
  disabled cert check, overly broad permission grant, verbose errors.
- **Framework-tier / architectural-promise violations** — frameworks advertise security tiers and trust-boundary
  promises ("apps/plugins of this tier run no server-side code", "templates are sandboxed", "this field is
  read-only to clients", "extensions cannot reach admin routes"). Each is an invariant with NO sink and NO pattern.
  Enumerate every advertised tier/promise (from `app_model.trust_boundaries`), then for EACH pipeline that carries
  lower-tier / semi-trusted content into a privileged location — the public web root, the DI container/autoloader,
  a template engine, a deserializer, an admin-route dispatcher — check the promise is actually ENFORCED on that
  path. The gap between a stated guarantee and its absent enforcement is the finding (there is no string flowing to
  `eval` — a scanner cannot know the tier exists); a recurring instance is the confused deputy: semi-trusted
  extension content supplies a URL / route / target that a privileged executor dispatches under the trusted
  principal's auth.
- **Crypto misuse** — ECB, static/reused IV/nonce, hardcoded/predictable key, unauthenticated encryption,
  homemade MAC, `==` token compare (timing), weak hash for passwords/signatures. (JWT crypto → `jwt`.)
- **Unsafe deserialization** — attacker bytes into a native deserializer / unsafe loader reachable from an entry
  point → `deserialization` to prove; here, trace reachability + gadget availability.
- **SSRF / path traversal / injection** — a user-controlled URL/host the server fetches; a user path into a
  file read/include/write; user data into a command/query/template interpreter — all traced inter-procedurally.
- **Race conditions** — a check-then-act / limit / single-use action with no lock/transaction/idempotency key
  where concurrent requests break the invariant.
- **Mass assignment** — a bind/merge of request body straight into a model/record with no allow-list, letting a
  client set fields it shouldn't (role, owner, price, flags). → confirm reachable sink + unguarded field set.

## 3a. Business-logic & concurrency invariants (the "break an intended invariant" pass) → `state-op` surface
Sections 2–3 are sink-driven: they start from a value flowing to a dangerous sink. The two sharpest logic bugs
have NO sink and NO pattern — an unauthenticated redemption-limit check with no lock, a price re-trusted from the
client — so grep/taint are blind to them. This pass is NOT lead-driven: you ENUMERATE the app's state-changing
operations and, for each, the invariant it must hold, then try to break it. Record each as a `state_ops` row in
`app_model.json` so it becomes an enumerated, gated `state-op` surface element (one ledger row to close), not a
lucky find.
- **Enumerate the state-changing operations.** Walk the entry points + privileged/data-store writes and list
  every operation that MUTATES shared or valuable state: redeem / apply-coupon or voucher, checkout / pay /
  refund, transfer / withdraw / top-up, place or cancel order, book / reserve / consume stock, register /
  change-email, change-role / grant, vote / rate, increment a counter or quota, consume a one-time token
  (reset / invite / OTP), finalize a workflow step. Each gets a `state_ops` row `{op, invariant, file, line,
  concurrency_control}`.
- **Name the invariant each MUST hold.** Pick from (at least): **single-use** (a token/coupon redeems once);
  **redemption / usage limit** (≤ N uses per user/order/global); **quota** (≤ the plan/tier allowance); **stock**
  (never oversell below 0); **price-integrity** (server-side price, total = Σ line items, no negative / rounding
  gain); **ownership** (the actor owns the object it mutates); **idempotency** (a replay / double-submit does not
  double-apply); **monotonic counter** (a sequence/balance only moves the intended direction, never negative).
- **Try to break it — three recurring ways:**
  1. **Check-then-act without a lock / atomic conditional update / unique constraint → TOCTOU / race.** The code
     reads the current state (remaining uses, balance, stock), decides it is OK, then writes — with the read and
     the write in separate statements/transactions and no row lock (`SELECT … FOR UPDATE`), no atomic
     conditional update (`UPDATE … WHERE remaining > 0`), no unique constraint, no idempotency key. Concurrent
     requests each pass the check before any writes land, so the invariant breaks (coupon redeemed N times, limit
     exceeded, balance goes negative). The absence of the lock/atomic-update/constraint on the write path IS the
     finding — confirm the window by reading the two code points, and demonstrate with the `race-condition` skill
     (concurrent requests, before/after state, serial baseline does NOT reproduce). An UNAUTHENTICATED such
     operation is worse — it needs no account to hammer.
     **A lock existing is NOT a refutation — scope it to the concurrency domain.** Verify the lock / mutex /
     unique-check's SCOPE actually covers the domain the requests span: a per-process or per-host primitive
     (filesystem flock, in-process mutex, single-node semaphore, local-memory rate-limiter / idempotency cache)
     serializes workers on ONE host but NOT across a horizontally-scaled cluster — check the lock BACKEND and its
     DEFAULT config (an unshared default reopens the race on every multi-node deploy). Only `ruled-out` if the
     control's scope ⊇ the concurrency domain under the realistic deployment; otherwise `confirmed`
     (deployment-conditional), citing the backend/default.
     **Check the DB-level backstop AND the migration history.** For a uniqueness / no-oversell / referential
     invariant the decisive control is often not the write path you are reading but the schema: a UNIQUE index,
     CHECK, FK, or `SELECT … FOR UPDATE`. An app-level SELECT-then-INSERT that looks like a guard is unprotected if
     no live DB constraint backstops it — and, critically, a constraint a migration once ADDED then later DROPPED
     (never re-added) leaves a check that reads as present in current code but is no longer enforced by the DB.
     Confirm the constraint still exists in the LATEST migration before clearing it.
  2. **Double-spend / replay.** The same token / nonce / request can be submitted twice because it is not marked
     consumed atomically with its effect (or not marked at all) — reset tokens, gift-card codes, idempotency-less
     payment capture, one-time invites.
  3. **Client-trusted value not re-derived server-side.** Price, total, discount %, quantity sign, user_id,
     role, tier, `is_admin`, currency — taken from the request and used in the decision instead of being looked
     up / recomputed from server state. Negative quantity, zero/negative price, a discount re-applied, a tier the
     client named — each breaks the invariant with no "injection" anywhere.
  4. **Lax setter + strict finalizer (staged-state eligibility).** A value is staged into session / context /
     cart / draft state by a cheap, legitimate endpoint (switch-context, set-payment/shipping-method, save-draft,
     add-to-cart), then CONSUMED by a later state-changing finalizer (place-order, capture, submit, publish). The
     permissive setter is almost never the bug — it is often deliberately lax (it may only check the entity
     EXISTS, not that it is *eligible*). The bug exists only if the finalizer TRUSTS the staged value instead of
     RE-VALIDATING eligibility at use (active? allowed in this channel/tenant? availability rule satisfied? still
     owned? still in a legal state?). So do NOT flag the lax setter — trace to the finalizer and settle the fixed
     four-link chain: **enforcement point (where a failed check actually blocks the write) ← the blocking severity
     of the error/exception it raises ← the validator/guard that raises it ← is that validator actually WIRED into
     the finalizer's calculate/process path.** `confirmed` only if a link is missing (the finalizer re-reads the
     staged value with no re-validation, or the validator exists but is never invoked on this path); `ruled-out`
     if the finalizer re-derives / re-checks and blocks — cite the enforcement line + the blocking severity. This
     is the move that separates a real eligibility bypass from a value that is harmlessly re-validated at use, and
     it stops the lax setter from being written up as a false-positive finding.
- **Close it** like any element: `confirmed` (the invariant is breakable — cite the check line + the write line +
  the missing control) / `ruled-out` (a lock / atomic update / unique constraint / server-side re-derivation
  holds it — AND, for a lock, its SCOPE covers the concurrency domain; for a DB constraint, it still exists in the
  latest migration — cite it) / `open-proof-gap`. Then `surface.py --mark <state-op id> --status tested …`. A state-op
  left `discovered` is a RECALL GAP — an invariant you never reasoned about.

## 3b. Authorization matrix (two-identity + role-matrix reasoning) → `authz-route` surface
Missing authorization is an ABSENCE — there is no annotation to grep for, and a central ACL backstop can hide a
route that bypasses it. So build the matrix explicitly and enumerate it: every route/handler × the privilege it
SHOULD require. Record each cell as an `authz_routes` row in `app_model.json` so it becomes a gated `authz-route`
surface element — the matrix is now a work-list you must close, not a hope that a lead happened to cover the
unguarded route.
- **Enumerate every route/handler × its required privilege.** For each entry point, write the cell
  `{method, route, required_privilege, authz, file, line}`: who is SUPPOSED to be able to call it (public /
  authenticated-any / owner / role:X / admin), and WHERE the check that enforces that actually is (middleware /
  decorator / attribute / per-handler / ORM or data-access-layer scope / **none**). Include framework/default-based ACL:
  routes a framework guards by convention or by a default-deny list, and — critically — the routes that OPT OUT
  of it or were never added to it.
- **Flag the three absences that matter:**
  1. **A state-changing or sensitive route with NO authz** (missing BFLA / function-level check) — a privileged
     op reachable by a lower role (or unauthenticated) because the guard is absent, on the wrong route, or
     opted-out. Cross-check `auth_model.guard_sites` and the framework's default ACL against each cell: a
     sensitive cell whose `authz` resolves to nothing is the finding.
  2. **A route that BYPASSES the central authz backstop.** Many frameworks enforce authorization at a choke
     point — a data-access-layer write/read ACL, a policy middleware, a permission-checked service facade. A
     handler that reaches the same effect by a DIFFERENT path — calling the underlying service/repository
     directly, enqueuing a job, or issuing raw SQL — SKIPS that backstop and its ACL. Enumerate, for each
     sensitive op, whether the handler goes THROUGH the choke point or AROUND it; an around-path with no local
     guard is the finding (this is exactly the missing-ACL BFLA grep/taint can't see — the backstop makes the
     code "look" protected).
  3. **An operation that MUTATES the authz model must not let the actor exceed their own authority.** Beyond "can
     role A call route B", the sharper class is the endpoint that EDITS authorization itself — set-privileges,
     grant-role, add-to-group, change-tier/plan. Each must verify the resulting grant is a SUBSET of the actor's
     own authority (and that the privilege/role field is not client-writable); otherwise the holder of a narrow
     "manage roles" privilege rewrites their own privilege set to the full catalogue = full admin — vertical
     privesc with NO missing route guard (the route IS gated; the DATA written through it redefines the gate).
     Enumerate every privilege / role / membership / tier write and settle: is there a subset/monotonicity check,
     and is the field write-protected from client scope? Absence of the subset check is the finding.
- **Two-identity + role-matrix reasoning.** Judge each cell against ≥2 identities (e.g. a low-priv user and the
  resource owner / an admin): can identity A invoke a cell reserved for B? That difference, demonstrated, is the
  BFLA/privesc PoC (hand the dynamic proof to `bola-bfla` / `privesc`; object-level ownership to `idor`). Keep
  object-level (does A reach B's object) distinct from function-level (does A reach an admin FUNCTION at all).
- **Close it:** `confirmed` (cite the route + the absent/bypassed guard + the two-identity reasoning) /
  `ruled-out` (an effective guard covers the cell — cite its site) / `open-proof-gap`, then
  `surface.py --mark <authz-route id> --status tested …`. An `authz-route` left `discovered` is a RECALL GAP — a
  matrix cell you never checked.

## 3c. IaC static-misconfig lane (Terraform / CloudFormation / k8s & Helm manifests) → `iac-misconfig` surface
Infrastructure-as-Code is attacker-relevant source with NO runtime sink to taint — the "input" is the deployed
configuration and the "sink" is the cloud/cluster control plane. `source-audit` grepped the raw patterns (public
CIDRs, wildcard IAM, inline secrets); this pass REASONS about the resolved, effective config and about reachability,
then confirms or refutes each — a grep hit on `0.0.0.0/0` is a lead, not a finding (it may be a module default
overridden by a variable, or a deliberately-public CDN origin). Enumerate IaC resources as surface elements so a
skipped stack is a visible RECALL GAP, not a silent miss. Three high-yield classes:
- **Public exposure** — a resource reachable from the internet that should not be: a security-group / NSG / firewall
  rule with `0.0.0.0/0` (or `::/0`) to a sensitive port (DB, admin, SSH/RDP, an internal service), a storage
  bucket/container with a public-read(-write) ACL or `BlockPublicAcls=false`, a `publicly_accessible` DB, a k8s
  `Service type: LoadBalancer`/`nodePort`/`hostNetwork` exposing an internal workload. Trace the resource graph:
  resolve the EFFECTIVE value (literal vs `var.`/parameter/`locals`/module default) — a `0.0.0.0/0` gated behind a
  `var.allowed_cidrs` that the environment overrides is NOT the finding; a literal any-source to a DB port IS.
- **Over-broad IAM / RBAC** — a policy/role grant wider than the workload needs: `Action:"*"` / `Resource:"*"`, an
  `*FullAccess`/`AdministratorAccess` attach, `iam:PassRole`+a compute/deploy action, `sts:AssumeRole` with a lax
  trust (`Principal:"*"` or a foreign account), a k8s `ClusterRole` with `verbs:["*"]`/`resources:["*"]` bound by a
  `ClusterRoleBinding`, a pod spec with `privileged:true`/`allowPrivilegeEscalation:true`/`runAsUser:0`/`hostPID`/
  `hostPath:/`. Map the grant against the IAM/RBAC privesc tables (cloud/k8s refs): a grant that enables a
  privesc primitive is the finding; a scoped, intended grant is not.
- **Plaintext secrets** — a credential committed into the IaC: a literal `password`/`api_key`/`access_key`/
  `private_key`/`token` in a `.tf`/CFN, a k8s `Secret` with an inline `stringData:`/base64 `data:` value baked into
  the manifest, creds in a Terraform `user_data`/`metadata_startup_script` bootstrap. The value → `secrets`
  (validate live, redact to a fingerprint); a secret pulled from a variable / Vault / SSM / Key Vault data source
  is NOT plaintext — read the reference to be sure.
- **Confirm/refute + route.** Read the effective config (resolve variables/modules), decide `confirmed` (the
  effective value is the misconfig — cite the `file:line` + the resolved value + the blast radius) / `ruled-out`
  (a variable/guard/condition neutralizes it — cite it) / `open-proof-gap`. The DYNAMIC confirmation belongs to the
  owning executor: public-exposure + over-broad IAM + encryption-off → `cloud` (prove against the live account);
  k8s/RBAC/pod-security → `k8s-attacks`/`container-escape`; a secret value → `secrets`. Record each IaC resource as
  an `iac-misconfig` surface row and close it like any element (`surface.py --mark … --status tested`); an
  unexamined stack left `discovered` is a RECALL GAP.
- **White-box ↔ live cross-check:** when the same account is also tested live, an IaC `confirmed` is corroborated by
  (or supersedes) the `cloud`/`k8s-attacks` finding — de-dupe on the resource identity, and prefer the traced IaC
  `file:line` as the ROOT-CAUSE citation on the merged finding (it names the exact line to fix).

## 3d. Validation/execution desync — the "validated on A, executed on B" invariant
A multiplex / batch / indirection layer that runs a request through TWO lookups — one to VALIDATE (authz /
schema / rate / route-match) and one to EXECUTE — is broken when the two can resolve to DIFFERENT targets. The
attacker shapes the request so the VALIDATE step keys on a benign/authorized target while the EXECUTE step keys
on a different, privileged one. There is NO dangerous sink here — the bug is a broken INVARIANT
(`validate-target == execute-target`), so taint-to-sink never surfaces it. You find it by tracing the KEYING
(derived) value through BOTH paths and locating the branch where they diverge. This is the app-layer analog of
HTTP request-smuggling (which is transport-layer, owned by `request-smuggling`) — here the desync is inside one
application's own request handling.

Worked example (WordPress REST `/batch/v1`, the GPT-found pre-auth chain): each sub-request is validated against
its matched endpoint, but on the `is_wp_error` `continue` branch the matched-handler variable (`$matches`) is
NOT reset — so the NEXT sub-request is executed against the PREVIOUS request's handler → a request validated as
endpoint A is executed as endpoint B, a pre-auth reach to a privileged handler. The stale key on an error branch
IS the invariant break.

High-yield seams to hunt — enumerate EACH into `app_model.multiplex_seams` (`{seam, validate_key, execute_key,
file, line}`), so `surface.py --plan` writes one **`multiplex-seam`** ledger row per seam and a batch/middleware
seam can never silently go unexamined:
- **Batch / multiplex endpoints** — REST batch (`/batch`, `/$batch`, bulk ops), GraphQL batched operations +
  aliases, JSON-RPC batch arrays, gRPC-Web / JSON-transcoding multiplexing. In the loop that validates each item
  then dispatches it: is the dispatch key RE-DERIVED per item, or can a STALE key from the previous iteration
  (an error / `continue` / early-return / retry branch that doesn't reset the match) carry into the next?
- **Middleware vs handler route-match divergence** — the auth middleware matches the path one way (normalization,
  trailing slash, case, `%2e`/`%2f` decoding, a path-param regex) while the framework router/handler matches it
  ANOTHER way → middleware authorizes path A, the app dispatches path B (the Next.js / Express interceptor,
  Spring `HandlerInterceptor`-vs-`@RequestMapping`, API-gateway-vs-service class; CVE-2025-29927-shaped). Compare
  the middleware matcher against the handler router's matcher for the SAME input and find where they disagree.
- **Parse / re-parse desync inside one app** — a value parsed once for the authz decision and re-parsed
  differently for the action (two JSON/XML/multipart parsers, a header read twice, a param taken first-vs-last,
  an id canonicalized for the check but not for the use — TOCTOU on the identifier, not the file).
- **Idempotency / cache-key vs execution-key** — a request whose cache or idempotency key is derived from one
  field while execution uses another (overlaps object-cache poisoning: the response validated+cached for A is
  applied for B).

Detection method (reasoning, not grep):
1. Find the multiplex / indirection seam (the loop / dispatcher / middleware) among the entry points.
2. Name the KEYING value the VALIDATE step uses and the one the EXECUTE step uses — explicitly, as two things.
3. Trace both through EVERY branch, especially error / `continue` / early-return / retry / re-entry branches where
   one is updated and the other is not (the `$matches`-not-reset archetype) — that divergent branch is the bug.
4. Confirm the divergence reaches a target the validate step would have rejected; state the precondition that
   makes `validate ≠ execute` as a testable claim.

Confirm/refute + route: a confirmed desync is OWNED here as the root-cause invariant break (cite the two
`file:line` keying sites + the divergent branch). The downstream reach it unlocks (a pre-auth injection, a
privileged handler, an authz bypass) is a SEPARATE confirmed leg routed to its owning class and composed in
`chains.jsonl` — exactly the WP `/batch` desync → pre-auth `author__not_in` UNION SQLi chain. A single-parser,
key-re-derived-every-iteration path with no reachable divergence is `ruled-out` (cite why the keys cannot drift).
Expect no sink — the evidence is the invariant trace, not a source→sink path. Close each `multiplex-seam` row
(`surface.py --mark … --status tested`); a seam left `discovered` is a RECALL GAP — a seam you never reasoned about.

## 3e. Application object/request-cache poisoning — poison an INTERNAL cache a privileged reader trusts
`cache-poisoning` (the executor) owns the HTTP/edge SHARED cache (Varnish/CDN/reverse-proxy). This is its
in-application cousin, with NO HTTP cache involved: the app's OWN object/request cache — a per-request object
cache, an in-process/shared memoization, an ORM identity map, a request-scoped registry/singleton. The invariant:
a value placed in that cache under one trust context must not be read back and TRUSTED by a privileged code path
that skips re-fetch / re-authorization. Grep sees `cache_get` / `cache_set`; it cannot see that the SETTER is
attacker-reachable and the GETTER is privileged.

Worked example (the same WP chain): the pre-auth SELECT-only SQLi seeds attacker-shaped `WP_Post` rows into the
per-request object cache (`wp_cache_set` / `WP_Object_Cache`); a later privileged path reads the post FROM the
cache (not the DB) and trusts it → `customize_changeset` applies attacker settings AS admin. A read-only primitive
crosses into a privileged write because a cached object is trusted downstream.

High-yield seams — enumerate EACH trust-boundary-crossing internal cache into `app_model.cache_ops`
(`{cache, key, scope, file, line}`), so `surface.py --plan` writes one **`cache-rw`** ledger row per cache op:
- **per-request / in-process object caches & identity maps** — an ORM first-level cache, `wp_cache_*`, a
  memoization dict/singleton keyed by id. Can an attacker PRIME an entry — via a write primitive, an injection that
  inserts a row the cache then loads, or a key collision — that a privileged reader later consumes unre-validated?
- **trust-boundary-crossing cache keys** — a user/tenant-scoped value cached WITHOUT the user/tenant in the key →
  a later request in another context reads the primed entry (cross-context read/write).
- **lifetime** — a read-through entry that persists for the request/worker lifetime and is consumed by an
  admin/privileged path in the same lifecycle, or a module-level/singleton cache that outlives the request →
  cross-request poisoning.

Detection (reasoning): name the CACHE, its KEY, its SCOPE (request / process / cluster), the WRITE primitive that
can place an attacker-shaped entry, and the privileged READER that trusts the cached object instead of re-fetching
/ re-authorizing. The finding is: attacker-writable entry + trusting privileged reader, nothing re-validating
between. Confirm/refute + route: OWNS the internal-cache-poison invariant break (cite the setter site + the
trusting reader site + the absent re-validation); the write primitive (SQLi / mass-assign / injection) and the
privileged effect are SEPARATE confirmed legs routed to their classes and composed in `chains.jsonl`. De-dup vs
`cache-poisoning` (HTTP/edge shared cache) and vs the §3d idempotency/cache-key desync (there the KEY drifts; here
the VALUE is poisoned). `ruled-out` when the reader re-fetches/re-authorizes, or the key is trust-scoped. Close
each `cache-rw` row (`surface.py --mark`); an internal cache left `discovered` is a RECALL GAP.

## 3f. Dynamic dispatch / variable action-name — the attacker SELECTS the code path
When the NAME of what runs — a hook/action/event name, a callback, a method, a route/handler target, a
deserialized class/type tag — is ASSEMBLED from attacker-influenced state, the set of dispatchable targets must be
constrained to an allow-list. There is no injected string flowing to a fixed sink: the SINK ITSELF is selected by
data, so taint-to-sink is blind. An attacker who controls a component of the constructed name steers execution to
an unintended (privileged) handler.

Worked example (the WP chain's escalation step): the dynamic action `do_action("{$new_status}_{$post->post_type}")`
— by controlling `post_status` / `post_type` (via the §3e object-cache poison), the attacker fires an unintended
privileged action hook which (with a `parse_request` replay) reaches admin creation. The controlling values are
model fields the attacker can shape, and the hook name is built from them with no allow-list.

High-yield seams — enumerate EACH computed-name dispatch into `app_model.dispatch_sites`
(`{dispatch, name_source, file, line}`), so `surface.py --plan` writes one **`dispatch-site`** ledger row each:
- **variable hook / event / signal names** — `do_action("{$x}_{$y}")`, `emit(name)`, `dispatch(event)`, a
  lifecycle callback whose name includes a model field (status / type / role / state).
- **variable method / function dispatch** — `$obj->{$method}()`, `getattr(obj, name)()`, `call_user_func($cb)`,
  reflection / `__call`, where `name` / `$cb` draws on request or model data.
- **data-keyed handler/route maps & state machines** — a dispatch table `handlers[type]()`, a transition chosen by
  a client/model field, a polymorphic deserializer that picks the class from a type tag (that GADGET routes to
  `deserialization`).
- **data-built view/template/partial names** — the CODE-PATH selection concern is here; the template/file SINK
  itself routes to `ssti` / `path-traversal-lfi`.

Detection (reasoning): enumerate every dispatch whose TARGET NAME is computed, not literal; trace each name
component to its source (is any component attacker-influenceable — directly, or via a state the attacker can set or
poison?); enumerate the reachable target SET and find a privileged/unintended target in it. The finding is the
unconstrained dispatch reaching a target the caller's authz never contemplated. Confirm/refute + route: OWNS the
dispatch-steering invariant (cite the dispatch site + the name's attacker-reachable component + a privileged target
in the reachable set); the primitive that sets the controlling state and the effect at the unintended handler are
separate legs. `ruled-out` when the dispatchable set is allow-listed or every name component is server-fixed. Close
each `dispatch-site` row (`surface.py --mark`); a computed-name dispatch left `discovered` is a RECALL GAP.

## 3g. Privilege-gadget chains — escalate an UNDER-POWERED primitive via the app's own privileged ops
The reasoning that turns §3d/§3e/§3f legs into a full compromise. A primitive that looks low-impact alone — a
SELECT-only (read) SQLi, a single arbitrary-row write, an object-cache poison, one setting write, a scoped file
write — becomes privilege escalation when you find the application's own GADGET: a legitimate privileged operation
that TRUSTS state the primitive can shape, reached WITHOUT the textbook escalation (no hash cracking, no
write-SQLi, no RCE sink). The recall gap this closes is rating a read-only / limited primitive "low severity" and
stopping, instead of hunting the gadget.

Worked example (the full WP chain): a pre-auth SELECT-only UNION SQLi (can only READ) is escalated to admin WITHOUT
cracking any hash — the read/poison drives `customize_changeset` (a legitimate op) to apply settings as admin, then
creates an admin user, then a plugin-ZIP upload yields RCE. Every leg is a legitimate app operation; the attacker
supplied no payload to a sink — they chained gadgets.

High-yield gadgets to hunt (from `app_model.privileged_ops` — the app's OWN privileged operations):
- **settings/option/config writers with elevated effective privilege** — changeset/customizer/config-apply,
  feature flags, "import settings": can the primitive shape WHAT they write?
- **user/role provisioning reachable once state is shaped** — auto-create / promote-on-condition, invite
  acceptance, first-run admin.
- **content → code paths** — an option that names a template, a plugin/theme/extension install-or-activate, a
  registrable scheduled task / cron callback, a pointable webhook.
- **"trust the DB/cache" readers** (ties to §3e) — a privileged op that reads its authorization decision from a
  row/option the primitive can write or poison.

Detection (reasoning): for each CONFIRMED weak primitive, enumerate the privileged ops whose INPUT or
AUTHORIZATION STATE that primitive can reach, and ask "does any legitimate privileged op TRUST this?" — build the
chain leg by leg, each leg itself a confirmed finding (§4 discipline; no padded/assumed leg). Confirm/refute +
route: the composition is emitted in `chains.jsonl` and SEEDS `attack-chain-discovery`; the step-by-step
exploitation TRADECRAFT (SELECT-only→admin without cracking, admin→RCE via plugin upload) is a `wordpress` /
`attack-chain-discovery` playbook, not re-derived here — `code-audit`'s job is to SEE the gadget exists and prove
the invariant each leg breaks. A primitive with no reachable trusting gadget is honestly rated at its own
(limited) severity — but only AFTER the gadget hunt, recorded.

(Surface: §3g gets NO new surface kind — it is COMPOSITION over already-enumerated surface. The candidate gadgets
are the `privileged_ops` rows (the `priv-op …` **`source-lead`** elements §1b already enumerates), and the
composition is gated by `chains.jsonl` + `attack-chain-discovery`. So the gadget hunt is driven off the existing
priv-op source-leads, not a new work-list.)

## 3h. Dependency / vendored-source descent — audit the library source, not just the version
`code-audit` hands dependency VERSIONS to `cve-intelligence` — necessary but not sufficient. A reachable dangerous
sink can live in third-party code no CVE covers (a dep 0-day, or a known-unsafe library API the app calls
unsafely), and a manifest version can LIE about the in-tree copy. When dependency SOURCE is present in-tree —
vendored, `node_modules`, `vendor/`, a git submodule, a bundled SDK — DESCEND into it for sink reachability from
the app's call sites; do not stop at the lockfile.

High-yield:
- **app → library sink** — the app passes attacker data to a library function that reaches a sink the library does
  not sanitize; continue the inter-procedural taint INTO the library to that sink (cite the library's `file:line`).
- **safe library used unsafely** — the app calls a dangerous library API (a deserializer, a template compiler, a
  command/`exec` wrapper the library exposes) in an unsafe way; the CVE DB will not flag "used a safe library unsafely".
- **manifest-vs-tree drift** — a dependency "looks patched" by declared version but the vendored/submodule copy is
  at an older revision (or locally modified); READ the vendored file, do not trust the version string.
- **transitive** — app → dep A → dep B (vendored) → sink.

Detection: treat the exported library functions the app calls as additional taint hops and continue tracing INTO
the dependency source; enumerate the app's call sites into each high-risk dep. Confirm/refute + route: a reachable
sink in vendored source is a `code-audit` finding with the traced path crossing into the library (cited at the
library `file:line`); a clean version-match alone does NOT refute a reachable-sink claim. Dependency VERSIONS still
go to `cve-intelligence`; a live secret to `secrets`. Version-match AND source-descent — not either/or.

(Surface: §3h gets NO new surface kind — record each in-tree high-risk dependency file (the vendored module you
descend into) as a **`high-risk-file`** element via `app_model.high_risk_files`, so it is enumerated and closed
like any other high-risk file; the app's call site into it is already an `entry-point`/`source-lead`. No new
work-list type — the existing high-risk-file surface carries it.)

## 4. Chaining confirmed weaknesses → `chains.jsonl`
Compose CONFIRMED findings (not candidates) into higher-impact kill-chains, **each leg a confirmed finding**:
- IDOR (read another user's record) + mass-assignment (set `role`) → account takeover / privesc.
- SSRF (server fetches attacker URL) + cloud metadata reachability → credential theft.
- Path traversal (write) + a code/exec path over the written file → RCE.
- Auth-bypass + a privileged op with no second check → full compromise.
Each `chains.jsonl` record: `{id, name, impact, legs:[{finding_id, role_in_chain}], precondition_notes}`. Every
`finding_id` MUST resolve to a confirmed entry in `findings.json`. A chain with any unconfirmed/assumed leg is
DROPPED (it may be seeded to `attack-chain-discovery` only as a candidate, never emitted as a finding here).
These confirmed chains SEED `attack-chain-discovery`, which composes cross-skill accepted findings post-review.

## 5. Evidence + confidence discipline (what the reviewer enforces)
- A finding = **(a)** a traced reachable path at `file:line` across the call chain + **(b)** a PoC/exploit sketch
  (or executed PoC / fuzz crash). Both halves, every time.
- Static-only path ⇒ `confidence: probable` + a stated runtime-guard uncertainty; `confirmed` needs dynamic proof.
- A `ruled-out` that rests on a framework defense cites a `_contract/guard-catalog.md` id (`G-NN`), shows the guard
  is in-path for this value + context, and rules out its escape-hatch — a shallow "a guard exists" is not a
  refutation.
- Precondition-blocked exploitation ⇒ demonstrated `severity` + `potential_severity`, confidence honest.
- Negative control where feasible: a benign variant of the request is handled correctly while the malicious one
  isn't — the difference is attributable to the bug, not noise.
- Evidence files go under `poc/<id>/` (e.g. `trace.md` with the annotated path, `poc.md`/`poc.*` the sketch or
  driver, dynamic output). Cite them in the finding's `evidence[]`.
