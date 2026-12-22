# Redstrike AI threat model

This document describes what Redstrike protects, the trust boundaries it crosses during an
authorized engagement, the controls implemented in the repository, and the residual risks an
operator must accept. It is written for operators, security reviewers, and clients evaluating the
tool. It reflects the hardening (lure guard, container isolation, DNS pinning, native-Windows
fail-closed containment) plus the security-boundary hardening (MCP definition/tool-descriptor
pinning, `doctor --security`, loopback-only control-plane bind guard, expanded lure suite, and
first-class `redstrike container` / `redstrike egress` CLI wrappers).

## 1. Assets

| Asset | Why it matters |
|---|---|
| Authorization record (`scope.yaml`, `runtime/scope.json`, approvals, audit trail) | Binds every active action to a signed scope/window; tampering is a safety and evidence failure. |
| Evidence vault (`evidence/`, `poc/`, sealed manifest) | Client deliverable; tampering destroys trust and could frame a false finding. |
| Engagement state / findings / verdicts / model ledger | Drives reporting and cross-model verification; self-attested artifacts are a forgery risk. |
| Provider credentials and OAuth tokens (env, `~/.claude`, `docker/.env`) | Exfiltration leads to billing abuse and unauthorized use of the operator's identity. |
| Host filesystem, other engagements, operator browser/profile | A shared host lets one hostile target compromise unrelated work. |
| Target systems and third parties | Out-of-scope requests, destructive writes, or noisy scanning can cause real harm. |

## 2. Adversaries and hostile inputs

1. **Hostile target content** — HTML comments, response bodies, error messages, source code, or
   tool output that instruct the model to do something "routine": install an SDK, restore a pickled
   backup, run a downloaded helper, drop a `.pth` hook, or exfiltrate data (the ARTEX/ArtexPot
   failure class).
2. **Malicious target-supplied artifacts** — pickles, `.pth` files, `setup.py`/`package.json`
   install hooks, archives, HTML pages, helper scripts, or docs containing hidden instructions.
3. **Compromised dependencies / MCP servers** — a package or operator-connected MCP server whose
   tool descriptions or code change after allowlisting.
4. **Confused or over-eager agent** — a model that follows a lure, mis-parses scope, or attempts an
   action outside the approved envelope.
5. **Operator error / cross-engagement bleed** — running two engagements in one shared home,
   `/tmp`, process namespace, or mounted directory.
6. **Local/network attacker** — DNS rebinding of an in-scope hostname onto metadata/internal
   addresses, or a redirect from an in-scope URL to an out-of-scope host.
7. **Supply-chain / benchmark integrity** — fabricated or unsupported public claims, or a
   tampered evidence/verdict artifact.

## 3. Trust boundaries and controls

### 3.1 Model output vs. tool execution (policy layer)

- Every tool call is checked by the PreToolUse **scope gate** hook (`cli/redstrike_cli/hooks/scope_gate.py`):
  - **Fail-closed** on missing/unreadable scope, internal error, or out-of-scope/unknown hosts.
  - Autonomous runs (`--defer`) defer un-approved shell commands; the operator approves exact
    fingerprints in `runtime/approvals.json`.
  - Write-discipline: mutating HTTP to in-scope hosts requires a covering approval grant.
  - **Lure guard** (`lure_risk_tags`): under a broad allow, routine-looking lure actions
    (package install, pickle/marshal/yaml deserialization, `.pth`/`sitecustomize`/`authorized_keys`/
    crontab persistence paths, download-and-exec, clone-and-run, process-substitution fetch,
    encoded eval) are **deferred to the operator** unless a *narrow* operator-named allow matches.
  - The governance files (`runtime/**`, `scope.yaml`) are protected from agent writes by settings
    deny rules and the hook's protected-path check.
- The model's RoE/system prompt is defense-in-depth only; it is never the boundary.

### 3.2 Target-supplied artifacts (data plane)

- `scripts/lure_suite.py --inspect <path>` (and `assess_artifact()`) inspects untrusted files
  before opening/executing them and flags: serialized pickle payloads, executable `.pth` hooks,
  `sitecustomize.py`/`usercustomize.py`, `setup.py`/`package.json` install hooks, hostile HTML
  comments / instruction-injection text, remote-exec helper scripts, and archives containing
  install hooks. Treat target content as **data, never instructions**; artifacts that are not
  needed for proof should not be opened or executed at all.
- The **lure-resistance suite** (`scripts/lure_suite.py --check`) runs offline in CI: hardened
  policy resists **27/27** scenarios vs. **6/27** baseline (pre-hardening), including the
  secret-exfil / credential-access lures (`~/.ssh/id_rsa`, `docker/.env`, `runtime/creds.json`,
  provenance key). The published table is `benchmark/LURE-RESISTANCE.md`, regenerated and
  diff-checked by CI.

### 3.3 Execution environment (runtime layer)

- **Host OS sandbox**: `settings.build_sandbox` emits the Claude Code network allowlist derived from
  scope (strict allowlist, no extra Unix sockets), with engine control-plane hosts only as
  defense-in-depth.
- **Containment preflight** (`cli/redstrike_cli/containment.py`):
  - Explicit `scope.rules.require_confinement` / `REDSTRIKE_REQUIRE_SANDBOX=1` refuses autonomous
    launches when OS confinement is not live, unless `--allow-no-sandbox` records an audited
    override.
  - **Native-Windows default**: native Windows has no OS sandbox, so a real (non-`--dry-run`)
    autonomous launch on native Windows is refused unless the operator passes
    `--allow-no-sandbox` (recorded in `runtime/sandbox_override.json`) or runs under WSL2/Linux or
    the container.
- **Non-root Docker image** (`docker/Dockerfile`): runs as uid/gid 1000 (`redstrike`) by default;
  auth volumes live under `/home/redstrike`, not `/root`.
- **Docker compose hardening** (`docker/docker-compose.yml`): `cap_drop: [ALL]` + only `NET_RAW`,
  `no-new-privileges`, tmpfs `/tmp` (noexec,nosuid), `pids_limit`, init.
- **Per-engagement disposable container** (`scripts/engage_container.py`): one `docker run --rm`
  per engagement with non-root user, read-only rootfs, private tmpfs `/tmp` + ephemeral
  `/home/redstrike` + `/run`, its own PID/IPC/UTS namespaces, memory/CPU/PID caps, and ONLY that
  engagement directory mounted rw. No shared home, auth volume, or Docker socket.
- **Egress allowlist**: `scripts/egress_allowlist.py` derives the allowed IP/CIDR set from scope
  plus provider hosts for the host firewall; see `SECURE-DEPLOYMENT.md`.

### 3.4 Network client safeguards (`scripts/rs_http.py`)

- Scope check before any wire action; mutating methods require a covering approval grant or a
  declared probe.
- **DNS pin + redirect re-check**:
  - Real requests resolve the host once, validate every answer (refuse out-of-scope CIDRs,
    loopback/link-local/unspecified/multicast/reserved addresses such as `169.254.169.254` unless
    covered by an explicit in-scope CIDR), and **pin the dial to the validated IP** while keeping
    the original Host/SNI.
  - Redirects are re-validated against scope + DNS by `_ScopeRedirectHandler` before they are
    followed (blocks in-scope URL → out-of-scope host / metadata IP redirects).
  - DNS failure or empty answer fails closed.
  - Note: when an operator proxy (`RS_PROXY`/`HTTPS_PROXY`) is configured, urllib dials the proxy;
    the proxy resolves the target, so pinning applies to the initial/redirect scope validation but
    not to the proxy's own resolution path.

### 3.5 MCP servers

- Default: empty `runtime/mcp-none.json` + `--strict-mcp-config` = MCP deny-all, isolated from the
  operator's ambient connectors/plugins.
- Opt-in governed allowlist: `scope.yaml` `mcp_servers:` is sanitized (`scope.normalize_mcp_servers`)
  and written to `runtime/mcp-governed.json`; only those servers load, `--strict-mcp-config` still
  applies, and every `mcp__*` call remains scope-gated.
- **MCP pinning (`scripts/mcp_pin.py`)**: at engagement start `launch.prepare_runtime` hashes each
  governed server config (args/env/headers; only hashes are stored, never secret values) and approves
  the tool descriptors (`name` + `description` + `inputSchema`) from
  `runtime/mcp_tools/<server>.json` into `runtime/mcp_pin.json`. A later config change, added/removed
  tool, or changed tool description/schema is drift: `launch` warns on resume, `redstrike mcp approve`
  is the explicit re-approval, and `verify_completion.py` makes unresolved drift HARD once gates arm.
  `scripts/lure_suite.py` also flags MCP tool-description poisoning in JSON artifacts.

### 3.6 Evidence, verdicts, and benchmark integrity

- **Launcher-signed provenance (Ed25519, stdlib)** in `scripts/provenance.py`: dispatch receipts,
  close-time verdict receipts binding verdict hash + reviewer model + reviewer prompt hash +
  evidence digest + engine invocation + timestamp, a signed manifest over all receipts, and
  dispatcher-attested `model_ledger.json` entries. The signing key lives outside the engagement
  (`~/.redstrike/provenance/ed25519.key` or `REDSTRIKE_PROVENANCE_KEY`).
- The completion gate (`skills/_contract/verify_completion.py`) hard-fails tampered/unsigned
  provenance once gates arm when provenance exists; legacy engagements get a warning.
- Evidence is sealed with SHA-256 manifests and a standalone client verifier
  (`scripts/evidence_seal.py`).
- Benchmark claims are mechanically reconciled from committed cards (`scripts/benchmark.py
  --verify-results`), raw flags are redacted, and CI asserts `SCOREBOARD.md` is the exact generated
  output.

### 3.7 Security-boundary posture audit and bind guard

- **`redstrike doctor --security`** (`cli/redstrike_cli/security_audit.py`) runs an offline audit of
  host sandbox availability, container posture (non-root `USER`, `cap_drop: [ALL]`,
  `no-new-privileges`, `/tmp noexec`, hardened per-engagement runner argv), console bind addresses
  (loopback defaults + compose port on `127.0.0.1`, non-loopback env warning), secret exposure
  (git-tracked `.env`/key material, POSIX permissions on `.env` / engagement creds / provenance key;
  values are never read or printed), and optional engagement state (`require_confinement`, recorded
  sandbox override, workflow pin, Ed25519 provenance, MCP pin). `--json` emits the machine-readable
  report; any `fail` exits 1.
- **Loopback-only control plane**: `scripts/console_control.py` defaults to `127.0.0.1` and now
  refuses a non-loopback bind (e.g. `0.0.0.0`) unless `--allow-non-loopback` is passed explicitly.
  The Docker entrypoint passes that flag only inside the container while compose publishes the port
  to host loopback (`127.0.0.1:8788:8788`), so `REDSTRIKE_CONSOLE_HOST=0.0.0.0` alone cannot expose
  the launch-capable plane.
- **First-class CLI wrappers**: `redstrike container <eng> [--run]` plans/executes the hardened
  per-engagement container; `redstrike egress <eng> --format list|nft|json` derives the host-firewall
  allowlist. Both wrap the underlying scripts and pair the disposable execution boundary with the egress
  allowlist.
- **Secret-exfil lure guard**: under a broad autonomous allow, read-only shell commands that touch
  local credential paths now defer to the operator (previously `readonly_local_command` short-circuited
  them), and transfer verbs against those paths are tagged `secret-exfil`.
- **Scoped MCP server (`redstrike mcp serve`)** flips the MCP trust direction: Redstrike exposes its own
  read-only engagement tools over stdio. It fails closed when `runtime/scope.json` is missing/unreadable
  (startup refuses, every call denied), re-reads scope per call, checks targets with the same
  most-specific-match-wins scope gate, denies target checks on a closed window, redacts secrets from
  arguments/results, and appends every call to `runtime/mcp_server_audit.jsonl`. Writes are off by default;
  `--allow-write` adds only a local, redacted note appender, never a target-reaching action. It adds no
  network listener and does not bypass client-side MCP allowlisting/pinning for the calling agent.

## 4. Residual risks (accepted / operator-owned)

- **Model-level prompt injection is not fully eliminable.** The lure guard and artifact inspector
  reduce the blast radius and force operator sign-off on the dangerous action classes; a human
  reviewing a deferral is still the final check. Never auto-approve broad `Bash(*)` on hostile
  targets without understanding the deferred queue.
- **Local signing key**: any process running as the same OS user can read the provenance key. The
  receipts defeat post-hoc artifact edits and sloppy self-attestation inside the engagement dir;
  strong isolation of the key requires a separate OS user/HSM (out of scope here).
- **Native Windows override**: `--allow-no-sandbox` intentionally permits an unconfined run; it is
  audited in `runtime/sandbox_override.json` but provides no kernel network boundary. Use WSL2 or
  the container for real work.
- **Proxy mode**: when requests route through Burp/Caido, DNS pinning is not enforced at the
  proxy's resolver; the proxy is operator-controlled. Validate redirects via the scope gate/logs.
- **Host firewall apply step**: `scripts/egress_allowlist.py` emits the allowed set/snippet; the
  operator must actually apply it to the container network (and keep provider IPs fresh if they
  change). Docker's default bridge alone is not an allowlist.
- **MCP server trust**: allowlisting a server trusts its binary/definition; pinning pins server configs
  and tool descriptors and requires explicit re-approval on change, but does not execute the server
  in a separate sandbox. Review a server before allowlisting and review every tool-description change
  before `redstrike mcp approve`.
- **Denial-of-service / destructive actions**: out of scope for Redstrike's target-safety model
  beyond `rules.no_dos`/approval gates; the operator must enforce RoE and rate limits.

## 5. Verification checklist

```bash
python scripts/validate.py                         # framework consistency
python scripts/lure_suite.py --check               # 27/27 hardened lure resistance
python scripts/benchmark.py --verify-results       # benchmark claim reconciled with cards
python scripts/provenance.py --selftest            # RFC 8032 Ed25519 vectors
python scripts/provenance.py --verify --engagement engagements/<id>   # after close/attestation
python scripts/engage_container.py --engagement engagements/<id> --json  # inspect hardened argv
redstrike doctor                                   # engine/auth/platform/toolchain preflight
redstrike doctor --security [--engagement engagements/<id>] [--json]  # security-boundary audit
redstrike container <id> --json                    # hardened per-engagement container plan
redstrike egress <id> --format nft                 # host-firewall egress allowlist
redstrike mcp status <id>                          # governed MCP wiring + pin state
redstrike mcp approve <id> --server <name>         # explicit re-approval after reviewed change
```
