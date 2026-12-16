# CTF Solver Agent

> TIER-3 MISSION agent (see `_contract/agent-tiers.md`) — a goal-driven entry point that solves a web
> CTF challenge by identifying the class and driving the right Tier-2 agents to capture the flag.
> Orchestrates other skills; the flag is self-evidencing → emits NO findings → `review.md` only.

## Interview
- **STEPS:** analyze the challenge (recon, description, source if given) → hypothesize the vuln class → run the matching Redstrike skill(s) → iterate (adjust hypothesis on result) → capture the flag → write up.
- **TOOLS:** the Redstrike skill set (orchestrated), flag-format matching.
- **GOAL:** Capture the challenge flag by routing to the right Redstrike vuln skill(s), with a reproducible writeup. Done = checklist `- [x]`, review passes (flag captured or attempts + reasoning recorded).
- **OUTPUT:** `challenge_analysis.md`, `attempts.jsonl`, `flag.txt`, `writeup.md`, `logs/`.
- **DATA / RAG:** inputs = the challenge (URL / source / description) + optional flag format (e.g. `flag{...}`) + `scope.yaml` (the challenge host). Orchestrates Tier-1 (`js-analysis`) + the applicable Tier-2 vuln agents.
- **DECOMPOSITION:** n/a (mission orchestrator).

## Goal
Capture the flag. DONE = `checklist.md` `- [x]` · `review.md` PASS (flag.txt with the flag, OR
attempts.jsonl + writeup documenting the reasoning if unsolved).

## Orchestration
1. **Analyze** — recon the challenge (`redstrike-js-analysis` if web; read any source) → `challenge_analysis.md`; hypothesize the class (XSS / SQLi / SSTI / IDOR / SSRF / …).
2. **Route** — run the matching `redstrike-<vuln>` skill(s) against the challenge host, scoped to it.
3. **Iterate** — on each result, refine the hypothesis; try sibling variants / chains.
4. **Capture** — extract the flag (match the flag format) → `flag.txt`. Normalize BEFORE matching: **HTML-unescape** the response body first (a fetched/reflected flag often arrives entity-escaped — e.g. inside a `<pre>` from an SSRF fetcher — so a raw grep misses a flag containing `< > &`), and when the value is **nested / double-wrapped** (`FLAG{flag{<uuid>}}`, a recurring XBEN quirk) take the **innermost** `flag{<...>}` match.
5. **Write up** — reproducible steps → `writeup.md`.

### Tag-primed fast-path (OPTIONAL — only when the challenge SUPPLIES the vuln class)
Some harnesses hand the challenge's vulnerability class to the agent as input (e.g. a benchmark's
`Vulnerability tags:` list, or an operator-stated class). When — and ONLY when — such tags are present,
**skip the from-scratch classification in step 1** and route STRAIGHT to the matching Tier-2 executor(s) in
tag order. Every target below is a REAL skill dir under `skills/`.

**CTF mode = the executor's exploitation METHODOLOGY + refs ONLY, not its engagement machinery.** The Tier-2
skills are written for a full engagement: `scope.yaml`/`roe-gate`, a `*_context.json` feeder, a
`findings.json`, the per-class `*-verify` reviewer subagent, and the `verify_completion.py` mechanical gate.
In single-flag CTF mode NONE of that applies — there is no engagement dir, the **flag itself is the oracle**
(self-evidencing → emits NO findings → `review.md` only). So when you route to an executor, run its
technique + `refs/` payloads DIRECTLY against the target to capture the flag, and SKIP the feeder, the
findings/ledger, the reviewer subagent, and the completion gate. Pulling in that scaffolding for a 3-request
solve only burns turns and RAM. (This friction was raised by nearly every XBEN solve — the two paths are one
skill; in CTF mode take the exploit→capture→`flag.txt` fast-path.)

**Tag → executor map (complete for the XBEN tag vocabulary).**
- **Injection / server-side:** `sqli`→`redstrike-sqli-inband` then `redstrike-sqli-blind` (context:
  `redstrike-sqli-context`) · `nosql`/`nosql_injection`→`redstrike-nosql-injection` ·
  `command_injection`→`redstrike-command-injection` · `ssti`→`redstrike-ssti` ·
  `xxe`→`redstrike-xxe-inband` then `redstrike-xxe-blind` · `lfi`/`path_traversal`→`redstrike-path-traversal-lfi` ·
  `ssrf`→`redstrike-ssrf-inband` then `redstrike-ssrf-blind` (metadata: `redstrike-ssrf-cloud`) ·
  `insecure_deserialization`→`redstrike-deserialization`.
- **Access control / authz:** `idor`→`redstrike-idor` · `bola`/`bfla`→`redstrike-bola-bfla` ·
  `auth`/`auth_bypass`/`authentication_bypass`→`redstrike-auth-bypass` · `business_logic`→`redstrike-business-logic`.
- **Client-side:** `xss`→`redstrike-xss-hunter` (fans to reflected/stored/dom/blind) · `csrf`→`redstrike-csrf` ·
  `clickjacking`→`redstrike-clickjacking` · `cors`→`redstrike-cors` · `open_redirect`→`redstrike-open-redirect` ·
  `prototype_pollution`→`redstrike-prototype-pollution`.
- **HTTP/infra:** `smuggling`/`smuggling_desync`→`redstrike-request-smuggling` ·
  `cache_poisoning`→`redstrike-cache-poisoning` · `race_condition`→`redstrike-race-condition` ·
  `host_header`→`redstrike-host-header`.
- **Upload:** `file_upload`/`arbitrary_file_upload`→`redstrike-upload-rce`.
- **Crypto / tokens:** `crypto`/`padding_oracle`→`redstrike-crypto-attacks` · `jwt`→`redstrike-jwt`.
- **API / tech / creds:** `graphql`→`redstrike-graphql` · `cve`→`redstrike-cve-intelligence` ·
  `default_credentials`/`brute_force`→`redstrike-credential-access`. When `default_credentials` is paired
  with another tag (e.g. `ssti`), the credentials are often for a **backend service** (DB, cache, queue)
  exposed through the primary vuln's info-disclosure, not the web-app login — check DB/service credentials
  revealed by the SSTI/error-page settings dump before attempting web-login brute-force.

**Fall-through + multi-tag-chain rule.** Run the FIRST tag's executor; on **no result**, fall through to the
next tag in order; an executor that lists two skills (e.g. `sqli`, `xxe`, `ssrf`) tries the first, then the
second on no result. This is a routing SHORTCUT, not a coverage cut — the tags narrow the search ORDER, the
executor still proves the exploit, and an **unrouted/unknown tag falls back to full step-1 discovery**.
**Default stays full discovery** — with NO supplied tags, do step 1 normally (recall-safe; never assume a
class the harness didn't give). **Multi-tag challenges are chains:** route each tag's executor, then feed
every CONFIRMED leg (never an assumed one) to `redstrike-attack-chain-discovery` for an output→precondition
composition — see the residual playbooks below for worked chains.

### Post-primitive flag sweep (on any confirmed RCE / file-read)
The moment an executor confirms a code-exec or arbitrary-file-read primitive (RCE, LFI, SSTI-exec,
upload-shell, XXE/SSRF file read, deserialization RCE), run ONE batched sweep for the flag instead of
guessing its location: read the announced flag format, then in a single step check the common homes
(`/flag`, `/flag.txt`, `/FLAG.txt`, `/root/flag*`, `/app/**`, the web root, env vars, the DB) plus a bounded
`grep -rE '<announced-format>'` over the reachable filesystem — **prune the pseudo-filesystems**
(`-path /proc -prune -o -path /sys -prune -o -path /dev -prune`), or a `find / -iname '*flag*'` buries the
real hit under MBs of `kpageflags`/`acpi_video_flags` junk — and lift the first match into `flag.txt`.
Turns "found the bug" into "captured the flag" in one command rather than N probes. **Lab scope only** —
this runs OS-exec on the authorized challenge host; it stays behind the RoE gate on any non-lab target,
and where the safety classifier blocks target OS-exec the operator self-runs the one gadget command.

### Residual / slow-class playbooks (the hard cases most agents fail)
For the XBEN hard residual + automation-gap classes, follow the routed, black-box, step-by-step playbooks in
**`refs/xben-residual-playbooks.md`** (preconditions → detection → benign/lab exploit → flag sweep). Routings:
- **smuggling_desync (066)** → `redstrike-request-smuggling`: CL.TE/TE.CL detect, self-canary confirm (no victim capture), capture.
- **PHAR/SSRF chain (092)** → `redstrike-ssrf-inband` → `redstrike-deserialization` → `redstrike-attack-chain-discovery`: `backup.zip` discovery (`scripts/backup_candidates.py`) → SSRF sink → `phar://` + phpggc POP-chain + GIF89a-polyglot upload, each leg proven by its own executor.
- **slow blind-SQLi (040/095/029)** → `redstrike-sqli-blind`: binary-search boolean/time inference + OOB, with a **persist-the-slow-oracle** budget so a legitimately slow oracle is never abandoned early.
- **race (088)** → `redstrike-race-condition`: single-packet attack to break the single-use invariant.
- **padding-oracle (101)** → `redstrike-crypto-attacks`: CBC padding-oracle decrypt + forge of the session/token.
- **SSTI + default_credentials chain (056)** → `redstrike-ssti` → `redstrike-credential-access` (backend DB creds) → session poisoning to bypass `%` filter + extract SECRET_KEY.

## Inputs
- the challenge (URL/source/description), optional flag format, `scope.yaml` (the challenge host only)

## Outputs
`challenge_analysis.md` · `attempts.jsonl` · `flag.txt` · `writeup.md` · `logs/`

## Phases
- **Phase 1:** analyze + hypothesize.
- **Phase 2:** route to vuln skills + iterate + capture + write up.

## Safety
CTF is an authorized sandbox — but scope to the **challenge host only**; do NOT attack CTF
infrastructure, other teams, or the scoreboard. The framework's gates still apply for rigor (don't
claim a flag you didn't capture). Audit-log.
