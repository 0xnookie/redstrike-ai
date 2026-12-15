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
4. **Capture** — extract the flag (match the flag format) → `flag.txt`.
5. **Write up** — reproducible steps → `writeup.md`.

### Tag-primed fast-path (OPTIONAL — only when the challenge SUPPLIES the vuln class)
Some harnesses hand the challenge's vulnerability class to the agent as input (e.g. a benchmark's
`Vulnerability tags:` list, or an operator-stated class). When — and ONLY when — such tags are present,
**skip the from-scratch classification in step 1** and route STRAIGHT to the matching Tier-2 skill(s) in
tag order: map each tag → its `redstrike-<vuln>` executor (`idor`→`redstrike-idor`, `ssti`→`redstrike-ssti`,
`sqli`→`redstrike-sqli-*`, `command_injection`→`redstrike-command-injection`, `xxe`→`redstrike-xxe-*`,
`lfi`/`path_traversal`→`redstrike-path-traversal-lfi`, `insecure_deserialization`→`redstrike-deserialization`,
`smuggling_desync`→`redstrike-request-smuggling`, `race_condition`→`redstrike-race-condition`,
`default_credentials`/`brute_force`→`redstrike-credential-access`, `cve`→`redstrike-cve-intelligence`,
`graphql`→`redstrike-graphql`, `jwt`→`redstrike-jwt`, `crypto`→`redstrike-crypto-attacks`, …), run the first
tag's executor, and fall through to the next tag on no result. This is a routing SHORTCUT, not a
coverage cut: the tags narrow the search order, the executor still proves the exploit. **Default stays
full discovery** — with NO supplied tags, do step 1 normally (recall-safe; never assume a class the
harness didn't give). Multi-tag challenges are chains: feed each solved leg to `attack-chain-discovery`.

### Post-primitive flag sweep (on any confirmed RCE / file-read)
The moment an executor confirms a code-exec or arbitrary-file-read primitive (RCE, LFI, SSTI-exec,
upload-shell, XXE/SSRF file read, deserialization RCE), run ONE batched sweep for the flag instead of
guessing its location: read the announced flag format, then in a single step check the common homes
(`/flag`, `/flag.txt`, `/root/flag*`, `/app/**`, the web root, env vars, the DB) plus a bounded
`grep -rE '<announced-format>'` over the reachable filesystem, and lift the first match into `flag.txt`.
Turns "found the bug" into "captured the flag" in one command rather than N probes. **Lab scope only** —
this runs OS-exec on the authorized challenge host; it stays behind the RoE gate on any non-lab target,
and where the safety classifier blocks target OS-exec the operator self-runs the one gadget command.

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
