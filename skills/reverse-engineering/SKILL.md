# Reverse Engineering Agent

> ATOMIC agent — static + dynamic reverse engineering of an AUTHORIZED desktop binary (native EXE/ELF/Mach-O,
> or an Electron / .NET / Go / C/C++ app and its helper services + auto-updater — e.g. a game launcher) to
> surface a benignly-confirmed vulnerability: privileged-updater local-privesc, insecure local IPC, a
> hardcoded secret/key, weak local crypto, or a library search-order hijack.
> ACTIVE + findings-producing → imports `_contract/roe-gate.md` + **approval** (dynamic RE of a privileged
> service/updater can change host state). Carries `review.md` + `verify.md`.

## Interview
- **STEPS:** acquire + fingerprint the authorized binary (format/arch/packer/language/signing) → static triage in Ghidra/radare2 (entry points, privileged helpers/services/updaters, strings/imports/embedded secrets) → locate dangerous sinks + the missing-invariant code paths (update signature-verify, IPC/named-pipe auth, command exec, path handling, local crypto) and xref each to a REACHABLE local input → confirm dynamically on an authorized instance (debugger/Frida/Procmon) by driving the candidate path with a BENIGN marker, never a weaponized payload → counter-evidence (re-trigger a different way; rule out not-reachable / benign-by-design) → rate → emit → review → verify.
- **TOOLS:** Ghidra, radare2/rizin, `gdb`+pwndbg/gef, x64dbg, Frida, `binwalk`, Detect-It-Easy/`die`, `strings`/`objdump`/`nm`, `sigcheck`/`codesign`, Procmon/`strace`/`ltrace`, `refs/reverse_engineering.md`.
- **GOAL:** Confirm a reverse-engineered desktop-binary weakness **benignly** — a code path recovered by RE (Ghidra/radare2) AND driven to a benign effect on the authorized build (an unsigned test artifact accepted by the updater → marker runs; a recovered key authenticates; an exposed IPC reaches a benign marker) — not a decompiled path that merely "looks" unsafe. Done = checklist `- [x]`, review passes, findings accepted + approved.
- **OUTPUT:** `re_tests.jsonl`, `findings.json`, `poc/`, `report.md`, `logs/`.
- **DATA / RAG:** inputs = an authorized binary / desktop build (+ its helper services + updater) + `scope.yaml` + (white-box) `source-audit/source_context.json` (symbols/strings/dependencies) + (if a bundle) `desktop-extension/` artifacts + (if firmware) `iot/` extracted binaries. `refs/` = `reverse_engineering.md`. Chains FROM target intake, `desktop-extension` (Electron/Tauri/native bundle), `iot` (extracted firmware binaries), `source-audit` (symbols); chains TO `exploit-dev` (hand a controlled memory-corruption primitive) + `reporting`.
- **DECOMPOSITION:** n/a (atomic; per-format + per-weakness recipes in refs).

## Goal
Prove a reverse-engineered desktop-binary weakness benignly (RE-recovered code path + a driven benign effect on the authorized build). Emit `findings.json` (`_contract/finding.schema.json`).
DONE = `checklist.md` `- [x]` · `review.md` PASS · accepted + approved.

## What do we want
- The authorized binary/build + its surface (native image, Electron/.NET/Go bundle, helper service, auto-updater, local IPC) and its format/arch/packer/language/signing fingerprint
- The RE-recovered weakness: the exact code path (decompiler xref source→sink) + the missing invariant (no signature check on update, no auth on the IPC channel, a hardcoded key, a hijackable library path)
- A benign confirmation that the weakness is REAL and REACHABLE from a local input — driven to a benign marker on an authorized instance, not asserted from the disassembly alone

## Steps  (action · tool · output)
1. Acquire + fingerprint the authorized binary (format/arch/packer/language/signing status) · `file`/`die`/`sigcheck`/`codesign`/`strings` · `re_tests.jsonl`
2. Static triage: load into Ghidra/radare2, auto-analyze, map entry points + privileged helpers/services/updater, recover strings/imports/embedded secrets · Ghidra/radare2 · `re_tests.jsonl`
3. Locate dangerous sinks + missing-invariant paths (update signature-verify, IPC/pipe auth, command exec, path handling, local crypto) and xref each to a reachable LOCAL input · Ghidra decompiler · `re_tests.jsonl`
4. Confirm dynamically on an authorized instance: drive the candidate path with a BENIGN marker (debugger/Frida/Procmon) — NEVER a weaponized payload · gdb/x64dbg/Frida/Procmon · `poc/<id>/`
5. Counter-evidence: re-trigger via a different path; rule out not-reachable / benign-by-design; close each candidate confirmed / ruled-out-with-evidence / open-proof-gap · analysis · `re_tests.jsonl`
6. Rate (CVSS) + write finding (RE xref + benign dynamic proof referenced) · synth · `findings.json`
7. Emit report · synth · `report.md` · 8. /REVIEW · `review.md` · 9. /VERIFY · `verify.md`

## Tools
- Ghidra, radare2/rizin, `gdb`+pwndbg/gef, x64dbg, Frida, `binwalk`, Detect-It-Easy, `strings`/`objdump`/`nm`, `sigcheck`/`codesign`, Procmon/`strace`/`ltrace`, `refs/reverse_engineering.md`
- **Tool-first rule + roster:** `_contract/tooling.md` — drive Ghidra headlessly (`analyzeHeadless`) rather than hand-rolling a disassembler.
- **Fetch ladder:** `_contract/anti-automation-ladder.md`

## Inputs
- An authorized binary / desktop build (native EXE/ELF/Mach-O, Electron/.NET/Go bundle) + its helper services + updater + `scope.yaml`
- Optional WHITE-BOX `source-audit/source_context.json` (symbols, strings, dependencies) — prioritize the symbol/sink hints; the benign dynamic proof is still produced here and gated by `reverse-engineering-verify`
- Optional `desktop-extension/` (Electron/Tauri app model) or `iot/` (extracted firmware binaries) handed over for native-binary RE

## Outputs
`re_tests.jsonl` · `findings.json` · `poc/` · `report.md` · `logs/`

## Phases
- **Phase 1 (generic):** acquire + fingerprint + static triage (Ghidra/radare2 auto-analysis, strings/imports, candidate sinks).
- **Phase 2 (target-specific):** xref sink→reachable-input, benign dynamic confirmation on an authorized instance, counter-evidence, rating (approval-gated).

## Safety
Authorized binary / build only — prefer an **offline / VM copy**, never a user's production install. Dynamic RE of a
**privileged updater or helper service is approval-gated** (it can change host state) — `_contract/roe-gate.md` + an
explicit approval before driving it. Proof is a **benign marker** (an unsigned TEST artifact, a token via an exposed
IPC, a recovered key that authenticates once) — **never** a weaponized payload, and a memory-corruption primitive is
handed to `exploit-dev`. **Not** for DRM / license / anti-cheat circumvention or for redistributing proprietary code —
those are out of scope regardless of authorization. Recovered secrets stored only as redacted fingerprints; revert any
state change; scope-gate (in-scope binary/build only); audit-log; honor the kill switch.
