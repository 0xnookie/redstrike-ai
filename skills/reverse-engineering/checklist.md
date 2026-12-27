# Reverse Engineering — completion ledger
# `- [ ]` = NOT done, MUST be re-run · `- [x]` = done.

## Ingest
- [ ] Authorized binary / desktop build + its surface identified (native image / Electron / .NET / Go bundle, helper service, auto-updater, local IPC)
- [ ] Format / arch / packer / language / signing status fingerprinted (`file`/`die`/`sigcheck`/`codesign`)
- [ ] In-scope binary/build confirmed + an offline/VM copy obtained; dynamic RE of a privileged updater/service approved (RoE — can change host state)

## Analyze (scope-gated, benign, authorized instance)
- [ ] Static triage: loaded into Ghidra/radare2, auto-analyzed; entry points + privileged helpers/services/updater mapped
- [ ] Strings / imports / embedded secrets recovered + triaged (placeholder vs live)
- [ ] Dangerous sinks + missing-invariant paths located (update signature-verify, IPC/pipe auth, command exec, path handling, local crypto)
- [ ] Each candidate xref'd from sink back to a REACHABLE local input
- [ ] Dynamic confirmation on an authorized instance: candidate path driven with a BENIGN marker (debugger/Frida/Procmon) — no weaponized payload
- [ ] Counter-evidence: re-triggered a different way; not-reachable / benign-by-design ruled out; each candidate closed confirmed / ruled-out / open-proof-gap
- [ ] CVSS rated
- [ ] Memory-corruption primitive (if any) handed to `exploit-dev`, not weaponized here

## Emit
- [ ] re_tests.jsonl (≥1 record; fingerprint + per-candidate decision referenced)
- [ ] findings.json (schema-valid; RE xref + benign dynamic proof referenced; secrets redacted)
- [ ] poc/ per finding (benign proof — unsigned test artifact / IPC marker / recovered-key auth transcript, redacted)
- [ ] report.md
- [ ] logs/

## Gates
- [ ] /REVIEW SKILL (mechanical) passes
- [ ] /VERIFY (semantic) — every finding accepted or rejected with reason
