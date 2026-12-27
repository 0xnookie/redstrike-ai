---
name: redstrike-reverse-engineering
description: Run the Redstrike reverse-engineering hunt (executor) — static + dynamic RE (Ghidra / radare2 / gdb / Frida) of an authorized desktop binary (native EXE/ELF/Mach-O, or an Electron / .NET / Go app and its helper services + auto-updater — e.g. a game launcher) to surface a benignly-confirmed weakness (privileged-updater local-privesc, insecure local IPC, a hardcoded secret, a library search-order hijack), then gate and hand off to the reverse-engineering-verify reviewer agent. NOT for DRM / anti-cheat circumvention. Approval-gated.
---

Run the Redstrike **reverse-engineering** methodology (canonical spec: `skills/reverse-engineering/`).

1. **Scope + approval:** read `skills/_contract/roe-gate.md` + the engagement `scope.yaml`. **Approval required** for dynamic RE of a privileged updater / helper service (it can change host state); in-scope binary/build only; prefer an offline/VM copy, never a user's production install. **NOT** for DRM / license / anti-cheat circumvention or redistributing proprietary code.
2. **Execute:** follow `skills/reverse-engineering/SKILL.md`; acquire + fingerprint the binary, static-triage in Ghidra/radare2 (privileged helpers/services/updater + sinks), xref each sink to a reachable local input, confirm benignly on an authorized instance (debugger/Frida/Procmon), gather counter-evidence; work `skills/reverse-engineering/checklist.md`; use `skills/reverse-engineering/refs/`. If a `<engagement>/desktop-extension/` or `<engagement>/iot/` artifact set exists, consume its extracted native binaries; if a white-box `<engagement>/source-audit/source_context.json` exists, prioritize its symbol/sink hints. Write outputs to `<engagement>/reverse-engineering/`.
3. **Coverage:** copy your filled checklist into `<engagement>/reverse-engineering/checklist.md`.
4. **Mechanical gate:** `python skills/_contract/verify_completion.py --skill skills/reverse-engineering --out <engagement>/reverse-engineering` → fix + re-run until exit 0.
5. **Reviewer:** launch the `reverse-engineering-verify` subagent on `<engagement>/reverse-engineering`. Only `accepted` findings go to reporting. A memory-corruption primitive is handed to `exploit-dev`, not weaponized here.
