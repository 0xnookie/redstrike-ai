# Reverse Engineering — reference corpus (RAG)

Static + dynamic RE of an AUTHORIZED desktop binary for vulnerability research. Game launchers are a
first-class example — but the goal is the LAUNCHER/CLIENT's own security weaknesses, **never** DRM / license /
anti-cheat circumvention or cheat development (out of scope regardless of authorization). Prove a weakness
*benignly*; hand a memory-corruption primitive to `exploit-dev`.

## 0. Scope & safety (read first)
- In-scope binary/build only; prefer an **offline / VM copy**, never a user's production install.
- **Dynamic RE of a privileged updater or helper service is approval-gated** — it can change host state. Get
  explicit approval (`_contract/roe-gate.md`) before driving it.
- Proof is a **benign marker** — an unsigned TEST artifact the updater accepts, a token through an exposed IPC,
  a recovered key that authenticates once. No weaponization, no proprietary-code redistribution.
- Recovered secrets → redacted fingerprints only. Revert any state change. Honor the kill switch.

## 1. Acquire & fingerprint
- Identify the format/arch: `file`, Detect-It-Easy (`die`), `rabin2 -I`, PE: `pecheck`/`CFF Explorer`.
- Packer/obfuscation: DIE signatures, high-entropy sections (`.UPX`, `.vmp`), import-table size.
- Language/runtime: native C/C++, Go (`.gopclntab`), .NET (CLR header → use **dnSpy**/ILSpy, not Ghidra),
  Electron (`.asar` → `npx asar extract`; also treat as `desktop-extension`), Java (`.jar` → CFR/procyon).
- **Signing**: Windows `sigcheck -a -h`, macOS `codesign -dvvv` + `spctl -a`, authenticode/notarization status.
  Unsigned or ad-hoc-signed helpers + updaters are the richest local-privesc leads.

## 2. Static triage (Ghidra / radare2)
- **Ghidra headless** (preferred, scriptable): `analyzeHeadless <proj_dir> <proj> -import <bin> -postScript <script>.py`.
- radare2/rizin: `aaa` (analyze all), `afl` (functions), `iz`/`izz` (strings), `ii` (imports), `axt <addr>` (xrefs-to).
- Map the privileged surface: a Windows **service** (`CreateService`, `svchost`), a macOS **privileged helper**
  (`SMJobBless`, `AuthorizationExecuteWithPrivileges`), an **auto-updater** thread, a **named pipe** /
  **local socket** / **COM** / **XPC** listener.
- Recover strings/imports/embedded secrets; triage each string live-vs-placeholder (hand live ones to `secrets`).

## 3. Weakness classes & the dangerous sinks to xref
Xref each candidate sink back to a **reachable local input**; a sink with no reachable input is not a finding.

- **Privileged auto-updater local-privesc** — the launcher's most common real bug. Look for: update fetched over
  **HTTP** (not HTTPS) or TLS with no cert pinning; **no/weak signature verification** on the downloaded package
  (`WinVerifyTrust` absent, a self-rolled check that early-returns, a public key the attacker can substitute);
  **downgrade** (no version floor); staging in a **world-writable** dir then run as SYSTEM/root; a TOCTOU between
  verify and execute. Proof: serve a benign **unsigned TEST package** to the authorized updater → it stages/runs a
  benign marker as the privileged account.
- **Insecure local IPC** — a named pipe / Unix socket / COM / XPC / localhost HTTP control port with **no auth**
  or a spoofable peer check, exposing a privileged action (install, run, elevate). Proof: a benign client reaches
  the privileged action / a benign marker.
- **DLL / dylib search-order hijack** — `LoadLibrary` without a full path, a missing manifest, `@rpath` /
  `DYLD_*`, a writable dir earlier in the search order. Proof: a benign stub library loaded by the privileged
  process (marker, reverted).
- **Hardcoded secret / key** — an API key, a symmetric key, a signing key, a token baked into the binary.
  Recover it (redacted) and show it authenticates once.
- **Weak local crypto** — a hardcoded IV/key, ECB, a home-rolled cipher protecting local credentials/config.
  Proof: decrypt/forge a TEST value.
- **Memory-corruption** found by static reasoning → feed `fuzzing` for a repro, hand the controlled crash to
  `exploit-dev`. Do not weaponize here.

## 4. Dynamic confirmation (authorized instance, benign)
- Windows: **x64dbg** / WinDbg; **Procmon** (file/registry/process — catches the world-writable-stage + the
  unsigned-exec), **Process Hacker**, **API Monitor**; **Frida** (`frida-trace -i "CreateProcess*"`,
  hook `WinVerifyTrust`/`verifySignature`), **mitmproxy** on the update channel.
- Linux/macOS: **gdb**+pwndbg/gef / **lldb**; `strace`/`ltrace` / `dtruss`; `frida`; a local MITM for the updater.
- Drive the candidate path with a **benign marker** and capture before/after (Procmon log, a marker file created
  by the privileged account, the IPC response, the updater accepting the unsigned test artifact).

## 5. Counter-evidence (before you write it up)
- Re-trigger the effect a **different** way (a second input path) to rule out a one-off.
- Rule out **benign-by-design**: the "unverified" update is actually verified downstream; the IPC action is
  unprivileged; the "key" is a public cert; the path is not actually writable by a normal user.
- Close each candidate: **confirmed** (benign proof) / **ruled-out** (with evidence) / **open-proof-gap** (surface
  it, never silently drop).

## 6. Game-launcher specifics (example target class)
A game launcher is a desktop app + an updater + often a privileged helper + local IPC to the game process —
a textbook desktop-RE surface. In scope: the **launcher's own** updater-privesc, insecure IPC, hardcoded
secrets, DLL hijack, weak local credential crypto. **Out of scope**: defeating DRM / license checks, bypassing
or tampering with anti-cheat, building cheats, or redistributing the game's proprietary code — do not do these
even with authorization; they are not the framework's purpose.

## 7. Outputs
- `re_tests.jsonl` — one record per fingerprint step + per candidate (sink, xref, reachable input, decision).
- `findings.json` — `_contract/finding.schema.json`; cite the Ghidra/radare2 xref AND the benign dynamic proof;
  redact secrets.
- `poc/<id>/` — the benign proof (unsigned test artifact + updater log, IPC marker transcript, recovered-key auth
  transcript — redacted), reproduction steps.
- `report.md`, `logs/`.

## 8. Tool roster
Ghidra (+ `analyzeHeadless`), radare2/rizin, dnSpy/ILSpy (.NET), CFR (Java), `npx asar` (Electron),
`gdb`+pwndbg/gef, lldb, x64dbg/WinDbg, Frida, binwalk, Detect-It-Easy, `strings`/`objdump`/`nm`/`rabin2`,
`sigcheck`/`codesign`/`spctl`, Procmon/Process Hacker/API Monitor, `strace`/`ltrace`/`dtruss`, mitmproxy.
