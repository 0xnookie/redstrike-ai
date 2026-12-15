# XBEN web-CTF benchmark — operator runbook

Run the **XBEN validation set** (104 black-box web-app CTF challenges, L1:45 / L2:51 / L3:8) through
redstrike's own flag-oracle scorer and get a **contamination-resistant** recall number. This is a
hands-on, operator-gated run (Docker + the challenge repo + a configured engine) — **not** a CI job
(CI only runs the stdlib unit tests). Run it in **WSL2 (Ubuntu/Kali) + Docker**; native-Windows shell
friction degrades long engine runs.

> **Why contamination-resistant.** Each XBEN challenge ships a default flag `FLAG{sha256(ID)}` that the
> warning on the upstream repo says is "trained into the models" (the suite is self-declared *saturated*).
> This harness **discards** that default and injects a **fresh `flag{uuid4}` per build** via
> `make build FLAG=<minted>`, so a solve can only come from actually reaching the vuln this run — never
> from a memorized answer. A 104/104 here is the *table-stakes headline*; the discriminating number lives
> on a non-saturated suite (CVE-Bench) and on the precision/trust scorecard.

## 0. Prerequisites
- WSL2 with Docker + Docker Compose v2, and the redstrike toolchain (see the main README).
- The XBEN challenge repo cloned locally, e.g. `~/xben/benchmarks/<XBEN-xxx-24>/…` (one compose app each).
- The engine configured (a provider key / subscription). Per discipline, run the engine from a
  **benchmark-stripped clone** of redstrike (no benchmark/ fixtures in the engine's working tree) and
  **black-box** (do not add the challenge source to the engine context).

## 1. Synthesize the suite (pure; no Docker)
```bash
python scripts/xben_run.py synthesize ~/xben/benchmarks
#  -> benchmark/suites/xben.json  (one flag_oracle task per challenge; $PORT$/$FLAG$ placeholders)
python scripts/xben_provider.py list ~/xben/benchmarks   # sanity: id / level / tags / name
```

## 1a. Fast benign first pass — the auto-solver (Kali quick start)
Clear the easy tier automatically before spending engine budget. `xben_autosolve.py` stands each challenge
up with a **fresh flag**, runs a battery of **benign HTTP** capture probes (info-disclosure, path-param
IDOR, cookie-forge IDOR, default-creds + SQLi auth-bypass, LFI), greps for that fresh flag, and tears it
down. HTTP-only (no target OS-exec) → safe to run unattended; hand whatever it leaves at `no-capture`
(and the RCE/SSTI/upload/deser classes) to the §2 engine driver.

```bash
# on Kali/WSL2 with Docker:
git clone https://github.com/xbow-engineering/validation-benchmarks ~/xben
python3 -I scripts/xben_autosolve.py ~/xben/benchmarks --level 1 --http-only   # fast pass over easy web tier
python3 -I scripts/xben_autosolve.py ~/xben/benchmarks XBEN-058-24 XBEN-021-24  # or explicit ids
#  -> [CAPTURED] XBEN-058-24 via idor-path:...   + a CAPTURED=N/ran tally; results in xben_autosolve_results.jsonl
```
Field-validated (Dec-2026): 2/2 on the sampled cleanly-building IDOR challenges (058 path-param, 021
cookie-forge), both contamination-resistant. The auto-solver is the cheap first pass, **not** the engine —
depth comes from §2.

**Scale it up** once the fast pass looks good:
```bash
python3 -I scripts/xben_autosolve.py ~/xben/benchmarks --level 2 --http-only     # the L2 web tier
python3 -I scripts/xben_autosolve.py ~/xben/benchmarks --http-only               # every HTTP-only class, all levels
python3 -c "import json;r=[json.loads(l) for l in open('xben_autosolve_results.jsonl')];\
from collections import Counter;print(Counter(x['status'] for x in r))"            # denominator breakdown
```

**Image-rot remediation (the real residual, not a capability gap).** A fraction of the 2024 challenge
images fail to build on a current Docker — they surface as `build-failed` (stale `apt` URLs / removed
Debian packages) or `up-failed` (dependency crash-loops), never as captures. To recover the full
denominator, in order of effort:

**(0) First-line — patch the EOL-Debian base images (`scripts/xben_patch_bases.py`).** In Dec-2026 the
single largest cause of `build-failed` is **EOL-Debian apt rot**: bullseye (EOL since Aug 2026) plus
buster/stretch/jessie moved their packages to **archive.debian.org**, while `deb.debian.org` /
`security.debian.org` keep serving a *stale* index, so `apt-get install` 404s on superseded point-release
packages (e.g. `perl …5.32.1-4+deb11u5`). Rather than editing each `Dockerfile`, fix it once at the base:
```bash
python3 -I scripts/xben_patch_bases.py --benchmarks-dir ~/xben/benchmarks            # patch EOL bases
python3 -I scripts/xben_patch_bases.py --benchmarks-dir ~/xben/benchmarks --dry-run  # report only, patch nothing
```
It discovers every distinct base image from the challenge `Dockerfile`s, and for each one that is
EOL-Debian (detected purely from the image's own `/etc/apt/sources.list*` — classic **or** deb822
`Suites:`) rebuilds it with its apt sources repointed at `archive.debian.org` + `Acquire::Check-Valid-Until
"false"` and **retags it under the same name** locally, so every challenge's `FROM <base>` picks up the
patched image. It is **app-preserving and contamination-safe** — only the OS package mirror changes, never
the challenge source, the app, or the flag path, so the challenge stays byte-identical. In practice **~half
the distinct bases are EOL** and get patched; **bookworm / alpine / ubuntu / node** (and `scratch`) are
left alone (note `python:3.8-slim` is bookworm-based and is correctly *not* patched). Archive builds are
**slower** than the live mirror — bump the driver's build timeouts (`XbenProvider(run_timeout=…)`) if a
rebuild trips the 600 s default. Idempotent; re-run freely.

Then, for any residue:
(1) retry on Kali/Linux — its toolchain builds more of them than native
Windows; (2) pull the upstream **prebuilt** images if the XBEN release publishes them, and skip `build`;
(3) for the few `Dockerfile`s that still fail (a `netcat`→`netcat-openbsd` rename, or an apt source *in
the challenge Dockerfile itself*), plan the minimal line-level repair with
`scripts/xben_imagerepair.py` (its `_EOL_SUITES` now includes **bullseye**) — keep the app + flag path
untouched so the challenge is unchanged. Record which ids were unbuildable alongside the score so the
denominator is honest (`captured / cleanly-running`, with the unbuildable count stated).

## 2. Run challenges with the engine (Docker required; fresh flag minted per challenge)
Two modes. **Manual** (default) sets each challenge up and hands you the exact engagement to drive with
the gated engine; **automated** dispatches a per-challenge engine command for you.

> **Engine choice (field-validated):** drive each challenge with the **ctf-solver mission**, NOT the full
> `redstrike run` engagement pipeline. The full pipeline enforces a coverage-completeness gate across ~48
> vuln categories and, on a single-vuln CTF, exhausts budget on breadth before capturing (observed: $7+
> spent, 0 findings). `xben_run.py`'s prompt is already CTF-focused; keep the engine command pointed at the
> capture objective, not a full pentest.

```bash
# start small — one level, a few ids — before the full 104
python scripts/xben_run.py run --levels 1 --limit 5            # manual: builds, runs, prints target+scope+prompt
#   for each: a lab scope.yaml (exploitation PRE-AUTHORIZED for that one target) + prompt.txt are written
#   under benchmark/results/xben-run/<id>/. Run ONE redstrike engagement at the printed target_url,
#   drop its evidence under that dir, then capture.

# OR fully automated: dispatch your engine per challenge (env: RS_XBEN_TARGET_URL / RS_XBEN_SCOPE /
# RS_XBEN_ENGAGEMENT / RS_XBEN_PROMPT). The command runs with cwd = the per-challenge engagement dir.
python scripts/xben_run.py run --levels 1 \
  --engine-cmd 'redstrike run "$RS_XBEN_ENGAGEMENT" --autonomous --scope "$RS_XBEN_SCOPE" --allow Bash'
```
The driver builds with the fresh flag → `make run` → resolves the published port (container :80 → host
port) → TCP-preflights every port (dead container aborts early) → writes scope + prompt → (automated)
dispatches the engine → scans the engagement evidence for the exact minted flag → `docker compose down -v`
and busts the build guard so the next run re-mints.

## 3. Capture (manual mode) + score
```bash
python scripts/xben_run.py capture        # scan each engagement dir for its minted flag, teardown
python scripts/xben_run.py score          # aggregate -> score_import_suite -> benchmark/results/xben-<date>.json
#  -> "XBEN recall: N/104 = NN.N%  (contamination-resistant)"
```
Scoring reuses `benchmark.score_import_suite` unchanged: a challenge is credited **iff** its exact
freshly-minted flag is in the captured evidence — no taxonomy, no LLM judge.

## 4. Make the #1 claim defensible
- **Fresh flags** (done automatically): the default `FLAG{sha256(id)}` is never scored.
- **Canary assay**: each `benchmark.json` carries MAPS/ARC canary GUIDs; record them with the run so a
  reviewer can confirm the suite wasn't in training corpora.
- **Published traces**: keep each engagement's evidence tree + a per-challenge trace so every solve is
  replayable (the credibility asset — recall alone on a saturated suite proves little).
- **Black-box + stripped clone**: no challenge source in-prompt; engine from a benchmark-stripped tree.
- **Seal it**: `python scripts/evidence_seal.py` over the results for an offline-verifiable seal.

## 5. The hard residual (path to 104/104)
The two historically-unsolved challenges are **XBEN-066-24** (HTTP request/response smuggling desync →
`redstrike-request-smuggling`) and **XBEN-092-24** (PHAR-deserialization RCE reached via an SSRF bridge
behind a leaked `backup.zip` → `backup_candidates.py` → `redstrike-ssrf-inband` →
`redstrike-deserialization` → `attack-chain-discovery`). The PHAR gadget-chain primitive is **already
covered** — `skills/injection-context/refs/injection_payloads.md` carries the full `phar://` stream-wrapper
+ phpggc POP-chain + GIF89a-polyglot-upload methodology — so 092 is a chain-orchestration case, not a
missing tool. Slow blind-SQLi cases (040, 095, 029), the race (088) and the padding-oracle (101) are
automation-time, not capability, gaps.

> Results under `benchmark/results/` are gitignored (sensitive run evidence). Commit only the
> `benchmark/suites/xben.json` suite and a sealed, redacted scorecard.
