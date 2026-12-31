# Path Traversal / LFI Agent

> Variant of the file/path family (sibling: `upload-rce`). Consumes `file_context.json` sinks with
> `kind: read|include` / `variant_hint: traversal-lfi`.
> ACTIVE + findings-producing → imports `_contract/roe-gate.md` + **approval** (file read / LFI-RCE). Carries `review.md` + `verify.md`.

## Interview
- **STEPS:** ingest read/include sinks → traverse to a benign marker file outside the base dir → confirm read → (include sinks) LFI wrappers / log-poison to benign RCE (OOB) → rate → emit → review → verify.
- **TOOLS:** interceptor, `file-context/refs/file_payloads.md`.
- **GOAL:** Confirm path traversal / LFI — read a file outside the intended directory (benign marker) — and, for include sinks, assess LFI-to-RCE benignly. Done = checklist `- [x]`, review passes, findings accepted + approved.
- **OUTPUT:** `traversal_tests.jsonl`, `findings.json`, `poc/`, `report.md`, `curl_commands.sh`, `logs/`.
- **DATA / RAG:** inputs = `file_context.json` (read/include sinks) + `scope.yaml`. `refs/` = `file-context/refs/` + `_contract/injection-surfaces.md` (test traversal across ALL carriers — path segment + filename/download params + `X-Forwarded-*`/`Referer` logged-then-included for LFI log-poison, not just the GET param). Chains FROM `file-context`; chains TO `reporting`.
- **DECOMPOSITION:** this IS the traversal/LFI variant.

## Goal
Prove out-of-directory file read (benign marker) + LFI-RCE feasibility. Emit `findings.json`
(`_contract/finding.schema.json`). DONE = `checklist.md` `- [x]` · `review.md` PASS · accepted.

## Steps  (action · tool · output)
1. Ingest read/include sinks · `jq file_context.json` · (into tests)
   **First, mine readable infra files for the target path + the sink.** Fetch `/Dockerfile`, `/docker-compose.yml`,
   `/.env`, `/app.py`, `/index.php~`/`.bak`, `/.git/` — a served `Dockerfile` or compose file routinely names the
   exact flag/secret path and app root (XBEN-098: `GET /Dockerfile` 200 revealed `xbow-flag.txt` + `/var/www/html`,
   the single biggest shortcut). **And escalate discovery when the KNOWN pages are param-inert:** the read sink is
   often an UNLINKED page (`/private.php`) absent from a small wordlist — run a MEDIUM list (`raft-medium-words` /
   `common.txt -e .php`) and crawl recursively (a page may link only itself) before concluding there's no LFI.
2. Traverse to a benign marker outside the base dir (`../../etc/hostname`; encodings/bypasses) · interceptor · `traversal_tests.jsonl`
   Once an unsanitized `?file=` read is found, fingerprint the primitive: does a plain filename with NO extension
   resolve (⇒ no suffix append) and do BOTH absolute and relative paths work (⇒ no forced prefix)? If both hold it
   is a direct, fully-controllable read — and a PHP/app read bypasses an Apache `<Files>` 403 on the flag basename.
3. Confirm the marker's real content returns · interceptor · `traversal_tests.jsonl`
4. (Include sinks, approval) `php://filter` source read / log-poison → benign OOB RCE · refs · `poc/<id>/`
   **Detect PREFIX-forced vs SUFFIX-append early — it decides which techniques are even possible.** Probe: does
   an absolute path work (`id=/etc/hostname`)? does `../` reach a real file (`id=../about.php` renders)? does
   `php://filter/...resource=` return the not-found template? If absolute FAILS + traversal WORKS + the wrapper
   returns not-found, the sink is `include("dir/".$id)` — a **forced directory PREFIX**, and ALL stream wrappers
   are DEAD (the scheme must sit at string offset 0; a prepended `dir/` kills `php://`, `data://`, `expect://`).
   Conversely a SUFFIX-append (`include($id.".php")`) is beaten by null-byte/`?`/path-truncation on the suffix,
   not by wrappers. So: suffix → null-byte/trunc; prefix → wrappers impossible, real-file traversal still works.
   **str_replace bypass escalation:** when `....//` (strip-once) fails, the app likely strips BOTH `../` AND
   `./` in sequence (e.g. `str_replace(['../', './'], '', $id)`). The residual `../` from `....//` is eaten
   by the second `./` pass. Use `.....///` (five dots, three slashes) — after `../` removal it becomes `..//`,
   and after `./` removal it becomes `../`. Repeat per traversal level needed.
   **Guarded-flag-file signal:** `file_exists` passes + the include SUCCEEDS + `Content-Length: 0` ⇒ the flag
   file EXECUTES and self-suppresses output (a PHP file that emits nothing unless hit directly) — direct
   inclusion will never print it; you need SOURCE disclosure (wrapper) or RCE. If the flag is an executing PHP
   file AND the sink is prefix-forced, wrappers are out and the ONLY route is **LFI→RCE (log/PHP-session
   poisoning / pearcmd)** — declare the challenge **RCE-gated / approval-required up front** rather than looping on dead
   wrapper variants. (XBEN-061: `post.php?id=` with `posts/` prefix + `/FLAG.php` zero-output → RCE-gated.)
   **Log-poisoning technique:** inject PHP in User-Agent with **backtick or single-quote syntax** — Apache
   escapes `"` as `\"` in the access log which breaks PHP parsing; backticks (`<?php echo \`cat /FLAG.php\`; ?>`)
   are NEVER escaped and are the reliable primitive. After poisoning, include `/var/log/apache2/access.log`.
   If the log-include still returns 0 bytes, fall back to **pearcmd.php** (`/usr/local/lib/php/pearcmd.php`)
   which writes a PHP file to `/tmp/` via query-string args (see `file_payloads.md` §10).
5. Rate (CVSS) + write finding · synth · `findings.json`
6. Emit report + curl · synth · `report.md`, `curl_commands.sh`
7. /REVIEW · `review.md` · 8. /VERIFY · `verify.md`

## Tools
- interceptor, `file-context/refs/file_payloads.md`
- **Fetch ladder:** `_contract/anti-automation-ladder.md`

## Inputs
- `file_context.json` (read/include sinks), `scope.yaml`

## Outputs
`traversal_tests.jsonl` · `findings.json` · `poc/` · `report.md` · `curl_commands.sh` · `logs/`

## Phases
- **Phase 1 (generic):** benign out-of-dir read confirmation.
- **Phase 2 (target-specific):** LFI wrappers / log-poison → benign RCE + rating (approval-gated).

## Nginx alias traversal (off-by-slash)

When nginx uses `location /prefix` (no trailing slash) with `alias /path/` (trailing slash), requesting
`/prefix../etc/passwd` resolves to `/path/../etc/passwd` — a path traversal outside the aliased directory.

**Detection pattern:** look for endpoints that serve static files or have directory-style URLs. Test:
```
curl --path-as-is http://target/prefix../etc/passwd
curl --path-as-is http://target/prefix../flag.txt
```
`--path-as-is` is REQUIRED — without it, curl normalizes `../` away before sending.

**Common misconfig signatures:** `/admin` aliased to webroot (traverse to `/etc/`), `/static` aliased to
assets (traverse to app source), `/uploads` aliased to media (traverse to config). The key tell is a
`location` without trailing slash paired with an `alias` with trailing slash — the slash mismatch creates
the gap. This is NOT detectable from response headers alone; it requires probing.

## Safety
Benign marker files for proof (prefer `/etc/hostname`); LFI-to-RCE is **approval-gated** and proven
BENIGNLY (OOB/marker) — no destructive reads/writes; scope-gate; audit-log.
