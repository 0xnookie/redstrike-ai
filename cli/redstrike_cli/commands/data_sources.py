"""Evidence / identity ingestion commands: test-account credentials, browser session
import + liveness, static proxy-capture import, offline scanner-output import, and
bug-bounty program intel."""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

from .. import ui, accounts
from .._common import (
    curlparse, session_sources, loginmod, browserbackendmod,
    resolve_engagement,
)


def _read_runtime_scope(eng_dir: Path) -> dict:
    """Best-effort read of the derived runtime/scope.json projection (D2 browser-backend resolution reads
    `enablements.browser_backend` from it). Returns {} on any error — never raises."""
    try:
        return json.loads((eng_dir / "runtime" / "scope.json").read_text(encoding="utf-8"))
    except Exception:
        return {}


def _parse_headers(raw_list) -> dict:
    out: dict = {}
    for h in raw_list or []:
        k, sep, v = h.partition(":")
        if sep and k.strip():
            out[k.strip()] = v.strip()
    return out


def cmd_accounts(args, repo: Path) -> int:
    """Register/list/remove test-account credentials. Secrets go to runtime/creds.json
    (gitignored, never console-served); a redacted projection is mirrored into the notebook."""
    eng_dir = resolve_engagement(repo, args.engagement)
    if not eng_dir:
        print(ui.err(f"engagement '{args.engagement}' not found under {repo / 'engagements'}"))
        return 1

    if args.action == "materialize":
        n = accounts.account_count(eng_dir)
        p = accounts.materialize(eng_dir)
        if p is None:
            print(ui.info("no test accounts to materialize (runtime/creds.json absent/empty)"))
            return 0
        print(ui.ok(f"materialized runtime/auth.env ({n} identit{'y' if n == 1 else 'ies'}) "
                    f"for the executors"))
        print(ui.kv("auth.env", str(eng_dir / accounts.AUTH_ENV_REL) + "  (gitignored · never served)"))
        return 0

    if args.action == "refresh":
        # Deterministic login-recipe replay with a liveness gate: refresh ONLY the identities whose
        # stored session has gone stale (per each recipe's auth_check probe) into runtime/auth.env +
        # the cookie-jar, without re-driving a browser. Recipes live in <engagement>/login_recipes.json.
        # D2: resolve the configured browser-drive backend (RS_BROWSER_BACKEND env > scope
        # enablements.browser_backend) so a recipe's `browser` step AUTO-FIRES that backend instead of
        # degrading to the human-capture floor. Absent -> None -> floor stands (unchanged).
        backend = browserbackendmod.resolve(_read_runtime_scope(eng_dir), os.environ)
        results = loginmod.refresh_all(eng_dir, browser_backend=backend)
        if not results:
            print(ui.info("no test accounts / login recipes to refresh "
                          f"(author {eng_dir.name}/{loginmod.RECIPES_NAME})"))
            return 0
        print(ui.rule(f"session refresh · {eng_dir.name}"))
        if backend:
            print(ui.info(f"browser-drive backend configured: {backend} — a browser step auto-fires it"))
        rc = 0
        render = {
            loginmod.FRESH: ui.ok, loginmod.REFRESHED: ui.ok,
            loginmod.SKIPPED: ui.info, loginmod.NEEDS_BROWSER: ui.warn, loginmod.FAILED: ui.err,
            loginmod.AUTO_FIRE_BROWSER: ui.warn,
        }
        for r in results:
            print(render.get(r.status, ui.warn)(f"{r.id}: {r.status} — {r.reason}"))
            if r.status == loginmod.FAILED:
                rc = 1
        if any(r.status == loginmod.REFRESHED for r in results):
            print(ui.info(f"auth.env + cookie-jar updated · {eng_dir / accounts.AUTH_ENV_REL}"))
        return rc

    if args.action == "list":
        rows = accounts.summaries(eng_dir)
        if not rows:
            print(ui.info("no test accounts registered"))
            return 0
        print(ui.rule(f"test accounts · {eng_dir.name}"))
        for r in rows:
            ident = f"  {r['identity']}" if r["identity"] else ""
            print(f"  {ui.style(r['id'], ui.YELLOW)}  {(r['role'] or '—'):<10} "
                  f"{(r['auth'] or '—'):<16} {(r['status'] or '—'):<8} {r['secret']}{ident}")
        print(ui.info(f"secrets: {eng_dir / accounts.CREDS_REL}  (gitignored · never served)"))
        return 0

    if args.action == "rm":
        if not args.id:
            print(ui.err("accounts rm needs --id"))
            return 2
        ok = accounts.remove(eng_dir, args.id)
        if ok:
            # Keep runtime/auth.env in sync with the store; drop it entirely if that was the last id.
            if accounts.materialize(eng_dir) is None:
                accounts.clear_auth_env(eng_dir)
        print(ui.ok(f"removed account '{args.id}'") if ok else ui.warn(f"no account '{args.id}'"))
        return 0 if ok else 1

    # add
    if not args.id:
        print(ui.err("accounts add needs --id"))
        return 2
    headers = _parse_headers(args.header)
    if not (args.password or args.token or args.cookie or headers):
        print(ui.err("accounts add needs a secret: --password / --token / --cookie / --header 'K: V'"))
        return 2
    acct = accounts.build_account(
        id=args.id, role=args.role or "", tenant=args.tenant or "",
        identity=args.identity or "", auth=args.auth or "", status=args.status,
        used_for=args.used_for or "", password=args.password or "", token=args.token or "",
        cookie=args.cookie or "", headers=headers,
    )
    accounts.upsert(eng_dir, acct)
    accounts.materialize(eng_dir)  # keep runtime/auth.env current so the new identity reaches executors
    print(ui.ok(f"account '{args.id}' stored"))
    print(ui.kv("creds", str((eng_dir / accounts.CREDS_REL)) + "  (gitignored · never served)"))
    print(ui.kv("auth.env", "materialized for the executors (gitignored · never served)"))
    print(ui.kv("notebook", "redacted projection written to test_accounts[]"))
    print(ui.kv("role", acct.get("role") or "—"))
    print(ui.kv("auth", acct.get("auth_method") or "—"))
    print(ui.kv("secret", accounts.mask_secret(acct)))
    return 0


def _fmt_duration(seconds) -> str:
    """Compact h/m/s rendering of a (possibly negative) second count: '1h 23m', '45s', '0s'."""
    if seconds is None:
        return "?"
    sec = abs(int(round(seconds)))
    h, rem = divmod(sec, 3600)
    m, s = divmod(rem, 60)
    parts = []
    if h:
        parts.append(f"{h}h")
    if m:
        parts.append(f"{m}m")
    if s and not h:
        parts.append(f"{s}s")
    return " ".join(parts) or "0s"


def _session_status(eng_dir: Path) -> int:
    """Print each stored identity's session liveness using the EXISTING offline JWT-exp preflight
    (login_replay.session_preflight — zero network: it decodes the session's own `exp` claim). Opaque
    (non-JWT) sessions report UNKNOWN (liveness can't be decided offline). Returns 1 if any identity
    needs re-capture (expired/expiring), else 0 — so a caller can gate a refresh on it."""
    accts = [a for a in accounts.load_creds(eng_dir).get("accounts", []) if isinstance(a, dict) and a.get("id")]
    if not accts:
        print(ui.info("no test accounts registered — nothing to check "
                      f"(add one: redstrike accounts add {eng_dir.name} --id … or session import)"))
        return 0
    print(ui.rule(f"session liveness · {eng_dir.name}"))
    render = {
        loginmod.LIVE: ui.ok, loginmod.EXPIRING: ui.warn,
        loginmod.EXPIRED: ui.err, loginmod.UNKNOWN: ui.info,
    }
    need = 0
    for a in accts:
        pre = loginmod.session_preflight(a)  # offline — no client passed
        label = {loginmod.LIVE: "LIVE", loginmod.EXPIRING: "EXPIRING",
                 loginmod.EXPIRED: "EXPIRED", loginmod.UNKNOWN: "UNKNOWN"}.get(pre.status, pre.status.upper())
        if pre.source == "jwt-exp" and pre.seconds_left is not None:
            when = ("expired " + _fmt_duration(pre.seconds_left) + " ago") if pre.seconds_left < 0 \
                else (_fmt_duration(pre.seconds_left) + " left")
            detail = f"{label} (JWT exp, {when})"
        elif pre.status == loginmod.UNKNOWN:
            detail = f"{label} — opaque session; liveness not decidable offline"
        else:
            detail = label
        print(render.get(pre.status, ui.info)(f"{a['id']}: {detail}"))
        if pre.needs_recapture():
            need += 1
    if need:
        print(ui.warn(f"{need} identit{'y' if need == 1 else 'ies'} need re-capture — "
                      f"re-import a fresh session: redstrike session import {eng_dir.name} \"<Copy as cURL>\""))
    return 1 if need else 0


def _mask_cookie(cookie: str) -> str:
    """A non-reversible display hint for a cookie value — never the cookie itself."""
    n = len((cookie or "").strip())
    return f"set ({n} chars)" if n else "—"


def _session_import(eng_dir: Path, args) -> int:
    """Import an operator-acquired session into runtime/creds.json and (re)materialize auth.env. The
    default source is a browser 'Copy as cURL' paste; --from-burp / --from-jar import a Burp/Caido items
    export or a Mozilla cookie-jar file instead. Secrets are redacted in every echo."""
    from_burp = getattr(args, "from_burp", None)
    from_jar = getattr(args, "from_jar", None)
    if from_burp or from_jar:
        src_path = Path(from_burp or from_jar)
        if not src_path.is_file():
            print(ui.err(f"source file not found: {src_path}"))
            return 2
        text = src_path.read_text(encoding="utf-8", errors="replace")
        try:
            if from_burp:
                fields, hosts = session_sources.fields_from_burp(text, host=getattr(args, "host", None))
                default_used = f"imported from Burp/Caido export ({', '.join(hosts) or 'items'})"
            else:
                fields, hosts, _earliest = session_sources.fields_from_jar(text)
                default_used = f"imported from cookie jar ({', '.join(hosts) or 'cookies'})"
        except session_sources.SourceError as e:
            print(ui.err(str(e)))
            return 2
    else:
        if not args.curl:
            print(ui.err("session import needs the cURL string (or --from-burp / --from-jar): "
                         f"redstrike session import {eng_dir.name} \"<paste Copy as cURL>\""))
            return 2
        parsed = curlparse.parse_curl(args.curl)
        if not parsed.url:
            print(ui.err("could not find a URL in the pasted cURL — is it a browser 'Copy as cURL' string?"))
            return 2
        fields = parsed.account_fields()
        default_used = "imported from browser session (Copy as cURL)"
    if not (fields.get("cookie") or fields.get("token") or fields.get("headers") or fields.get("password")):
        print(ui.err("no session material found (no Cookie, Authorization bearer, auth header or "
                     "basic-auth) — nothing to import"))
        return 2

    acct_id = args.id or "imported"
    acct = accounts.build_account(
        id=acct_id, role=args.role or "", tenant=args.tenant or "",
        identity=args.identity or fields.get("identity", ""), auth=args.auth or "",
        status="active", used_for=args.used_for or default_used,
        password=fields.get("password", ""), token=fields.get("token", ""),
        cookie=fields.get("cookie", ""), headers=fields.get("headers") or {},
    )
    if fields.get("base_url"):
        acct["base_url"] = fields["base_url"]
    accounts.upsert(eng_dir, acct)
    accounts.materialize(eng_dir)  # keep runtime/auth.env current so the imported identity reaches executors

    print(ui.ok(f"session imported → account '{acct_id}'"))
    print(ui.kv("base_url", acct.get("base_url") or "—"))
    print(ui.kv("auth", acct.get("auth_method") or "—"))
    print(ui.kv("secret", accounts.mask_secret(acct)))  # masked last-4 / 'set' — never the raw secret
    if fields.get("cookie"):
        print(ui.kv("cookie", _mask_cookie(fields["cookie"])))
    if fields.get("token"):
        tok = fields["token"]
        print(ui.kv("bearer", f"…{tok[-4:]}" if len(tok) >= 8 else "set"))
    stored_hdrs = (acct.get("session") or {}).get("headers") or {}
    extra = [h for h in stored_hdrs if h.lower() != "authorization"]
    if extra:
        print(ui.kv("headers", f"{len(extra)} kept: {', '.join(extra)} (values redacted)"))
    print(ui.kv("creds", str(eng_dir / accounts.CREDS_REL) + "  (gitignored · never served)"))
    print(ui.kv("auth.env", "materialized for the executors (gitignored · never served)"))
    print(ui.info("verify it: redstrike session status " + eng_dir.name))
    return 0


def cmd_session(args, repo: Path) -> int:
    """`session status` — offline JWT-exp liveness of the stored session(s); `session import` — pull a
    browser 'Copy as cURL' paste into the creds store + auth.env. Both are gitignored / never served."""
    eng_dir = resolve_engagement(repo, args.engagement)
    if not eng_dir:
        print(ui.err(f"engagement '{args.engagement}' not found under {repo / 'engagements'}"))
        return 1
    if args.action == "status":
        return _session_status(eng_dir)
    return _session_import(eng_dir, args)


def _load_proxy_import(repo: Path):
    """Load scripts/proxy_import.py by path (it is a repo script, not part of the installed CLI
    package). Returns the module, or None when the repo doesn't carry it."""
    import importlib.util
    p = repo / "scripts" / "proxy_import.py"
    if not p.is_file():
        return None
    scripts_dir = str(p.parent)
    if scripts_dir not in sys.path:
        sys.path.insert(0, scripts_dir)  # so its `from atomicio import atomic_write` resolves
    spec = importlib.util.spec_from_file_location("redstrike_proxy_import", p)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def cmd_proxy(args, repo: Path) -> int:
    """`proxy import <file>` -- ingest a STATIC capture; `proxy serve` -- start the built-in
    loopback recording proxy; `proxy backfill` -- capture a recorded exchange as sealed evidence
    for a finding (receipt-backed)."""
    eng_dir = resolve_engagement(repo, args.engagement)
    if not eng_dir:
        print(ui.err(f"engagement '{args.engagement}' not found under {repo / 'engagements'}"))
        return 1
    action = getattr(args, "action", "import") or "import"
    if action == "serve":
        from .. import recording_proxy
        port = int(getattr(args, "port", 0) or 0)
        try:
            px = recording_proxy.RecordingProxy(eng_dir, port=port)
        except ValueError as e:
            print(ui.err(str(e)))
            return 2
        if not args.no_banner:
            ui.print_banner(f"recording proxy -- {eng_dir.name}")
        try:
            px.start()
        except OSError as e:
            print(ui.err(f"could not bind proxy: {e}"))
            return 1
        url = px.url
        if getattr(args, "as_json", False):
            print(json.dumps({"url": url, "state": str(px._state_path),
                              "history": str(px.history.path)}, indent=2))
        else:
            print(ui.ok(f"recording proxy listening on {url} (loopback only, scope-enforced)"))
            print(ui.kv("history", str(px.history.path)))
            print(ui.kv("state", str(px._state_path)))
            print(ui.info("route tools through it: set HTTP_PROXY/HTTPS_PROXY/RS_PROXY=" + url))
            print(ui.info("HTTPS CONNECT tunnels are recorded as opaque metadata (TLS not decrypted); "
                          "DNS-rebinding/CONNECT are scope-checked fail-closed"))
        try:
            px.serve_forever()
        except KeyboardInterrupt:
            print(ui.info("stopping recording proxy"))
        finally:
            px.stop()
        return 0
    if action == "backfill":
        from .. import recording_proxy
        eid = getattr(args, "exchange", None)
        fid = getattr(args, "finding", None)
        if not eid or not fid:
            print(ui.err("usage: redstrike proxy backfill --engagement ENG --exchange ID --finding FINDING_ID"))
            return 2
        try:
            res = recording_proxy.backfill_evidence(eng_dir, eid, fid)
        except (KeyError, ValueError, FileNotFoundError) as e:
            print(ui.err(f"backfill failed: {e}"))
            return 2
        if getattr(args, "as_json", False):
            print(json.dumps(res, indent=2))
        else:
            ev = res.get("evidence") or {}
            print(ui.ok(f"exchange {eid} captured as evidence for {fid}"))
            print(ui.kv("evidence", str(ev.get("ref"))))
            print(ui.kv("receipt", str(ev.get("receipt_id") or "(none)")))
            print(ui.kv("sha256", str(ev.get("sha256") or "")))
        return 0
    src = Path(args.file) if getattr(args, "file", None) else None
    if src is None or not src.is_file():
        print(ui.err(f"capture file not found: {src}"))
        return 2
    pim = _load_proxy_import(repo)
    if pim is None:
        print(ui.err(f"proxy_import.py not found at {repo / 'scripts' / 'proxy_import.py'}"))
        return 2
    if not args.no_banner:
        ui.print_banner(f"proxy capture import -- {eng_dir.name}")
    try:
        res = pim.import_capture(str(src), eng_dir, engagement_id=eng_dir.name)
    except ValueError as e:
        print(ui.err(f"could not import capture: {e}"))
        return 2
    except OSError as e:
        print(ui.err(f"could not read/write capture: {e}"))
        return 1
    print(ui.ok(f"imported {res['format'].upper()} capture -- {res['added']} new exchange(s) "
                f"(parsed {res['parsed']}, {res['total']} in history)"))
    print(ui.kv("http_history", str(Path(res['path'])) + "  (secrets redacted -- source=import)"))
    print(ui.info("captured loci are now coverage-tracked surface -- run/resume the engagement to hunt them "
                  "(imported requests flow through the normal gated executor + reviewer pipeline)"))
    return 0


def _load_scan_import(repo: Path):
    """Load scripts/scan_import.py by path (a repo script, not part of the installed CLI package).
    Returns the module, or None when the repo doesn't carry it."""
    import importlib.util
    p = repo / "scripts" / "scan_import.py"
    if not p.is_file():
        return None
    scripts_dir = str(p.parent)
    if scripts_dir not in sys.path:
        sys.path.insert(0, scripts_dir)  # so its `from atomicio import atomic_write` resolves
    spec = importlib.util.spec_from_file_location("redstrike_scan_import", p)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def cmd_scan(args, repo: Path) -> int:
    """`scan import <file> --engagement <dir>` — ingest a STATIC offline scanner run (nmap -oX / nuclei
    -jsonl / httpx -json / ffuf JSON) into the engagement's recon-import/. Discovered endpoints/hosts fold
    into the coverage ledger as tracked SURFACE (so the hunt must account for them); nuclei matches become
    UNVERIFIED leads the normal gated executor + reviewer re-confirm — never a finding. Only typed fields
    are read; target-authored free text is kept inert; URLs are redacted through the SAME choke point as
    the proxy-context export."""
    eng_dir = resolve_engagement(repo, args.engagement)
    if not eng_dir:
        print(ui.err(f"engagement '{args.engagement}' not found under {repo / 'engagements'}"))
        return 1
    src = Path(args.file)
    if not src.is_file():
        print(ui.err(f"scan file not found: {src}"))
        return 2
    sim = _load_scan_import(repo)
    if sim is None:
        print(ui.err(f"scan_import.py not found at {repo / 'scripts' / 'scan_import.py'}"))
        return 2
    if not args.no_banner:
        ui.print_banner(f"scan import · {eng_dir.name}")
    try:
        res = sim.import_scan(str(src), eng_dir, engagement_id=eng_dir.name)
    except ValueError as e:
        print(ui.err(f"could not import scan: {e}"))
        return 2
    except OSError as e:
        print(ui.err(f"could not read/write scan: {e}"))
        return 1
    print(ui.ok(f"imported {res['format'].upper()} scan · {res['endpoints']} endpoint(s), {res['hosts']} host(s), "
                f"{res['leads_added']} new lead(s) (of {res['leads_total']})"))
    print(ui.kv("scan_surface", str(Path(res['surface_path'])) + "  (redacted · source=scan-import)"))
    print(ui.kv("scan_leads", str(Path(res['leads_path'])) + "  (UNVERIFIED — re-confirmed by the gated pipeline)"))
    print(ui.info("discovered endpoints are now coverage-tracked surface — run/resume the engagement to hunt them; "
                  "scanner matches are leads to CONFIRM, never auto-promoted to findings"))
    return 0


def _load_program_intel(repo: Path):
    """Load scripts/program_intel.py by path (it is not part of the installed CLI package). Returns
    the module, or None when the repo doesn't carry it."""
    import importlib.util
    p = repo / "scripts" / "program_intel.py"
    if not p.is_file():
        return None
    scripts_dir = str(p.parent)
    if scripts_dir not in sys.path:
        sys.path.insert(0, scripts_dir)  # so its `from atomicio import atomic_write` resolves
    spec = importlib.util.spec_from_file_location("redstrike_program_intel", p)
    mod = importlib.util.module_from_spec(spec)
    # Register before exec: dataclass field resolution (3.10 _is_type) looks the module up in
    # sys.modules by __module__, and a module loaded purely by path would otherwise be absent.
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def cmd_program_intel(args, repo: Path) -> int:
    """Pull a bug-bounty program's PUBLIC scope/policy/disclosed-report intel into an engagement.

    READ-ONLY: the named-platform adapters only READ public program data (the operator-run fetch is a
    plain GET, or a `--source` local dump the operator downloaded). It writes program_scope.json,
    hacktivity.md, precedent.json (the read-only de-dup oracle) and program_review.md, and MERGES only
    the auto-admitted exact in-scope + out-of-scope into scope.yaml (wildcards/ambiguous assets land in
    the manual-review bucket, never auto-admitted). It NEVER submits a report or writes to a platform.
    """
    pi = _load_program_intel(repo)
    if pi is None:
        print(ui.err(f"program_intel.py not found at {repo / 'scripts' / 'program_intel.py'}"))
        return 2
    if not args.no_banner:
        ui.print_banner(f"program intel — {args.platform}:{args.handle}")

    eng_dir = resolve_engagement(repo, args.engagement)
    if eng_dir is None:
        # Allow seeding a fresh engagement (program_intel writes a minimal scope.yaml with an UNSIGNED
        # authorized_by placeholder — a launch stays refused until a human fills + signs it).
        cand = Path(args.engagement)
        eng_dir = cand if cand.is_absolute() else (repo / "engagements" / args.engagement)
        print(ui.info(f"new engagement dir: {eng_dir}"))

    try:
        provider = pi.get_provider(
            args.platform, args.handle, source=args.source,
            scope_url=args.scope_url, policy_url=args.policy_url, hacktivity_url=args.hacktivity_url)
    except ValueError as exc:
        print(ui.err(str(exc)))
        return 2

    if args.dry_run:
        # Read-only preview (surface view): collect + print, write nothing.
        try:
            scope, policy, hacktivity = pi.collect_program_intel(provider)
        except Exception as exc:  # noqa: BLE001 - never crash the operator; report it
            print(ui.err(f"program-intel fetch failed: {exc}"))
            return 1
        print(ui.rule("surface (dry-run — nothing written)"))
        print(ui.kv("scope_mode", scope.scope_mode))
        print(ui.kv("in_scope (auto-admit)", str(len(scope.in_scope))))
        for t in scope.in_scope:
            print(f"    + {t.identifier}  ({t.match})")
        print(ui.kv("out_of_scope", str(len(scope.out_of_scope))))
        print(ui.kv("needs review", str(len(scope.needs_review))))
        for t in scope.needs_review:
            print(ui.warn(f"    ? {t.identifier} — {t.review_reason}"))
        if policy and policy.conduct_rules:
            print(ui.kv("conduct rules", ", ".join(policy.conduct_rules)))
        print(ui.kv("disclosed reports", str(len(hacktivity))))
        return 0 if not scope.is_placeholder else 3

    result = pi.run(provider, eng_dir, do_merge=not args.no_merge)

    print(ui.kv("scope_mode", result["scope_mode"]))
    print(ui.kv("in_scope", f"{result['in_scope_count']} auto-admitted (exact / anchored)"))
    print(ui.kv("out_scope", str(result["out_of_scope_count"])))
    if result["needs_review_count"]:
        print(ui.warn(f"needs manual review: {result['needs_review_count']} wildcard/ambiguous asset(s) "
                      f"NOT auto-admitted — see {Path(result['program_review_md']).name}"))
    if result["conduct_rules"]:
        print(ui.kv("conduct", ", ".join(result["conduct_rules"])))
    print(ui.kv("precedent", f"{result['hacktivity_count']} disclosed report(s) → "
                             f"{Path(result['precedent_json']).name} (read-only de-dup oracle)"))

    if result["scope_mode"] == "placeholder":
        print(ui.err("FAIL-CLOSED: scope.yaml NOT merged (nothing auto-admissible / fetch failed)"))
        print(ui.err(f"  reason: {result['placeholder_reason']}"))
        print(ui.info(f"records written: {Path(result['program_scope_json']).name}, "
                      f"{Path(result['program_review_md']).name}"))
        return 3
    if result["merged_scope_yaml"]:
        print(ui.ok("scope.yaml merged (operator-owned keys preserved; review + SIGN before launch)"))
    else:
        print(ui.info("scope.yaml left unchanged (--no-merge)"))
    print(ui.info("READ-ONLY: no report was submitted and nothing was written to the platform."))
    return 0
