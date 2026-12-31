"""Live tooling commands: autonomous browser-drive, persistent scope-gated shells, and
governed MCP wiring/pins."""
from __future__ import annotations

import json
from pathlib import Path

from .. import ui
from .._common import (
    resolve_engagement, _load_repo_script,
)


def cmd_browser(args, repo: Path) -> int:
    eng_dir = resolve_engagement(repo, args.engagement)
    if not eng_dir:
        print(ui.err(f"engagement '{args.engagement}' not found under {repo / 'engagements'}"))
        return 1
    from .. import browser_backend as bb
    if args.action == "status":
        scope_json = eng_dir / "runtime" / "scope.json"
        if not scope_json.is_file():
            print(ui.err("runtime/scope.json missing -- prepare the engagement first"))
            return 2
        import json as _json
        scope = _json.loads(scope_json.read_text(encoding="utf-8"))
        st = bb.driver_status(scope=scope)
        if getattr(args, "as_json", False):
            print(_json.dumps(st, indent=2))
        else:
            print(ui.kv("backend", str(st.get("backend") or "(none configured)")))
            print(ui.kv("status", str(st.get("status"))))
            print(ui.kv("driver", str(st.get("driver"))))
            print(ui.kv("detail", str(st.get("detail") or "")))
        return 0 if st.get("available") or st.get("status") == "operator-managed" else 1
    if args.action == "drive":
        if not getattr(args, "plan", None):
            print(ui.err("usage: redstrike browser drive <eng> --plan PLAN.json "
                         "[--finding-id ID] [--approve-state-change]"))
            return 2
        plan_path = Path(args.plan)
        if not plan_path.is_file():
            print(ui.err(f"plan not found: {plan_path}"))
            return 2
        try:
            plan = json.loads(plan_path.read_text(encoding="utf-8"))
        except Exception as e:
            print(ui.err(f"could not read plan: {e}"))
            return 2
        from .. import browser_driver
        takeover = None
        if getattr(args, "takeover", False):
            takeover = browser_driver._default_takeover
        res = browser_driver.execute_plan(
            eng_dir, plan, finding_id=getattr(args, "finding_id", None),
            approve_state_change=bool(getattr(args, "approve_state_change", False)),
            operator_takeover=takeover,
        )
        if getattr(args, "as_json", False):
            print(json.dumps(res, indent=2))
        else:
            if res.get("ok"):
                print(ui.ok(f"browser drive complete -- session {res.get('session_id')}"))
                print(ui.kv("manifest", str(res.get("manifest"))))
                for ev in res.get("evidence") or []:
                    print(ui.kv("evidence", f"{ev.get('ref')}  ({ev.get('receipt_id', 'no-receipt')})"))
            else:
                print(ui.err(f"browser drive {res.get('status')}: {res.get('detail') or ''}"))
                if res.get("manifest"):
                    print(ui.kv("manifest", str(res.get("manifest"))))
        if res.get("ok"):
            return 0
        return 4 if res.get("status") in ("approval-required", "operator-declined") else 2
    return 2


def cmd_shell(args, repo: Path) -> int:
    eng_dir = resolve_engagement(repo, args.engagement)
    if not eng_dir:
        print(ui.err(f"engagement '{args.engagement}' not found under {repo / 'engagements'}"))
        return 1
    from .. import shell_session as sh
    action = args.action
    if action == "list":
        rows = sh.list_sessions(eng_dir)
        if getattr(args, "as_json", False):
            print(json.dumps(rows, indent=2))
        else:
            if not rows:
                print(ui.info("no persistent shell sessions"))
            for r in rows:
                print(ui.kv("session", f"{r.get('session_id')}  ({'alive' if r.get('alive') else 'dead'})"))
                print(ui.kv("  shell", str(r.get("shell"))))
                print(ui.kv("  cwd", str(r.get("cwd"))))
                print(ui.kv("  port", str(r.get("port"))))
        return 0
    if action == "open":
        # Container open (Phase 2): the scope-gated broker runs INSIDE a hardened container,
        # published to host loopback only; the existing run/send/expect verbs drive it transparently
        # and `shell close` tears the container down. --interactive opens a pty (send/expect) broker.
        if bool(getattr(args, "container", False)):
            try:
                res = sh.open_container_session(
                    eng_dir, session_id=getattr(args, "session_id", None),
                    image=getattr(args, "image", None),
                    host_port=int(getattr(args, "host_port", 0) or 0) or None,
                    interactive=bool(getattr(args, "interactive", False)),
                    buf_cap=int(getattr(args, "buf_cap", 0) or 0),
                    env_file=getattr(args, "env_file", None) or None,
                    provider_hosts=list(getattr(args, "provider_host", None) or []),
                    allow_unrestricted_egress=bool(getattr(args, "allow_unrestricted_egress", False)),
                    egress_subnet=getattr(args, "egress_subnet", None) or None,
                    operator=getattr(args, "operator", "") or "")
            except (FileNotFoundError, ValueError, RuntimeError, TimeoutError) as e:
                print(ui.err(str(e)))
                return 2
            if getattr(args, "as_json", False):
                print(json.dumps(res, indent=2))
            else:
                c = res.get("container") or {}
                print(ui.ok(f"container shell session {res['session_id']} opened "
                            f"(broker in container; loopback 127.0.0.1:{res.get('port')}, scope-gated)"))
                print(ui.kv("container", str(c.get("name"))))
                print(ui.kv("image", str(c.get("image"))))
                egr = c.get("egress") or {}
                if egr.get("enforced"):
                    print(ui.kv("egress", f"ENFORCED on {egr.get('network')} "
                                f"({egr.get('subnet')}; {egr.get('allowed_count')} allowed dests; "
                                f"nft table {egr.get('table')})"))
                elif egr.get("override"):
                    print(ui.warn(f"egress NOT enforced -- audited override recorded "
                                  f"({egr.get('reason')}); the container can egress anywhere"))
                if bool(getattr(args, "interactive", False)):
                    print(ui.info("drive it: redstrike shell expect/send <eng> --session " +
                                  str(res["session_id"])))
                else:
                    print(ui.info("run: redstrike shell run <eng> --session " +
                                  str(res["session_id"]) + " --command '<cmd>'"))
                print(ui.info("close (tears the container down): redstrike shell close <eng> "
                              "--session " + str(res["session_id"])))
            return 0
        # Interactive (pty) open runs an initial, scope-gated tool and keeps the session alive for
        # send/expect (POSIX only; on Windows open_interactive returns status 'unavailable').
        if bool(getattr(args, "interactive", False)):
            cmd = getattr(args, "shell_command", None)
            if not cmd:
                print(ui.err("usage: redstrike shell open <eng> --interactive --command '<tool>'"))
                return 2
            try:
                res = sh.open_interactive(
                    eng_dir, cmd, session_id=getattr(args, "session_id", None),
                    buf_cap=int(getattr(args, "buf_cap", 0) or 0),
                    gate=not bool(getattr(args, "no_gate", False)),
                    defer=not bool(getattr(args, "allow_defer", False)))
            except (FileNotFoundError, ValueError) as e:
                print(ui.err(str(e)))
                return 2
            if getattr(args, "as_json", False):
                print(json.dumps(res, indent=2))
            elif res.get("ok"):
                print(ui.ok(f"interactive shell session {res['session_id']} opened "
                            f"(pty, scope-gated; loopback 127.0.0.1:{res.get('port')})"))
                if res.get("initial_output"):
                    print(res["initial_output"], end="")
                print(ui.info("drive it: redstrike shell expect/send <eng> --session " +
                              str(res["session_id"])))
            else:
                print(ui.err(f"interactive shell {res.get('status')}: {res.get('reason') or ''}"))
            if res.get("ok"):
                return 0
            return 2 if res.get("status") in ("denied", "deferred") else 3
        try:
            st = sh.open_session(eng_dir, session_id=getattr(args, "session_id", None))
        except (FileNotFoundError, ValueError, RuntimeError, TimeoutError) as e:
            print(ui.err(str(e)))
            return 2
        if getattr(args, "as_json", False):
            print(json.dumps(st, indent=2))
        else:
            print(ui.ok(f"persistent shell session {st['session_id']} opened "
                        f"(loopback 127.0.0.1:{st['port']}, scope-gated)"))
            print(ui.kv("shell", str(st.get("shell"))))
            print(ui.kv("cwd", str(st.get("cwd"))))
            print(ui.info("run: redstrike shell run <eng> --session " + str(st["session_id"]) +
                          " --command '<cmd>'"))
        return 0
    if action == "close":
        sid = getattr(args, "session_id", None)
        if not sid:
            print(ui.err("--session is required for `shell close`"))
            return 2
        res = sh.close_session(eng_dir, sid)
        print(json.dumps(res, indent=2) if getattr(args, "as_json", False)
              else ui.ok(f"closed shell session {sid}"))
        return 0
    if action == "run":
        sid = getattr(args, "session_id", None)
        cmd = getattr(args, "shell_command", None)
        if not sid or not cmd:
            print(ui.err("usage: redstrike shell run <eng> --session ID --command '<cmd>'"))
            return 2
        res = sh.run_command(eng_dir, sid, cmd, timeout=float(getattr(args, "timeout", 30.0)),
                             gate=not bool(getattr(args, "no_gate", False)),
                             defer=not bool(getattr(args, "allow_defer", False)))
        if getattr(args, "as_json", False):
            print(json.dumps(res, indent=2))
        else:
            if res.get("ok"):
                print(res.get("output") or "", end="")
            else:
                print(ui.err(f"shell command {res.get('status')}: {res.get('reason') or ''}"))
        if res.get("ok"):
            return 0
        return 2 if res.get("status") in ("denied", "deferred") else 3
    if action == "expect":
        sid = getattr(args, "session_id", None)
        if not sid:
            print(ui.err("usage: redstrike shell expect <eng> --session ID [--pattern RE] "
                         "[--idle-timeout S] [--timeout S]"))
            return 2
        res = sh.expect_output(eng_dir, sid, pattern=getattr(args, "pattern", None),
                               idle_timeout=float(getattr(args, "idle_timeout", 2.0)),
                               timeout=float(getattr(args, "timeout", 30.0)))
        if getattr(args, "as_json", False):
            print(json.dumps(res, indent=2))
        else:
            print(res.get("output") or "", end="")
            if not res.get("ok"):
                print(ui.err(f"expect {res.get('status')}: {res.get('reason') or ''}"))
            else:
                print(ui.info(f"[expect: {res.get('status')}"
                              f"{' matched' if res.get('matched') else ''}"
                              f"{'; output truncated' if res.get('truncated') else ''}]"))
        return 0 if res.get("ok") else 3
    if action == "send":
        sid = getattr(args, "session_id", None)
        data = getattr(args, "data", None)
        if not sid or data is None:
            print(ui.err("usage: redstrike shell send <eng> --session ID --data '<keys>' [--newline]"))
            return 2
        res = sh.send_input(eng_dir, sid, data, append_newline=bool(getattr(args, "newline", False)),
                            read_timeout=float(getattr(args, "read_timeout", 0.2)))
        if getattr(args, "as_json", False):
            print(json.dumps(res, indent=2))
        else:
            print(res.get("output") or "", end="")
            if not res.get("ok"):
                print(ui.err(f"send {res.get('status')}: {res.get('reason') or ''}"))
        return 0 if res.get("ok") else 3
    return 2


def cmd_mcp(args, repo: Path) -> int:
    eng_dir = resolve_engagement(repo, args.engagement)
    if not eng_dir:
        print(ui.err(f"engagement '{args.engagement}' not found under {repo / 'engagements'}"))
        return 1
    if (getattr(args, "action", "status") or "status") == "serve":
        # stdio MCP server: stdout is reserved for JSON-RPC, so serve fails closed inside mcp_server
        # (which reports any missing/invalid scope to stderr and exits 2 without writing to stdout).
        from .. import mcp_server
        return mcp_server.serve_stdio(
            eng_dir, repo, allow_write=bool(getattr(args, "allow_write", False)),
            audit_file=getattr(args, "audit_file", None) or None,
        )
    scope_json = eng_dir / "runtime" / "scope.json"
    if not scope_json.is_file():
        print(ui.err("runtime/scope.json missing -- prepare the engagement first"))
        return 2
    from .. import mcp_wiring
    try:
        proj = json.loads(scope_json.read_text(encoding="utf-8"))
    except Exception as e:
        print(ui.err(f"could not read scope projection: {e}"))
        return 2
    action = getattr(args, "action", "status") or "status"
    mp = _load_repo_script(repo, "scripts/mcp_pin.py", "rs_cli_mcp_pin")
    if action in ("pin", "approve") and mp is None:
        print(ui.err(f"mcp_pin.py not found at {repo / 'scripts' / 'mcp_pin.py'}"))
        return 2
    tools_doc = None
    if getattr(args, "tools_file", None):
        try:
            tools_doc = json.loads(Path(args.tools_file).read_text(encoding="utf-8"))
        except Exception as e:
            print(ui.err(f"could not read --tools-file: {e}"))
            return 2
    if action == "pin":
        tools_by_server = None
        if tools_doc is not None:
            if not getattr(args, "server", None):
                print(ui.err("--server is required with --tools-file"))
                return 2
            tools_by_server = {args.server: tools_doc}
        try:
            pin_doc = mp.write_pin(eng_dir, proj, tools_by_server=tools_by_server,
                                   approve_tools=True, actor=getattr(args, "actor", None) or "operator")
        except (ValueError, KeyError, OSError) as e:
            print(ui.err(f"mcp pin failed: {e}"))
            return 2
        out = {"pin_path": str(mp.pin_path(eng_dir)),
               "servers": sorted((pin_doc.get("servers") or {}).keys())}
        if getattr(args, "as_json", False):
            print(json.dumps(out, indent=2))
        else:
            print(ui.ok(f"MCP pin written: {len(out['servers'])} server(s) -> {out['pin_path']}"))
        return 0
    if action == "approve":
        server = getattr(args, "server", None)
        if not server:
            print(ui.err("--server is required for `mcp approve`"))
            return 2
        try:
            entry = mp.approve_server(eng_dir, server, tools_doc=tools_doc,
                                      actor=getattr(args, "actor", None) or "operator",
                                      note=getattr(args, "note", "") or "")
        except (ValueError, KeyError, OSError) as e:
            print(ui.err(f"mcp approve failed: {e}"))
            return 2
        out = {"server": server, "approved_sha256": entry.get("approved_sha256"),
               "approved_at": entry.get("approved_at"), "approved_by": entry.get("approved_by")}
        if getattr(args, "as_json", False):
            print(json.dumps(out, indent=2))
        else:
            print(ui.ok(f"MCP server {server!r} approved -> {out['approved_sha256']}"))
        return 0
    doc = mcp_wiring.describe(proj)
    if mp is not None:
        try:
            doc["pin"] = mp.verify_pin(eng_dir, proj)
        except Exception:  # noqa: BLE001
            pass
    if getattr(args, "as_json", False):
        print(json.dumps(doc, indent=2))
    else:
        print(ui.rule("governed MCP wiring"))
        print(ui.kv("governed servers", ", ".join(doc["governed"]) or "(none -- deny-all / isolated)"))
        print(ui.kv("claude-code", doc["claude"]))
        print(ui.kv("opencode", doc["opencode"]))
        print(ui.kv("codex", doc["codex"]))
        pin = doc.get("pin")
        if isinstance(pin, dict):
            msg = mp.format_drift(pin) if mp is not None else str(pin.get("reason") or "")
            if pin.get("present") and pin.get("ok"):
                print(ui.ok(f"MCP pin: {msg}"))
            elif pin.get("present") or pin.get("servers_declared"):
                print(ui.warn(f"MCP pin: {msg}"))
            else:
                print(ui.info("MCP pin: none (no governed MCP servers)"))
    return 0
