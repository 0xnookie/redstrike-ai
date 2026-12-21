#!/usr/bin/env python3
"""mcp_pin.py -- P3 MCP server-definition + tool-descriptor pinning with re-approval on change.

The P1.5 governed MCP allowlist limits WHICH servers may load, but not WHAT those servers are or
what tool descriptions/schemas they advertise later. A compromised or swapped MCP server (or a
target-influenced tool description) can change the tools the model is offered after allowlisting.

This module pins, per engagement, into ``<engagement>/runtime/mcp_pin.json``:

  * a sha256 fingerprint of every governed server config (stdio command/args/env or HTTP url/headers;
    only the HASH is stored -- never secret values);
  * a sha256 of each server's tool descriptors (``name`` + ``description`` + ``inputSchema``), read
    from the operator/agent-supplied snapshot ``<engagement>/runtime/mcp_tools/<server>.json``
    (JSON: a list of tool objects or ``{"tools": [...]}``);
  * an explicit APPROVAL hash per server. The engagement-start pin approves the initial tool
    descriptors; any later change to the server config OR to a tool description/schema is DRIFT and
    requires an explicit operator re-approval (``redstrike mcp approve``).

``verify_completion.py`` checks the pin when the file exists (warn mid-hunt, HARD once the gates
arm) and ``launch.prepare_runtime`` pins at engagement start / surfaces drift on resume. With no
governed MCP servers (the default deny-all), the module is a no-op and writes no pin file.

Stdlib only. CLI:
  python scripts/mcp_pin.py show   --engagement <dir> [--json]
  python scripts/mcp_pin.py pin    --engagement <dir> [--server NAME --tools-file FILE] [--actor A]
  python scripts/mcp_pin.py approve --engagement <dir> --server NAME [--tools-file FILE] [--actor A]
  python scripts/mcp_pin.py verify --engagement <dir> [--json]
"""
from __future__ import annotations

import argparse
import datetime as _dt
import hashlib
import json
import os
import re
import sys
import tempfile
from pathlib import Path
from urllib.parse import urlsplit

SCHEMA_VERSION = 1
PIN_REL = "runtime/mcp_pin.json"
TOOLS_DIR_REL = "runtime/mcp_tools"
_SERVER_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


def _utcnow() -> str:
    return _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def pin_path(engagement_dir) -> Path:
    return Path(engagement_dir) / PIN_REL


def tools_dir(engagement_dir) -> Path:
    return Path(engagement_dir) / TOOLS_DIR_REL


def _atomic_write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
        os.replace(tmp, path)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _canonical_json(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _sha256_obj(obj) -> str:
    return hashlib.sha256(_canonical_json(obj)).hexdigest()


def _normalize_servers(raw) -> dict:
    """Mirror redstrike_cli.scope.normalize_mcp_servers (kept local so this script is standalone)."""
    if not isinstance(raw, dict):
        return {}
    out: dict = {}
    for name, spec in raw.items():
        n = str(name or "").strip()
        if not n or not isinstance(spec, dict):
            continue
        if str(spec.get("command") or "").strip():
            cfg = {"command": str(spec["command"]).strip()}
            args = spec.get("args")
            if isinstance(args, (list, tuple)):
                cfg["args"] = [str(a) for a in args]
            env = spec.get("env")
            if isinstance(env, dict):
                cfg["env"] = {str(k): str(v) for k, v in env.items() if str(k or "").strip()}
            out[n] = cfg
            continue
        typ = str(spec.get("type") or "").strip().lower()
        url = str(spec.get("url") or "").strip()
        if typ in ("http", "sse") and url:
            cfg = {"type": typ, "url": url}
            headers = spec.get("headers")
            if isinstance(headers, dict):
                cfg["headers"] = {str(k): str(v) for k, v in headers.items() if str(k or "").strip()}
            out[n] = cfg
    return out


def servers_from_scope(engagement_dir, scope_or_proj=None) -> dict:
    """Governed MCP server specs for an engagement: from the passed projection, else runtime/scope.json,
    else scope.yaml via the CLI's bundled reader. Never raises."""
    try:
        if isinstance(scope_or_proj, dict):
            return _normalize_servers(scope_or_proj.get("mcp_servers"))
        eng = Path(engagement_dir)
        sj = eng / "runtime" / "scope.json"
        if sj.is_file():
            try:
                doc = json.loads(sj.read_text(encoding="utf-8"))
                return _normalize_servers(doc.get("mcp_servers"))
            except Exception:
                pass
        sy = eng / "scope.yaml"
        if sy.is_file():
            try:
                repo = Path(__file__).resolve().parent.parent
                cli = str(repo / "cli")
                if cli not in sys.path:
                    sys.path.insert(0, cli)
                from redstrike_cli import scope as scopemod  # type: ignore
                from redstrike_cli import yamlio  # type: ignore
                raw = yamlio.load(sy)
                return _normalize_servers((raw or {}).get("mcp_servers"))
            except Exception:
                pass
    except Exception:
        pass
    return {}


def server_fingerprint(spec: dict) -> str:
    return _sha256_obj(spec or {})


def server_summary(spec: dict) -> dict:
    """Non-secret summary stored alongside the fingerprint (never env/header values)."""
    if spec.get("command"):
        cmd = str(spec.get("command") or "")
        base = cmd.replace("\\", "/").rsplit("/", 1)[-1]
        return {"transport": "stdio", "command": base, "args_count": len(spec.get("args") or [])}
    url = str(spec.get("url") or "")
    host = ""
    try:
        host = urlsplit(url).hostname or ""
    except Exception:
        host = ""
    return {"transport": str(spec.get("type") or "http"), "host": host}


def normalize_tools(doc) -> list[dict] | None:
    """Normalize a tool-descriptor document to a sorted list of {name, description, inputSchema}."""
    if doc is None:
        return None
    if isinstance(doc, dict):
        if isinstance(doc.get("tools"), list):
            tools = doc.get("tools")
        elif doc.get("name"):
            tools = [doc]
        else:
            tools = []
    elif isinstance(doc, list):
        tools = doc
    else:
        return None
    out = []
    for item in tools:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or "").strip()
        if not name:
            continue
        schema = item.get("inputSchema", item.get("input_schema", item.get("schema", {})))
        if schema is None:
            schema = {}
        out.append({
            "name": name,
            "description": str(item.get("description") or ""),
            "inputSchema": schema,
        })
    out.sort(key=lambda t: (t["name"], t["description"]))
    return out


def tools_fingerprint(doc) -> dict | None:
    tools = normalize_tools(doc)
    if tools is None:
        return None
    return {"sha256": _sha256_obj(tools), "count": len(tools),
            "names": [t["name"] for t in tools]}


def _snapshot_path(engagement_dir, server: str) -> Path:
    s = str(server or "").strip()
    if not _SERVER_NAME_RE.match(s):
        raise ValueError(f"invalid MCP server name for a tool snapshot: {server!r}")
    return tools_dir(engagement_dir) / f"{s}.json"


def write_tool_snapshot(engagement_dir, server: str, doc) -> dict:
    """Persist a normalized tool-descriptor snapshot under runtime/mcp_tools/<server>.json."""
    tools = normalize_tools(doc)
    if tools is None:
        raise ValueError("unrecognized tool-descriptor document (expected list or {tools:[...]})")
    p = _snapshot_path(engagement_dir, server)
    payload = {"version": SCHEMA_VERSION, "server": str(server), "tools": tools}
    _atomic_write(p, json.dumps(payload, indent=2, sort_keys=True) + "\n")
    info = tools_fingerprint(payload)
    return {"server": str(server), "path": str(p), "sha256": info["sha256"],
            "count": info["count"], "names": info["names"]}


def read_tool_snapshot(engagement_dir, server: str):
    try:
        p = _snapshot_path(engagement_dir, server)
    except ValueError:
        return None
    if not p.is_file():
        return None
    try:
        doc = json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return None
    return normalize_tools(doc)


def load_pin(engagement_dir):
    p = pin_path(engagement_dir)
    if not p.is_file():
        return None
    try:
        doc = json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return None
    if not isinstance(doc, dict) or not isinstance(doc.get("servers"), dict):
        return None
    return doc


def write_pin(engagement_dir, scope_or_proj=None, *, tools_by_server: dict | None = None,
              approve_tools: bool = True, actor: str = "", now: str | None = None) -> dict:
    """Write/refresh the MCP pin for the engagement's currently declared governed servers.

    Explicit operator action (or engagement-start creation). With ``approve_tools=True`` the current
    tool descriptors become the APPROVED baseline; without it, approvals are only preserved when the
    server config AND tool fingerprint are unchanged."""
    eng = Path(engagement_dir).resolve()
    servers = servers_from_scope(eng, scope_or_proj)
    for name, doc in (tools_by_server or {}).items():
        write_tool_snapshot(eng, name, doc)
    old = load_pin(eng) or {}
    old_servers = old.get("servers") if isinstance(old.get("servers"), dict) else {}
    ts = now or _utcnow()
    entries: dict = {}
    for name in sorted(servers):
        spec = servers[name]
        fp = server_fingerprint(spec)
        tdoc = read_tool_snapshot(eng, name)
        tinfo = tools_fingerprint(tdoc) if tdoc is not None else None
        entry = {
            "config_sha256": fp,
            "summary": server_summary(spec),
            "tools_sha256": tinfo["sha256"] if tinfo else None,
            "tool_names": tinfo["names"] if tinfo else [],
            "tools_count": tinfo["count"] if tinfo else 0,
            "approved_sha256": None,
            "approved_at": None,
            "approved_by": None,
        }
        prev = old_servers.get(name) if isinstance(old_servers.get(name), dict) else {}
        if (prev.get("config_sha256") == fp and prev.get("tools_sha256") == entry["tools_sha256"]
                and prev.get("approved_sha256")):
            entry["approved_sha256"] = prev["approved_sha256"]
            entry["approved_at"] = prev.get("approved_at")
            entry["approved_by"] = prev.get("approved_by")
        elif approve_tools and tinfo is not None:
            entry["approved_sha256"] = tinfo["sha256"]
            entry["approved_at"] = ts
            entry["approved_by"] = actor or "mcp-pin"
        entries[name] = entry
    doc = {
        "version": SCHEMA_VERSION,
        "engagement": eng.name,
        "created_at": old.get("created_at") or ts,
        "updated_at": ts,
        "servers": entries,
    }
    _atomic_write(pin_path(eng), json.dumps(doc, indent=2, sort_keys=True) + "\n")
    return doc


def approve_server(engagement_dir, server: str, *, tools_doc=None, actor: str = "",
                   note: str = "", now: str | None = None) -> dict:
    """Explicitly re-approve one server's current config + tool descriptors (writes the pin)."""
    eng = Path(engagement_dir).resolve()
    pin = load_pin(eng)
    if pin is None:
        raise ValueError("no MCP pin exists yet (run `redstrike mcp pin` first)")
    s = str(server or "").strip()
    if s not in (pin.get("servers") or {}):
        raise KeyError(f"server {s!r} is not in the MCP pin")
    if tools_doc is not None:
        write_tool_snapshot(eng, s, tools_doc)
    tdoc = read_tool_snapshot(eng, s)
    tinfo = tools_fingerprint(tdoc) if tdoc is not None else None
    ts = now or _utcnow()
    entry = pin["servers"][s]
    if tinfo is not None:
        entry["tools_sha256"] = tinfo["sha256"]
        entry["tool_names"] = tinfo["names"]
        entry["tools_count"] = tinfo["count"]
        entry["approved_sha256"] = tinfo["sha256"]
    elif entry.get("tools_sha256"):
        entry["approved_sha256"] = entry["tools_sha256"]
    else:
        entry["approved_sha256"] = None
    entry["approved_at"] = ts
    entry["approved_by"] = actor or "operator"
    if note:
        entry["approval_note"] = str(note)
    pin["updated_at"] = ts
    _atomic_write(pin_path(eng), json.dumps(pin, indent=2, sort_keys=True) + "\n")
    return entry


def verify_pin(engagement_dir, scope_or_proj=None) -> dict:
    """Compare current MCP server configs + tool descriptors + approvals against the pin."""
    eng = Path(engagement_dir).resolve()
    servers = servers_from_scope(eng, scope_or_proj)
    pin = load_pin(eng)
    if pin is None:
        return {
            "present": False, "ok": not servers, "servers_declared": sorted(servers),
            "drift": [], "needs_approval": [], "servers": {},
            "reason": ("no MCP pin (legacy engagement or no governed MCP servers)"
                       if not servers else
                       "governed MCP servers are declared but runtime/mcp_pin.json is absent"),
        }
    pinned = pin.get("servers") if isinstance(pin.get("servers"), dict) else {}
    drift: list[dict] = []
    needs_approval: list[str] = []
    per_server: dict = {}
    for name in sorted(set(pinned) | set(servers)):
        if name not in servers:
            drift.append({"server": name, "status": "removed"})
            continue
        cur_fp = server_fingerprint(servers[name])
        if name not in pinned:
            drift.append({"server": name, "status": "added"})
            per_server[name] = {"config_sha256": cur_fp, "status": "added"}
            continue
        pentry = pinned[name] if isinstance(pinned.get(name), dict) else {}
        status = "ok"
        if cur_fp != pentry.get("config_sha256"):
            drift.append({"server": name, "status": "config-changed"})
            status = "config-changed"
        tdoc = read_tool_snapshot(eng, name)
        tinfo = tools_fingerprint(tdoc) if tdoc is not None else None
        cur_tools = tinfo["sha256"] if tinfo else None
        pinned_tools = pentry.get("tools_sha256")
        if cur_tools != pinned_tools:
            if pinned_tools and cur_tools:
                st = "tools-changed"
            elif cur_tools:
                st = "tools-added"
            else:
                st = "tools-removed"
            drift.append({"server": name, "status": st})
            if status == "ok":
                status = st
        if cur_tools and pentry.get("approved_sha256") != cur_tools:
            needs_approval.append(name)
            if status == "ok":
                status = "needs-approval"
        per_server[name] = {
            "config_sha256": cur_fp,
            "tools_sha256": cur_tools,
            "approved_sha256": pentry.get("approved_sha256"),
            "status": status,
        }
    ok = not drift and not needs_approval
    if ok:
        reason = f"MCP pin verified: {len(pinned)} server(s) match their pinned configs and approved tools"
    else:
        bits = []
        if drift:
            bits.append("drift: " + ", ".join(f"{d['server']}({d['status']})" for d in drift[:8]))
        if needs_approval:
            bits.append("re-approval required: " + ", ".join(needs_approval[:8]))
        reason = "MCP pin CHANGED -- " + "; ".join(bits)
    return {
        "present": True, "ok": ok, "servers_declared": sorted(servers),
        "drift": drift, "needs_approval": needs_approval, "servers": per_server,
        "pinned_at": pin.get("created_at"), "updated_at": pin.get("updated_at"),
        "file_count": len(pinned), "reason": reason,
    }


def format_drift(result: dict) -> str:
    if not result.get("present"):
        return str(result.get("reason") or "no MCP pin")
    if result.get("ok"):
        return str(result.get("reason") or "MCP pin verified")
    return str(result.get("reason") or "MCP pin drift")


def ensure_at_start(engagement_dir, scope_or_proj=None) -> dict:
    """Engagement-start hook: pin governed MCP servers if present and unpinned; else verify drift.
    With no governed servers (default deny-all) this is a no-op and writes no pin file."""
    eng = Path(engagement_dir).resolve()
    servers = servers_from_scope(eng, scope_or_proj)
    if pin_path(eng).is_file():
        res = verify_pin(eng, scope_or_proj)
        return {"created": False, "ok": bool(res.get("ok")),
                "warning": "" if res.get("ok") else format_drift(res),
                "pin_path": str(pin_path(eng)), "result": res}
    if not servers:
        return {"created": False, "ok": True, "warning": "", "pin_path": str(pin_path(eng)),
                "skipped": True, "result": verify_pin(eng, scope_or_proj)}
    doc = write_pin(eng, scope_or_proj, approve_tools=True, actor="engagement-start-pin")
    return {"created": True, "ok": True, "warning": "", "pin_path": str(pin_path(eng)),
            "server_count": len(doc.get("servers") or {}),
            "result": verify_pin(eng, scope_or_proj)}


def _read_json_file(path) -> object:
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except Exception as e:
        raise ValueError(f"could not read JSON file {path}: {type(e).__name__}") from e


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Pin governed MCP server configs + tool descriptors (P3).")
    ap.add_argument("action", choices=["show", "pin", "approve", "verify"])
    ap.add_argument("--engagement", required=True)
    ap.add_argument("--server", default="")
    ap.add_argument("--tools-file", default="", help="JSON tool-descriptor export (list or {tools:[...]})")
    ap.add_argument("--actor", default="")
    ap.add_argument("--note", default="")
    ap.add_argument("--json", action="store_true", dest="as_json")
    args = ap.parse_args(argv)
    eng = Path(args.engagement)
    if not eng.is_dir():
        print(f"error: engagement dir not found: {eng}", file=sys.stderr)
        return 2
    try:
        if args.action == "show":
            pin = load_pin(eng)
            res = verify_pin(eng)
            out = {"pin": pin, "verify": res}
            print(json.dumps(out, indent=2) if args.as_json else format_drift(res))
            return 0
        if args.action == "verify":
            res = verify_pin(eng)
            print(json.dumps(res, indent=2) if args.as_json else format_drift(res))
            return 0 if res.get("ok") else 3
        if args.action == "pin":
            tools_by_server = None
            if args.tools_file:
                if not args.server:
                    print("error: --server is required with --tools-file", file=sys.stderr)
                    return 2
                tools_by_server = {args.server: _read_json_file(args.tools_file)}
            doc = write_pin(eng, tools_by_server=tools_by_server, approve_tools=True,
                            actor=args.actor or "operator")
            out = {"pin_path": str(pin_path(eng)), "servers": sorted((doc.get("servers") or {}).keys())}
            print(json.dumps(out, indent=2) if args.as_json else
                  f"MCP pin written: {len(out['servers'])} server(s) -> {out['pin_path']}")
            return 0
        if args.action == "approve":
            if not args.server:
                print("error: --server is required for approve", file=sys.stderr)
                return 2
            tools_doc = _read_json_file(args.tools_file) if args.tools_file else None
            entry = approve_server(eng, args.server, tools_doc=tools_doc, actor=args.actor,
                                   note=args.note)
            out = {"server": args.server, "approved_sha256": entry.get("approved_sha256"),
                   "approved_at": entry.get("approved_at"), "approved_by": entry.get("approved_by")}
            print(json.dumps(out, indent=2) if args.as_json else
                  f"MCP server {args.server!r} approved -> {out['approved_sha256']}")
            return 0
    except (ValueError, KeyError, OSError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
