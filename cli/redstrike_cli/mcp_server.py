"""Scoped, audited MCP server over stdio for one engagement.

`redstrike mcp serve <engagement>` speaks newline-delimited JSON-RPC 2.0 (the MCP stdio transport) and exposes
a small read-only-by-default tool surface over the engagement's existing artifacts. It is a governance
boundary, not a new scanner:

  * every tool call requires a valid ``runtime/scope.json``; missing/invalid scope fails closed;
  * target inputs are classified with the same scope gate rules as the PreToolUse hook
    (most-specific-match-wins; out-of-scope/unknown are refused, and a closed window denies active targets);
  * every call is appended to ``runtime/mcp_server_audit.jsonl`` (argument values are fingerprinted and
    redacted, never logged raw);
  * tools are read-only by default. ``--allow-write`` adds only a local, audited note-append tool that writes
    inside the engagement runtime and never touches a target or governance file.
"""
from __future__ import annotations

import datetime as _dt
import hashlib
import json
import subprocess
import sys
import time
from pathlib import Path

from . import __version__, audit as auditmod
from .hooks import scope_gate

PROTOCOL_VERSION = "2024-11-05"
SUPPORTED_PROTOCOLS = ("2024-11-05", "2025-03-26", "2025-06-18")
AUDIT_REL = "runtime/mcp_server_audit.jsonl"
NOTES_REL = "runtime/mcp_notes.jsonl"
MAX_LIMIT = 200
DEFAULT_LIMIT = 50
REPORT_EXCERPT_CHARS = 20000
VERIFY_TIMEOUT_SECONDS = 120
_SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0, "informational": 0}


class McpToolError(Exception):
    def __init__(self, code: str, message: str, extra: dict | None = None):
        super().__init__(message)
        self.code = code
        self.message = message
        self.extra = extra or {}


def _now_iso() -> str:
    return _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str).encode("utf-8")


def _redact_obj(obj):
    if isinstance(obj, str):
        return auditmod.redact_text(obj)
    if isinstance(obj, list):
        return [_redact_obj(x) for x in obj]
    if isinstance(obj, dict):
        return {str(k): _redact_obj(v) for k, v in obj.items()}
    return obj


def _tool_def(name: str, description: str, properties: dict | None = None, required: list | None = None) -> dict:
    return {
        "name": name,
        "description": description,
        "inputSchema": {
            "type": "object",
            "properties": properties or {},
            "required": required or [],
            "additionalProperties": False,
        },
    }


_READONLY_TOOLS = [
    _tool_def(
        "redstrike_scope",
        "Return the engagement's authorization scope (in/out domains, CIDRs, URLs), window status, rules, and "
        "scope projection metadata. Read-only; never contacts a target.",
    ),
    _tool_def(
        "redstrike_policy",
        "Return the MCP server's security policy: read-only default, scope enforcement, fail-closed behavior, "
        "audit log location, tool list, and limits.",
    ),
    _tool_def(
        "redstrike_status",
        "Summarize the engagement: scope window, findings counts by severity/status, report/exports presence, "
        "and coverage ledger summary when present. Read-only.",
    ),
    _tool_def(
        "redstrike_findings",
        "List engagement findings (newest artifacts on disk), optionally filtered by severity and status. "
        "Read-only; composite kill-chains are excluded unless include_composite=true.",
        properties={
            "severity": {"type": "string", "enum": ["critical", "high", "medium", "low", "info"]},
            "status": {"type": "string"},
            "limit": {"type": "integer", "minimum": 1, "maximum": MAX_LIMIT, "default": DEFAULT_LIMIT},
            "include_composite": {"type": "boolean", "default": False},
        },
    ),
    _tool_def(
        "redstrike_finding",
        "Return one finding's full details (evidence refs, reproduction, review verdict) by id. Read-only.",
        properties={"id": {"type": "string"}},
        required=["id"],
    ),
    _tool_def(
        "redstrike_check_target",
        "Classify a target URL/host against the engagement scope and window using the same rules as the scope "
        "gate. Returns allowed=true only when every extracted host is in scope and the window is open. "
        "Pure policy check; never makes a network request.",
        properties={"target": {"type": "string"}},
        required=["target"],
    ),
    _tool_def(
        "redstrike_verify",
        "Run the deterministic completion gate (verify_completion.py) and coverage ledger validation for this "
        "engagement. Read-only; bounded by a timeout.",
    ),
    _tool_def(
        "redstrike_report",
        "Return the engagement report markdown (bounded excerpt, secrets redacted) plus paths to its rendered "
        "HTML/PDF and SARIF/JUnit exports. Read-only.",
        properties={"excerpt": {"type": "boolean", "default": True}},
    ),
]

_WRITE_TOOL = _tool_def(
    "redstrike_note_append",
    "Append an operator/agent note to this engagement's runtime/mcp_notes.jsonl. Only available with "
    "--allow-write. Notes are secret-redacted and capped at 4000 characters; an optional target must be "
    "in scope with an open window.",
    properties={
        "note": {"type": "string"},
        "target": {"type": "string"},
    },
    required=["note"],
)


def _read_json(path: Path):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001
        return None


def _fmt_window(scope: dict, now: _dt.datetime) -> dict:
    win = scope.get("window") or {}
    denial = scope_gate.window_denial(scope, now)
    return {
        "start": str(win.get("start") or ""),
        "end": str(win.get("end") or ""),
        "open": denial is None,
        "reason": denial or "window open",
    }


class McpServer:
    """One engagement's scoped MCP server (protocol handling is separate from the stdio loop)."""

    def __init__(self, engagement_dir: str | Path, repo: str | Path, *,
                 allow_write: bool = False, audit_file: str | Path | None = None,
                 clock=None, verify_timeout: int = VERIFY_TIMEOUT_SECONDS):
        self.eng = Path(engagement_dir).resolve()
        self.repo = Path(repo).resolve()
        self.allow_write = bool(allow_write)
        self.audit_path = Path(audit_file).expanduser().resolve() if audit_file else self.eng / AUDIT_REL
        self.clock = clock or (lambda: _dt.datetime.now(_dt.timezone.utc))
        self.verify_timeout = int(verify_timeout)
        self.client_info: dict = {}
        self._handlers = {
            "redstrike_scope": self._tool_scope,
            "redstrike_policy": self._tool_policy,
            "redstrike_status": self._tool_status,
            "redstrike_findings": self._tool_findings,
            "redstrike_finding": self._tool_finding,
            "redstrike_check_target": self._tool_check_target,
            "redstrike_verify": self._tool_verify,
            "redstrike_report": self._tool_report,
        }
        if self.allow_write:
            self._handlers["redstrike_note_append"] = self._tool_note_append

    # ----------------------------- tools + scope ----------------------------- #
    def tools(self) -> list[dict]:
        out = [json.loads(json.dumps(t)) for t in _READONLY_TOOLS]
        if self.allow_write:
            out.append(json.loads(json.dumps(_WRITE_TOOL)))
        return out

    def _read_scope(self) -> tuple[dict | None, str]:
        p = self.eng / "runtime" / "scope.json"
        if not p.is_file():
            return None, f"engagement scope projection missing: {p}"
        data = _read_json(p)
        if not isinstance(data, dict):
            return None, f"engagement scope projection unreadable/invalid JSON: {p}"
        ins = data.get("in_scope")
        if not isinstance(ins, dict):
            return None, "engagement scope projection missing in_scope"
        return data, ""

    def require_scope(self) -> tuple[dict | None, str]:
        return self._read_scope()

    def _scope_summary(self, scope: dict) -> dict:
        now = self.clock()
        ins = scope.get("in_scope") or {}
        out = scope.get("out_of_scope") or {}
        return {
            "engagement": str(scope.get("engagement") or self.eng.name),
            "authorized_by": str(scope.get("authorized_by") or ""),
            "window": _fmt_window(scope, now),
            "in_scope": {"domains": list(ins.get("domains") or []),
                         "cidrs": list(ins.get("cidrs") or []),
                         "urls": list(ins.get("urls") or [])},
            "out_of_scope": {"domains": list(out.get("domains") or []),
                             "cidrs": list(out.get("cidrs") or [])},
            "rules": _redact_obj(scope.get("rules") or {}),
            "source": str(scope.get("source") or "scope.yaml"),
            "scope_projection": str(self.eng / "runtime" / "scope.json"),
        }

    # ------------------------------- artifacts ------------------------------- #
    def _load_findings(self) -> tuple[list[dict], str]:
        candidates = [
            self.eng / "report" / "findings_consolidated.json",
            self.eng / "findings_consolidated.json",
            self.eng / "findings.json",
        ]
        for p in candidates:
            if not p.is_file():
                continue
            data = _read_json(p)
            if isinstance(data, list):
                return [f for f in data if isinstance(f, dict)], str(p)
            if isinstance(data, dict) and isinstance(data.get("findings"), list):
                return [f for f in data["findings"] if isinstance(f, dict)], str(p)
        merged: dict = {}
        skip = {"runtime", "report", "reviews", "source", "logs", "evidence", "poc"}
        if self.eng.is_dir():
            for d in sorted(self.eng.iterdir()):
                if not d.is_dir() or d.name in skip or d.name.startswith("."):
                    continue
                p = d / "findings.json"
                if not p.is_file():
                    continue
                data = _read_json(p)
                items = data if isinstance(data, list) else (
                    data.get("findings") if isinstance(data, dict) and isinstance(data.get("findings"), list) else [])
                for f in items or []:
                    if isinstance(f, dict):
                        fid = str(f.get("id") or "")
                        if fid and fid in merged:
                            continue
                        merged[fid or f"anon-{len(merged)}"] = f
        if merged:
            return list(merged.values()), "findings.json (per-skill union)"
        return [], ""

    def _finding_summary(self, f: dict) -> dict:
        review = f.get("review") if isinstance(f.get("review"), dict) else {}
        return {
            "id": str(f.get("id") or ""),
            "title": str(f.get("title") or ""),
            "severity": str(f.get("severity") or ""),
            "status": str(f.get("status") or ""),
            "asset": str(f.get("asset") or ""),
            "composite": bool(f.get("composite")),
            "verdict": str(review.get("verdict") or ""),
            "reviewer": str(review.get("reviewer") or ""),
        }

    def _coverage_summary(self) -> dict | None:
        p = self.eng / "coverage_ledger.json"
        if not p.is_file():
            return None
        data = _read_json(p)
        if not isinstance(data, dict):
            return None
        cats = data.get("categories") if isinstance(data.get("categories"), list) else []
        counts: dict = {}
        for c in cats:
            if isinstance(c, dict):
                st = str(c.get("status") or "unknown")
                counts[st] = counts.get(st, 0) + 1
        return {"path": str(p), "categories": len(cats), "by_status": counts}

    # --------------------------------- audit --------------------------------- #
    def _audit(self, *, event: str, tool: str = "", decision: str = "", reason: str = "",
               args=None, extra: dict | None = None) -> None:
        rec = {
            "ts": _now_iso(),
            "event": event,
            "tool": tool,
            "decision": decision,
            "reason": reason,
            "actor": str(self.client_info.get("name") or "mcp-client"),
            "args_sha256": hashlib.sha256(_canonical(args if args is not None else {})).hexdigest(),
            "args_redacted": auditmod.redact_text(str(_canonical(args if args is not None else {}).decode("utf-8")))[:600],
            "engagement": self.eng.name,
            "server_version": __version__,
        }
        if extra:
            for k, v in extra.items():
                rec[k] = _redact_obj(v)
        self.audit_path.parent.mkdir(parents=True, exist_ok=True)
        with self.audit_path.open("a", encoding="utf-8", newline="\n") as fh:
            fh.write(json.dumps(rec, sort_keys=True, ensure_ascii=False) + "\n")

    # ------------------------------ tool bodies ------------------------------ #
    def _tool_scope(self, args: dict) -> dict:
        scope, err = self._read_scope()
        if scope is None:
            raise McpToolError("scope-unavailable", err)
        summary = self._scope_summary(scope)
        return {"ok": True, "structured": summary, "text": json.dumps(summary, indent=2)}

    def _tool_policy(self, args: dict) -> dict:
        policy = {
            "server": "redstrike-mcp",
            "version": __version__,
            "read_only": not self.allow_write,
            "scope_required": True,
            "fail_closed": True,
            "audit_log": str(self.audit_path),
            "target_enforcement": (
                "every target is classified against runtime/scope.json with the scope gate's "
                "most-specific-match-wins rules; out-of-scope/unknown targets and closed windows are refused"
            ),
            "allowed_tools": sorted(self._handlers),
            "limits": {
                "findings_default_limit": DEFAULT_LIMIT,
                "findings_max_limit": MAX_LIMIT,
                "report_excerpt_chars": REPORT_EXCERPT_CHARS,
                "verify_timeout_seconds": self.verify_timeout,
            },
            "writes": (["runtime/mcp_notes.jsonl via redstrike_note_append"] if self.allow_write else []),
            "notes": [
                "Tool calls require a valid runtime/scope.json; missing or unreadable scope denies every call.",
                "Audit entries fingerprint and redact arguments; raw secrets are never logged.",
                "redstrike_verify executes the local deterministic gate only; it never contacts a target.",
            ],
        }
        return {"ok": True, "structured": policy, "text": json.dumps(policy, indent=2)}

    def _tool_status(self, args: dict) -> dict:
        scope, err = self._read_scope()
        if scope is None:
            raise McpToolError("scope-unavailable", err)
        findings, source = self._load_findings()
        by_sev: dict = {}
        by_status: dict = {}
        for f in findings:
            sev = str(f.get("severity") or "unknown").lower()
            st = str(f.get("status") or "unknown").lower()
            by_sev[sev] = by_sev.get(sev, 0) + 1
            by_status[st] = by_status.get(st, 0) + 1
        report_md = self.eng / "report" / "report.md"
        exports_dir = self.eng / "report" / "exports"
        doc = {
            "engagement": self.eng.name,
            "engagement_dir": str(self.eng),
            "scope": self._scope_summary(scope),
            "findings": {
                "count": len(findings),
                "by_severity": dict(sorted(by_sev.items())),
                "by_status": dict(sorted(by_status.items())),
                "source": source or None,
            },
            "coverage": self._coverage_summary(),
            "report": {
                "markdown": str(report_md) if report_md.is_file() else None,
                "html": str(self.eng / "report" / "package" / "report.html")
                        if (self.eng / "report" / "package" / "report.html").is_file() else None,
            },
            "exports": {
                "sarif": str(exports_dir / "findings.sarif") if (exports_dir / "findings.sarif").is_file() else None,
                "junit": str(exports_dir / "junit.xml") if (exports_dir / "junit.xml").is_file() else None,
                "issues": str(exports_dir / "issues.json") if (exports_dir / "issues.json").is_file() else None,
            },
        }
        return {"ok": True, "structured": doc, "text": json.dumps(doc, indent=2)}

    def _tool_findings(self, args: dict) -> dict:
        sev = args.get("severity")
        if sev is not None and (not isinstance(sev, str) or sev.lower() not in ("critical", "high", "medium", "low", "info")):
            raise McpToolError("invalid-arguments", "severity must be one of critical/high/medium/low/info")
        status = args.get("status")
        if status is not None and not isinstance(status, str):
            raise McpToolError("invalid-arguments", "status must be a string")
        limit = args.get("limit", DEFAULT_LIMIT)
        if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
            raise McpToolError("invalid-arguments", "limit must be a positive integer")
        limit = min(limit, MAX_LIMIT)
        include_composite = args.get("include_composite", False)
        if not isinstance(include_composite, bool):
            raise McpToolError("invalid-arguments", "include_composite must be a boolean")
        findings, source = self._load_findings()
        rows = []
        for f in findings:
            if f.get("composite") and not include_composite:
                continue
            s = self._finding_summary(f)
            if sev is not None and s["severity"].lower() != sev.lower():
                continue
            if status is not None and s["status"].lower() != status.lower():
                continue
            rows.append(s)
        rows.sort(key=lambda r: (-_SEV_RANK.get(r["severity"].lower(), -1), r["id"], r["title"]))
        total = len(rows)
        rows = rows[:limit]
        doc = {"count": len(rows), "total": total, "source": source or None,
               "filters": {"severity": sev, "status": status, "include_composite": include_composite},
               "findings": rows}
        text = "\n".join(f"[{r['severity'] or '?'}] {r['id']} {r['title']} ({r['status'] or '?'})" for r in rows) \
            or "(no findings)"
        return {"ok": True, "structured": doc, "text": text}

    def _tool_finding(self, args: dict) -> dict:
        fid = args.get("id")
        if not isinstance(fid, str) or not fid.strip():
            raise McpToolError("invalid-arguments", "id is required")
        findings, _ = self._load_findings()
        want = fid.strip().lower()
        hit = next((f for f in findings if str(f.get("id") or "").lower() == want), None)
        if hit is None:
            raise McpToolError("not-found", f"finding {fid!r} not found")
        safe = _redact_obj(hit)
        return {"ok": True, "structured": safe, "text": json.dumps(safe, indent=2)}

    def _check_targets(self, scope: dict, target: str) -> dict:
        tokens = scope_gate.extract_targets(target)
        hosts = []
        for t in tokens:
            h = scope_gate.normalize_host(t)
            if h and h not in hosts:
                hosts.append(h)
        if not hosts:
            return {"target": target, "hosts": [], "classifications": {},
                    "decision": "invalid", "allowed": False, "reason": "no host/IP could be extracted from target"}
        classes = {h: scope_gate.classify(h, scope) for h in hosts}
        if any(c == "out" for c in classes.values()):
            decision = "out"
        elif all(c == "in" for c in classes.values()):
            decision = "in"
        else:
            decision = "unknown"
        now = self.clock()
        win = _fmt_window(scope, now)
        allowed = decision == "in" and win["open"]
        if decision == "in" and not win["open"]:
            reason = win["reason"]
        elif decision == "in":
            reason = "every extracted host is in scope and the engagement window is open"
        elif decision == "out":
            reason = "at least one extracted host is out of scope"
        else:
            reason = "at least one extracted host is not covered by the scope"
        return {"target": target, "hosts": hosts, "classifications": classes, "decision": decision,
                "allowed": allowed, "window_open": win["open"], "window_reason": win["reason"],
                "reason": reason}

    def _tool_check_target(self, args: dict) -> dict:
        target = args.get("target")
        if not isinstance(target, str) or not target.strip():
            raise McpToolError("invalid-arguments", "target is required")
        if len(target) > 2048:
            raise McpToolError("invalid-arguments", "target is too long (max 2048 chars)")
        scope, err = self._read_scope()
        if scope is None:
            raise McpToolError("scope-unavailable", err)
        doc = self._check_targets(scope, target.strip())
        doc["scope_source"] = "runtime/scope.json"
        return {"ok": True, "structured": doc, "text": json.dumps(doc, indent=2)}

    def _tool_verify(self, args: dict) -> dict:
        vc = self.repo / "skills" / "_contract" / "verify_completion.py"
        if not vc.is_file():
            raise McpToolError("verify-unavailable", f"verify_completion.py not found at {vc}")

        def run(cmd: list[str], name: str) -> dict:
            t0 = time.monotonic()
            try:
                proc = subprocess.run(cmd, cwd=str(self.repo), capture_output=True, text=True,
                                      timeout=self.verify_timeout, check=False)
                parsed = None
                try:
                    parsed = json.loads(proc.stdout or "")
                except Exception:  # noqa: BLE001
                    parsed = None
                return {
                    "name": name, "exit_code": proc.returncode,
                    "elapsed_s": round(time.monotonic() - t0, 3),
                    "result": parsed if parsed is not None else None,
                    "stdout_tail": (proc.stdout or "")[-4000:],
                    "stderr_tail": (proc.stderr or "")[-1000:],
                }
            except subprocess.TimeoutExpired:
                return {"name": name, "exit_code": None, "elapsed_s": round(time.monotonic() - t0, 3),
                        "result": None, "stdout_tail": "", "stderr_tail": "timeout"}

        comp = run([sys.executable, str(vc), "--engagement", str(self.eng), "--json"], "verify_completion")
        cov_script = self.repo / "scripts" / "coverage.py"
        cov = None
        if cov_script.is_file():
            cov = run([sys.executable, str(cov_script), "--validate", "--engagement", str(self.eng), "--json"],
                      "coverage_validate")
        ok = comp["exit_code"] == 0 and (cov is None or cov["exit_code"] == 0)
        doc = {"ok": ok, "completion": comp, "coverage": cov}
        doc = _redact_obj(doc)
        lines = [f"verify_completion exit={comp['exit_code']}",
                 f"coverage_validate exit={cov['exit_code'] if cov else 'n/a'}", f"overall_ok={ok}"]
        return {"ok": True, "structured": doc, "text": "\n".join(lines)}

    def _tool_report(self, args: dict) -> dict:
        excerpt = args.get("excerpt", True)
        if not isinstance(excerpt, bool):
            raise McpToolError("invalid-arguments", "excerpt must be a boolean")
        candidates = [self.eng / "report" / "report.md", self.eng / "report.md"]
        rp = next((p for p in candidates if p.is_file()), None)
        exports_dir = self.eng / "report" / "exports"
        html = self.eng / "report" / "package" / "report.html"
        pdf = self.eng / "report" / "package" / "report.pdf"
        doc: dict = {
            "exists": rp is not None,
            "path": str(rp) if rp else None,
            "html": str(html) if html.is_file() else None,
            "pdf": str(pdf) if pdf.is_file() else None,
            "exports": {
                "sarif": str(exports_dir / "findings.sarif") if (exports_dir / "findings.sarif").is_file() else None,
                "junit": str(exports_dir / "junit.xml") if (exports_dir / "junit.xml").is_file() else None,
                "issues": str(exports_dir / "issues.json") if (exports_dir / "issues.json").is_file() else None,
            },
        }
        text = ""
        if rp is not None:
            raw = rp.read_text(encoding="utf-8", errors="replace")
            doc["chars"] = len(raw)
            if excerpt:
                body = auditmod.redact_text(raw[:REPORT_EXCERPT_CHARS])
                doc["excerpt"] = True
                doc["truncated"] = len(raw) > REPORT_EXCERPT_CHARS
                doc["markdown"] = body
            else:
                doc["excerpt"] = False
                doc["markdown"] = None
            text = doc.get("markdown") or f"report available at {rp} ({len(raw)} chars)"
        else:
            text = "no report.md found for this engagement"
        return {"ok": True, "structured": doc, "text": text}

    def _tool_note_append(self, args: dict) -> dict:
        if not self.allow_write:
            raise McpToolError("write-disabled", "writes are disabled (read-only default)")
        note = args.get("note")
        if not isinstance(note, str) or not note.strip():
            raise McpToolError("invalid-arguments", "note is required")
        if len(note) > 4000:
            raise McpToolError("invalid-arguments", "note is too long (max 4000 chars)")
        target = args.get("target")
        scope, err = self._read_scope()
        if scope is None:
            raise McpToolError("scope-unavailable", err)
        target_doc = None
        if target is not None:
            if not isinstance(target, str) or not target.strip():
                raise McpToolError("invalid-arguments", "target must be a non-empty string when provided")
            target_doc = self._check_targets(scope, target.strip())
            if not target_doc["allowed"]:
                raise McpToolError("scope-denied", target_doc["reason"], {"target": target_doc})
        rec = {
            "ts": _now_iso(),
            "actor": str(self.client_info.get("name") or "mcp-client"),
            "note": auditmod.redact_text(note),
            "target": target,
        }
        if target_doc is not None:
            rec["scope_decision"] = target_doc["decision"]
        p = self.eng / NOTES_REL
        p.parent.mkdir(parents=True, exist_ok=True)
        with p.open("a", encoding="utf-8", newline="\n") as fh:
            fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
        doc = {"appended": True, "path": str(p), "chars": len(note), "redacted": rec["note"] != note}
        if target_doc is not None:
            doc["target_decision"] = target_doc["decision"]
        return {"ok": True, "structured": doc, "text": f"note appended to {p}"}

    # ----------------------------- protocol layer ----------------------------- #
    @staticmethod
    def _error(msg_id, code: int, message: str, data=None) -> dict:
        err = {"code": code, "message": message}
        if data is not None:
            err["data"] = data
        return {"jsonrpc": "2.0", "id": msg_id, "error": err}

    @staticmethod
    def _result(msg_id, result: dict) -> dict:
        return {"jsonrpc": "2.0", "id": msg_id, "result": result}

    def _tool_result(self, payload: dict) -> dict:
        structured = _redact_obj(payload.get("structured") or {})
        text = auditmod.redact_text(str(payload.get("text") or ""))
        return {"content": [{"type": "text", "text": text}], "structuredContent": structured,
                "isError": not bool(payload.get("ok", True))}

    def _tool_error_result(self, code: str, message: str, extra: dict | None = None) -> dict:
        structured = {"error": message, "code": code}
        if extra:
            structured.update(extra)
        structured = _redact_obj(structured)
        return {"content": [{"type": "text", "text": f"{code}: {message}"}],
                "structuredContent": structured, "isError": True}

    def handle(self, msg) -> dict | None:
        if not isinstance(msg, dict):
            return self._error(None, -32600, "Invalid Request")
        msg_id = msg.get("id")
        is_notification = "id" not in msg
        method = msg.get("method")
        if msg.get("jsonrpc") != "2.0" or not isinstance(method, str):
            return None if is_notification else self._error(msg_id, -32600, "Invalid Request")
        params = msg.get("params")
        if params is None:
            params = {}
        if not isinstance(params, (dict, list)):
            return None if is_notification else self._error(msg_id, -32602, "Invalid params")

        if method == "initialize":
            p = params if isinstance(params, dict) else {}
            ci = p.get("clientInfo") if isinstance(p.get("clientInfo"), dict) else {}
            self.client_info = {"name": str(ci.get("name") or "mcp-client"),
                                "version": str(ci.get("version") or "")}
            requested = str(p.get("protocolVersion") or "")
            proto = requested if requested in SUPPORTED_PROTOCOLS else PROTOCOL_VERSION
            try:
                self._audit(event="initialize", decision="allowed", args=p,
                            extra={"protocolVersion": proto, "client": self.client_info})
            except OSError:
                pass  # tool calls still require audit before returning data
            result = {
                "protocolVersion": proto,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": "redstrike", "version": __version__},
                "instructions": ("Scoped read-only engagement tools. Every target is checked against the "
                                 "engagement scope; all calls are audited. Use redstrike_check_target before "
                                 "requesting any active action from another tool."),
            }
            return None if is_notification else self._result(msg_id, result)

        if method in ("notifications/initialized", "notifications/cancelled"):
            return None
        if method == "ping":
            return None if is_notification else self._result(msg_id, {})
        if method == "resources/list":
            return None if is_notification else self._result(msg_id, {"resources": []})
        if method == "prompts/list":
            return None if is_notification else self._result(msg_id, {"prompts": []})
        if method == "tools/list":
            return None if is_notification else self._result(msg_id, {"tools": self.tools()})
        if method == "tools/call":
            if is_notification:
                return None
            if not isinstance(params, dict):
                return self._error(msg_id, -32602, "Invalid params")
            name = params.get("name")
            arguments = params.get("arguments")
            if arguments is None:
                arguments = {}
            if not isinstance(name, str) or not name:
                return self._error(msg_id, -32602, "Invalid params: tool name required")
            if not isinstance(arguments, dict):
                return self._error(msg_id, -32602, "Invalid params: arguments must be an object")
            return self._result(msg_id, self._call_tool(name, arguments))
        return None if is_notification else self._error(msg_id, -32601, f"Method not found: {method}")

    def _call_tool(self, name: str, arguments: dict) -> dict:
        handler = self._handlers.get(name)
        if handler is None:
            reason = f"unknown tool: {name}"
            try:
                self._audit(event="tools/call", tool=name, decision="denied", reason=reason, args=arguments)
            except OSError as e:
                return self._tool_error_result("audit-unavailable", f"audit log unavailable: {e}")
            return self._tool_error_result("unknown-tool", reason)
        # Fail closed on a missing/unreadable scope BEFORE any tool body runs.
        scope, err = self._read_scope()
        if scope is None:
            try:
                self._audit(event="tools/call", tool=name, decision="denied",
                            reason=f"scope-unavailable: {err}", args=arguments)
            except OSError as e:
                return self._tool_error_result("audit-unavailable", f"audit log unavailable: {e}")
            return self._tool_error_result("scope-unavailable", err)
        is_write = name == "redstrike_note_append"
        if is_write:
            # Write tools record intent BEFORE the write; if auditing fails, nothing is written.
            try:
                self._audit(event="tools/call", tool=name, decision="attempt", reason="write-intent",
                            args=arguments)
            except OSError as e:
                return self._tool_error_result("audit-unavailable", f"audit log unavailable: {e}")
        try:
            payload = handler(arguments)
            result = self._tool_result(payload)
            decision, reason = "allowed", ""
            if name == "redstrike_check_target":
                allowed = bool((payload.get("structured") or {}).get("allowed"))
                decision = "allowed" if allowed else "scope-denied"
                reason = str((payload.get("structured") or {}).get("reason") or "")
            extra = {}
            if name == "redstrike_check_target":
                extra = {"scope_allowed": allowed,
                         "scope_decision": (payload.get("structured") or {}).get("decision")}
            if not is_write:
                self._audit(event="tools/call", tool=name, decision=decision, reason=reason,
                            args=arguments, extra=extra)
        except McpToolError as e:
            result = self._tool_error_result(e.code, e.message, e.extra)
            decision = "scope-denied" if e.code == "scope-denied" else "denied"
            try:
                self._audit(event="tools/call", tool=name, decision=decision,
                            reason=f"{e.code}: {e.message}", args=arguments)
            except OSError as e2:
                return self._tool_error_result("audit-unavailable", f"audit log unavailable: {e2}")
        except OSError as e:
            result = self._tool_error_result("io-error", str(e))
            try:
                self._audit(event="tools/call", tool=name, decision="error", reason=str(e), args=arguments)
            except OSError:
                pass
        except Exception as e:  # noqa: BLE001 - never crash the stdio loop on a tool failure
            result = self._tool_error_result("internal-error", f"{type(e).__name__}: {e}")
            try:
                self._audit(event="tools/call", tool=name, decision="error",
                            reason=f"{type(e).__name__}: {e}", args=arguments)
            except OSError:
                pass
        else:
            if is_write:
                try:
                    self._audit(event="tools/call", tool=name, decision="allowed", reason="", args=arguments)
                except OSError as e:
                    return self._tool_error_result("audit-unavailable", f"audit log unavailable: {e}")
        return result


def serve_stdio(engagement_dir: str | Path, repo: str | Path, *, allow_write: bool = False,
                audit_file: str | Path | None = None, stdin=None, stdout=None, stderr=None,
                clock=None, verify_timeout: int = VERIFY_TIMEOUT_SECONDS) -> int:
    """Run the JSON-RPC line loop. Returns 2 (fail closed) when scope is missing/unreadable at startup."""
    stdin = stdin or sys.stdin
    stdout = stdout or sys.stdout
    stderr = stderr or sys.stderr
    server = McpServer(engagement_dir, repo, allow_write=allow_write, audit_file=audit_file,
                       clock=clock, verify_timeout=verify_timeout)
    scope, err = server.require_scope()
    if scope is None:
        print(f"[redstrike mcp] refusing to serve (fail closed): {err}", file=stderr)
        return 2
    try:
        server._audit(event="server_start", decision="allowed", reason="scope verified", args={},
                      extra={"allow_write": server.allow_write})
    except OSError as e:
        print(f"[redstrike mcp] refusing to serve (fail closed): audit log unavailable: {e}", file=stderr)
        return 2

    def emit(obj) -> None:
        stdout.write(json.dumps(obj, ensure_ascii=False, separators=(",", ":")) + "\n")
        stdout.flush()

    try:
        for raw in stdin:
            line = (raw or "").strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                emit(server._error(None, -32700, "Parse error"))
                continue
            if isinstance(msg, list):
                responses = []
                for item in msg:
                    r = server.handle(item)
                    if r is not None:
                        responses.append(r)
                if responses:
                    emit(responses)
                continue
            resp = server.handle(msg)
            if resp is not None:
                emit(resp)
    except KeyboardInterrupt:
        pass
    return 0
