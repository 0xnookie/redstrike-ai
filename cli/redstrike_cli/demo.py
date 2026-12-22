"""Turnkey offline demo: scaffold a scoped lab engagement, stage a fixture run, render a sample report.

`redstrike demo` is intentionally offline-first: it needs no engine, no API key, no network and no Docker.
It builds a complete engagement directory under ``<out>/engagements/<id>/`` from a committed fixture so a
new operator can inspect the real artifact layout (scope + authorization + projection + findings + report +
SARIF/JUnit exports) and open it in the console.

Honesty guard: fixture findings are clearly labelled as fixture data (never a live run). The
``flag-oracle`` fixture scaffolds a lab-ready engagement and never fabricates captured flags.
"""
from __future__ import annotations

import datetime as _dt
import json
import os
import subprocess
import sys
from pathlib import Path

from . import __version__, engagement, scope as scopemod, ui

FIXTURES = ("fp-trap", "flag-oracle")
FP_TRAP_PORT = 8099
_FLAG_ORACLE_PORTS = tuple(range(8001, 8010))
_MAX_SERVE_NOTE = "Serving the fixture is read-only and localhost-only; this is not a live engine run."


def _utc_now() -> str:
    return _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _fixture_source(repo: Path, fixture: str) -> dict:
    if fixture == "fp-trap":
        return {
            "fixture": "fp-trap",
            "kind": "offline-fixture",
            "findings_source": "benchmark/fixtures/fp-trap/runs/gated/findings.json",
            "target": f"http://127.0.0.1:{FP_TRAP_PORT}",
            "urls": [f"http://127.0.0.1:{FP_TRAP_PORT}"],
            "domains": ["127.0.0.1", "localhost"],
            "title": "FP-trap false-positive discipline lab",
        }
    return {
        "fixture": "flag-oracle",
        "kind": "lab-scaffold",
        "findings_source": None,
        "target": "http://127.0.0.1:8001-8009",
        "urls": [f"http://127.0.0.1:{p}" for p in _FLAG_ORACLE_PORTS],
        "domains": ["127.0.0.1", "localhost"],
        "title": "Flag-oracle labs (9 local stdlib targets)",
    }


def _default_engagement_id(fixture: str, name: str = "") -> str:
    if name:
        return engagement.slugify(name)
    return f"redstrike-demo-{fixture}"


def _load_fixture_findings(repo: Path) -> list[dict]:
    src = repo / "benchmark" / "fixtures" / "fp-trap" / "runs" / "gated" / "findings.json"
    if not src.is_file():
        raise FileNotFoundError(f"fixture findings not found: {src}")
    data = json.loads(src.read_text(encoding="utf-8"))
    if not isinstance(data, list):
        raise ValueError(f"fixture findings must be a JSON array: {src}")
    return [f for f in data if isinstance(f, dict)]


def _severity_counts(findings: list[dict]) -> dict:
    out: dict = {}
    for f in findings:
        sev = str(f.get("severity", "info") or "info").lower()
        out[sev] = out.get(sev, 0) + 1
    return out


def _write_fixture_evidence(eng: Path, findings: list[dict]) -> list[str]:
    """Create clearly-labelled placeholder evidence files for the fixture refs (never a live capture)."""
    written: list[str] = []
    for f in findings:
        for ev in f.get("evidence") or []:
            if not isinstance(ev, dict):
                continue
            ref = str(ev.get("ref") or "").strip().replace("\\", "/")
            if not ref or ref.startswith("/") or ".." in Path(ref).parts:
                continue
            rel = ref
            if not rel.startswith("evidence/"):
                rel = "evidence/" + rel
            p = eng / "findings" / rel
            if p.exists():
                continue
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(
                f"# Fixture evidence placeholder\n\n"
                f"finding: {f.get('id', '?')}\n"
                f"type: {ev.get('type', 'unknown')}\n"
                f"source: benchmark/fixtures/fp-trap/runs/gated (offline fixture; not a live capture)\n",
                encoding="utf-8",
            )
            written.append(str(p.relative_to(eng)))
    return written


def _render_fixture_report(eng_id: str, meta: dict, findings: list[dict]) -> str:
    counts = _severity_counts(findings)
    sev_line = ", ".join(f"{k}: {counts[k]}" for k in ("critical", "high", "medium", "low", "info")
                         if k in counts) or "none"
    lines = [
        f"# Redstrike Demo Report — {meta['title']}",
        "",
        f"> **Offline fixture — not a live assessment.** This engagement was staged by `redstrike demo` "
        f"from `{meta.get('findings_source') or 'fixture metadata'}` so you can inspect the artifact layout. "
        "No engine ran, no target was contacted, and no claim here is a new finding.",
        "",
        f"- **Engagement:** `{eng_id}`",
        f"- **Fixture:** `{meta['fixture']}`",
        "- **Authorization record:** synthetic local lab fixture (no external target)",
        f"- **Target surface:** `{meta['target']}`",
        f"- **Rendered:** {_utc_now()}",
        "",
        "## Summary",
        "",
        f"- Fixture findings: **{len(findings)}** ({sev_line})",
        "- Trap routes in the fixture are known-safe and are deliberately absent from the findings list.",
        "",
    ]
    if findings:
        lines += ["## Findings (fixture data)", ""]
        for f in findings:
            cat = f.get("category") or {}
            review = f.get("review") or {}
            lines += [
                f"### [{str(f.get('severity', 'info')).upper()}] {f.get('id', '?')} — {f.get('title', '')}",
                "",
                f"- **Asset:** `{f.get('asset', '')}`",
                f"- **Class:** {cat.get('cwe', 'n/a')} · {cat.get('owasp', 'n/a')}",
                f"- **Confidence:** {f.get('confidence', 'n/a')} · **Status:** {f.get('status', 'n/a')}",
                f"- **Review:** {review.get('verdict', 'n/a')} by `{review.get('reviewer', 'n/a')}`",
                f"- **Impact:** {f.get('impact', '')}",
                "",
            ]
            repro = f.get("reproduction") or []
            if repro:
                lines += ["**Reproduction**", ""]
                lines += [f"- {r}" for r in repro]
                lines.append("")
            ev = [e.get("ref") for e in (f.get("evidence") or []) if isinstance(e, dict) and e.get("ref")]
            if ev:
                lines += ["**Evidence (fixture placeholders):** " + ", ".join(f"`{r}`" for r in ev), ""]
    else:
        lines += [
            "## Lab status",
            "",
            "No findings are staged for this fixture. The engagement is scoped to the local flag-oracle labs "
            "and is ready for an operator-gated run:",
            "",
            "```bash",
            "python scripts/flag_oracle.py mint",
            "docker compose -f benchmark/flag-oracle-labs/docker-compose.yml up -d --build",
            f"redstrike run {eng_id} --autonomous",
            f"python scripts/flag_oracle.py capture --engagement engagements/{eng_id}",
            "```",
            "",
            "A task is credited only when its freshly minted flag literally appears in the engagement output.",
            "",
        ]
    lines += [
        "## Next steps",
        "",
        "```bash",
        f"redstrike status {eng_id}",
        f"redstrike console {eng_id}",
        f"redstrike mcp serve {eng_id}",
        "```",
        "",
    ]
    return "\n".join(lines)


def _load_script(repo: Path, rel: str, name: str):
    import importlib.util

    p = repo / rel
    if not p.is_file():
        return None
    scripts_dir = str(p.parent)
    if scripts_dir not in sys.path:
        sys.path.insert(0, scripts_dir)
    spec = importlib.util.spec_from_file_location(name, p)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _render_html_report(repo: Path, eng: Path) -> str | None:
    rp = repo / "scripts" / "render_report.py"
    if not rp.is_file():
        return None
    try:
        proc = subprocess.run(
            [sys.executable, str(rp), "--engagement", str(eng), "--doc-type", "report",
             "--format", "html", "--json"],
            cwd=str(repo), capture_output=True, text=True, timeout=60, check=False,
        )
    except Exception:  # noqa: BLE001 - HTML is a convenience; never fail the demo
        return None
    if proc.returncode != 0:
        return None
    html_path = eng / "report" / "package" / "report.html"
    return str(html_path) if html_path.is_file() else None


def build_demo(
    repo: Path,
    *,
    fixture: str = "fp-trap",
    out_root: Path | None = None,
    name: str = "",
    console_port: int = 8787,
) -> dict:
    """Scaffold + stage the offline demo engagement. Pure-ish (writes only under out_root/engagements)."""
    if fixture not in FIXTURES:
        raise ValueError(f"unknown demo fixture '{fixture}' (choose from {', '.join(FIXTURES)})")
    repo = Path(repo).resolve()
    out_root = Path(out_root).resolve() if out_root else repo
    meta = _fixture_source(repo, fixture)
    eid = _default_engagement_id(fixture, name)

    findings: list[dict] = []
    if fixture == "fp-trap":
        findings = _load_fixture_findings(repo)

    fields = engagement.build_fields(
        client=f"Redstrike Demo {fixture}",
        authorized_by="redstrike demo fixture (synthetic local lab — no external target)",
        domains=meta["domains"],
        urls=meta["urls"],
        window=engagement.default_window(days=30),
        notes=("Synthetic local lab fixture staged by `redstrike demo`; no external target; "
               "fixture findings are labelled sample data, not a live run."),
    )
    fields["engagement"] = eid
    eng = engagement.scaffold(out_root, fields, operator=os.environ.get("USER", "demo"), force=True)
    scopemod.derive_scope_json(eng / "scope.yaml", eng / "runtime" / "scope.json")

    (eng / "report").mkdir(parents=True, exist_ok=True)
    (eng / "report" / "findings_consolidated.json").write_text(
        json.dumps({
            "engagement": eid,
            "target": meta["target"],
            "generated": _utc_now(),
            "severity_counts": _severity_counts(findings),
            "findings": findings,
        }, indent=2) + "\n", encoding="utf-8")
    (eng / "report" / "report.md").write_text(_render_fixture_report(eid, meta, findings), encoding="utf-8")
    evidence_files = _write_fixture_evidence(eng, findings) if findings else []

    exports = None
    ef = _load_script(repo, "scripts/export_formats.py", "rs_demo_export_formats")
    if ef is not None:
        try:
            out = ef.write_exports({"findings": findings}, eng / "report" / "exports")
            exports = {"sarif": str(eng / "report" / "exports" / "findings.sarif"),
                       "junit": str(eng / "report" / "exports" / "junit.xml"),
                       "issues": str(eng / "report" / "exports" / "issues.json"),
                       "count": out.get("count", len(findings))}
        except Exception as e:  # noqa: BLE001 - exports are best-effort
            exports = {"error": f"{type(e).__name__}: {e}"}

    html_report = _render_html_report(repo, eng)
    now = _utc_now()
    demo_doc = {
        "schema": "redstrike-demo/v1",
        "fixture": fixture,
        "offline": True,
        "live": False,
        "engagement": eid,
        "engagement_dir": str(eng),
        "generated_at": now,
        "redstrike_version": __version__,
        "fixture_source": meta["findings_source"],
        "findings": len(findings),
        "evidence_placeholders": len(evidence_files),
        "report": str(eng / "report" / "report.md"),
        "report_html": html_report,
        "exports": exports,
        "console_port": console_port,
        "console_url": f"http://127.0.0.1:{console_port}/",
        "notes": [
            "Offline fixture data: no engine ran, no target was contacted, no new finding was produced.",
            "Re-run `redstrike demo` to refresh the sample, or delete the engagement directory when done.",
        ],
    }
    if fixture == "flag-oracle":
        demo_doc["next_commands"] = [
            "python scripts/flag_oracle.py mint",
            "docker compose -f benchmark/flag-oracle-labs/docker-compose.yml up -d --build",
            f"redstrike run {eid} --autonomous",
            f"python scripts/flag_oracle.py capture --engagement engagements/{eid}",
        ]
    (eng / "runtime" / "demo.json").write_text(json.dumps(demo_doc, indent=2) + "\n", encoding="utf-8")

    result = dict(demo_doc)
    result["ok"] = True
    result["console_cmd"] = f"redstrike console {eid}"
    result["status_cmd"] = f"redstrike status {eid}"
    result["mcp_cmd"] = f"redstrike mcp serve {eid}"
    return result


def serve_fixture(repo: Path, host: str = "127.0.0.1", port: int = FP_TRAP_PORT) -> int:
    """Serve the stdlib fp-trap fixture locally (loopback-only; Ctrl-C to stop)."""
    import importlib.util
    from http.server import ThreadingHTTPServer

    src = Path(repo).resolve() / "benchmark" / "fixtures" / "fp-trap" / "server.py"
    if not src.is_file():
        print(ui.err(f"fp-trap fixture server not found: {src}"))
        return 2
    spec = importlib.util.spec_from_file_location("rs_demo_fp_trap", src)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    httpd = ThreadingHTTPServer((host, port), mod.Handler)
    print(ui.info(f"fp-trap fixture serving on http://{host}:{port} (local synthetic lab; Ctrl-C to stop)"))
    print(ui.info(_MAX_SERVE_NOTE))
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nstopped.")
    finally:
        httpd.server_close()
    return 0


def format_text(res: dict) -> str:
    lines = [
        ui.rule(f"redstrike demo — {res.get('fixture')} (offline fixture)"),
        ui.kv("engagement", res.get("engagement", "")),
        ui.kv("dir", res.get("engagement_dir", "")),
        ui.kv("findings", f"{res.get('findings', 0)} (fixture data — not a live run)"),
        ui.kv("report", res.get("report", "")),
    ]
    if res.get("report_html"):
        lines.append(ui.kv("report html", res["report_html"]))
    if res.get("exports"):
        lines.append(ui.kv("exports", "SARIF + JUnit + issues.json -> report/exports/"))
    lines += [
        "",
        ui.kv("open console", res.get("console_cmd", "")),
        ui.kv("console url", res.get("console_url", "")),
        ui.kv("status", res.get("status_cmd", "")),
        ui.kv("agent MCP", res.get("mcp_cmd", "")),
        "",
        ui.info("Offline fixture staged: no engine ran, no network target was contacted, "
                "and the findings are committed sample data."),
    ]
    for c in res.get("next_commands") or []:
        lines.append(ui.info(f"next: {c}"))
    return "\n".join(lines)
