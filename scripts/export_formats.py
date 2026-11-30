#!/usr/bin/env python3
"""
export_formats.py -- engagement-wide SARIF 2.1.0 + JUnit XML + issue-tracker exporters (the reporting flow).
Stdlib only.

WHY THIS EXISTS:
  The recon JS-analysis skill already emits SARIF 2.1.0 for its own narrow finding set (secrets + DOM
  gadgets). That machine-interchange shape is just as useful for the ENGAGEMENT'S confirmed findings: a
  SARIF file folds straight into a code-scanning dashboard, and a JUnit file turns each confirmed finding
  into a failing CI test case so a pipeline can gate a release on "no new confirmed findings". This promotes
  the SAME SARIF rule/result/severity->level mapping from recon-only to engagement-wide, reading the
  reporting skill's `findings_consolidated.json` and writing `exports/findings.sarif` + `exports/junit.xml`.

ISSUE-TRACKER EXPORT (exports/issues.json -- per-finding remediation ticket):
  SARIF/JUnit feed dashboards + CI gates; neither hands a remediation OWNER a ticket. `build_issues` emits one
  remediation ticket per reportable finding in a tracker-NEUTRAL shape that ALSO carries ready-to-POST `github`
  and `jira` projections, so a consumer can create issues without re-deriving the mapping. Mechanism/schema only
  -- this writes a JSON file; it never calls a tracker API. The `issues.json` shape:
    {
      "version": 1, "generated": <iso>, "tool": "redstrike", "count": <n>,
      "issues": [ {
        "finding_id": "RS-2026-001",
        "title": "[High] Reflected XSS in search",       # [<Severity>] <finding title>
        "severity": "high", "priority": "P2",            # P1(critical)..P5(info)
        "status": "open",                                # remediation_tracking.status or "open"
        "due": "2026-07-01", "sla": "30d", "assignee": "appsec",   # from remediation_tracking (omitted if absent)
        "component": "app.acme.com", "asset": "https://app.acme.com/search?q=1",
        "labels": ["security","redstrike","severity:high","cwe-79"],
        "cwe": "CWE-79", "owasp": "A03", "cvss_vector": "...",     # when present on the finding
        "references": [...],
        "body": "<markdown: impact / reproduction / evidence / remediation / references>",
        # ready-to-POST projections (documented mapping, not invoked here):
        "github": { "title":..., "body":..., "labels":[...], "assignees":[...] },   # POST /repos/{o}/{r}/issues
        "jira":   { "fields": { "summary":..., "description":..., "issuetype":{"name":"Bug"},
                                "labels":[...], "priority":{"name":"High"}, "duedate":"..." } }   # POST /rest/api/3/issue
      } ]
    }
  Severity -> GitHub `priority`/label + Jira priority name: critical=P1/Highest, high=P2/High, medium=P3/Medium,
  low=P4/Low, info=P5/Lowest. The GitHub projection drops the `jira`/neutral-only keys; the Jira projection maps
  the body into `fields.description` and `due` into `fields.duedate`. A consumer POSTs `issue["github"]` to the
  GitHub Issues REST API or `issue["jira"]` to the Jira create-issue API verbatim.

RETEST-STATUS ROLLUP (exports/retest_rollup.json -- optional, needs a scan_diff report):
  `retest_rollup` CONSUMES the mechanical delta scripts/scan_diff.py already computes (new/fixed/unchanged/
  severity-changed per canonical key) and folds it together with each finding's OPTIONAL
  `remediation_tracking.{sla,due,status}` block into a remediation SLA / retest summary: per-status counts,
  tracked-vs-untracked, and an OVERDUE list (a `due` date in the past whose status is not yet closed). It does
  the status accounting; scan_diff stays the single owner of the same-bug delta.

WHAT COUNTS AS A REPORTED FINDING (what both exports include):
  The consolidated file is reporting's output, so it already holds the accepted + blocked findings with the
  cross-agent duplicates stamped. We include a finding when it is accepted/blocked (verdict) or already
  `verified` (status), and EXCLUDE `status:"duplicate"` (a merged duplicate, not a distinct bug) and
  `composite:true` kill-chains (they re-state already-counted component findings -> non-additive). An object
  wrapper's `attack_chains[]` are composite by construction and are never emitted as separate rows.

SARIF mapping (reused verbatim from the js-analysis recon exporter):
  severity -> level:  critical/high -> error ; medium -> warning ; low/info -> note.
  schema:  SARIF 2.1.0 (https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/
  sarif-schema-2.1.0.json). One `rule` per vuln-class (cwe -> owasp -> wstg -> title-slug), one `result`
  per finding, the finding's `asset` as the result location.

Pure logic (extract/filter/build_*) so it unit-tests with no network; a thin CLI wires it to an engagement.
OPTIONAL + config-gated in reporting: default behaviour is unchanged when it is not run.
`python scripts/export_formats.py --selftest`.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path

# atomic_write: the one shared findings/ledger write helper (same resolution as dedup.py / coverage.py).
try:
    from atomicio import atomic_write
except ImportError:  # pragma: no cover - only hit under path-based loading without scripts/ on sys.path
    import importlib.util as _ilu
    _aspec = _ilu.spec_from_file_location("atomicio", str(Path(__file__).resolve().parent / "atomicio.py"))
    _amod = _ilu.module_from_spec(_aspec)
    _aspec.loader.exec_module(_amod)
    atomic_write = _amod.atomic_write


SARIF_SCHEMA = ("https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/"
                "sarif-2.1/schema/sarif-schema-2.1.0.json")
SARIF_VERSION = "2.1.0"
TOOL_NAME = "redstrike"

# severity -> SARIF level, reused verbatim from the js-analysis recon SARIF exporter.
SEVERITY_TO_LEVEL = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}

# verdicts that make a finding reportable (mirrors reporting's accept+blocked filter).
_REPORTABLE_VERDICTS = {"accepted", "blocked"}

# severity -> issue-tracker priority. P1(critical)..P5(info) for the neutral/GitHub label; a Jira priority NAME
# for the Jira projection. Deterministic, config-free.
SEVERITY_TO_PRIORITY = {
    "critical": "P1",
    "high": "P2",
    "medium": "P3",
    "low": "P4",
    "info": "P5",
}
SEVERITY_TO_JIRA_PRIORITY = {
    "critical": "Highest",
    "high": "High",
    "medium": "Medium",
    "low": "Low",
    "info": "Lowest",
}

# remediation-tracking statuses that mean the fix is CLOSED (so an overdue `due` no longer counts against it).
_CLOSED_RETEST_STATUSES = {"fixed", "risk-accepted", "wont-fix"}


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def extract_findings(data) -> list:
    """The findings list from either accepted consolidated shape: a bare array, or a report object with a
    `findings` key (findings_consolidated.schema.json). Non-dict members are dropped."""
    if isinstance(data, list):
        items = data
    elif isinstance(data, dict):
        items = data.get("findings") or []
    else:
        items = []
    return [f for f in items if isinstance(f, dict)]


def is_reportable(finding: dict) -> bool:
    """A distinct, confirmed finding worth exporting: accepted/blocked (or already `verified`), and NOT a
    merged duplicate or a non-additive composite kill-chain."""
    if finding.get("composite"):
        return False
    status = str(finding.get("status", "")).lower()
    if status == "duplicate":
        return False
    verdict = str(((finding.get("review") or {}).get("verdict")) or "").lower()
    if verdict:
        return verdict in _REPORTABLE_VERDICTS
    # No inline review block: fall back to the derived lifecycle status.
    return status == "verified"


def reportable_findings(data) -> list:
    """The export set: every reportable finding from a consolidated findings artifact."""
    return [f for f in extract_findings(data) if is_reportable(f)]


def _severity(finding: dict) -> str:
    return str(finding.get("severity", "info")).lower() or "info"


def _level(severity: str) -> str:
    return SEVERITY_TO_LEVEL.get(str(severity).lower(), "note")


def _slug(text: str) -> str:
    s = re.sub(r"[^a-z0-9]+", "-", str(text or "").strip().lower()).strip("-")
    return s or "finding"


def rule_id(finding: dict) -> str:
    """Vuln-class rule id for SARIF: cwe -> owasp -> wstg -> title-slug (mirrors dedup's class discriminator
    so the SARIF rule granularity matches how findings are de-duplicated)."""
    cat = finding.get("category") or {}
    for k in ("cwe", "owasp", "wstg"):
        v = str(cat.get(k) or "").strip()
        if v:
            return _slug(v)
    return _slug(finding.get("title"))


def _rule_name(finding: dict) -> str:
    cat = finding.get("category") or {}
    for k in ("cwe", "owasp", "wstg"):
        v = str(cat.get(k) or "").strip()
        if v:
            return v
    return str(finding.get("title") or "Finding")


def _help_uri(finding: dict):
    """A standard reference for the rule when a CWE is present (open, non-attributing)."""
    cwe = str((finding.get("category") or {}).get("cwe") or "").strip()
    m = re.match(r"^CWE-([0-9]+)$", cwe)
    if m:
        return f"https://cwe.mitre.org/data/definitions/{m.group(1)}.html"
    return None


def build_sarif(findings: list, now: str | None = None) -> dict:
    """SARIF 2.1.0 log: one run, one rule per vuln-class, one result per reportable finding.
    Deterministic given `now`; rules are emitted in first-seen order."""
    now = now or _utc_now()
    rules = []
    rule_index = {}
    results = []
    for f in findings:
        rid = rule_id(f)
        if rid not in rule_index:
            rule_index[rid] = len(rules)
            rule = {
                "id": rid,
                "name": _rule_name(f),
                "shortDescription": {"text": str(f.get("title") or _rule_name(f))},
                "fullDescription": {"text": str(f.get("impact") or f.get("title") or _rule_name(f))},
                "defaultConfiguration": {"level": _level(_severity(f))},
            }
            help_uri = _help_uri(f)
            if help_uri:
                rule["helpUri"] = help_uri
            rules.append(rule)

        cat = f.get("category") or {}
        title = str(f.get("title") or _rule_name(f))
        impact = str(f.get("impact") or "").strip()
        message = f"{title}. {impact}" if impact else title
        props = {
            "severity": _severity(f),
            "finding_id": str(f.get("id", "")),
            "confidence": str(f.get("confidence", "")),
            "status": str(f.get("status", "")),
        }
        for k in ("cwe", "owasp", "wstg"):
            if cat.get(k):
                props[k] = str(cat[k])
        if f.get("cvss_vector"):
            props["cvss_vector"] = str(f["cvss_vector"])
        if f.get("remediation"):
            props["remediation"] = str(f["remediation"])

        results.append({
            "ruleId": rid,
            "ruleIndex": rule_index[rid],
            "level": _level(_severity(f)),
            "message": {"text": message},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": str(f.get("asset", ""))}
                }
            }],
            "properties": props,
        })

    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [{
            "tool": {"driver": {"name": TOOL_NAME, "rules": rules}},
            "results": results,
            "invocations": [{"executionSuccessful": True, "endTimeUtc": now}],
        }],
    }


def _failure_body(finding: dict) -> str:
    """Multiline <failure> body: impact, reproduction, evidence refs, remediation, references."""
    parts = []
    impact = str(finding.get("impact") or "").strip()
    if impact:
        parts.append(f"Impact: {impact}")
    repro = finding.get("reproduction") or []
    if isinstance(repro, list) and repro:
        parts.append("Reproduction:")
        parts.extend(f"  {i}. {step}" for i, step in enumerate(repro, 1))
    ev_refs = []
    for ev in finding.get("evidence") or []:
        if isinstance(ev, dict):
            ev_refs.append(str(ev.get("ref") or ev.get("file") or ev.get("type") or ""))
    ev_refs = [e for e in ev_refs if e]
    if ev_refs:
        parts.append("Evidence: " + "; ".join(ev_refs))
    remediation = str(finding.get("remediation") or "").strip()
    if remediation:
        parts.append(f"Remediation: {remediation}")
    refs = finding.get("references") or []
    if isinstance(refs, list) and refs:
        parts.append("References: " + "; ".join(str(r) for r in refs))
    return "\n".join(parts) if parts else "No additional details."


def build_junit(findings: list, suite_name: str = TOOL_NAME, now: str | None = None) -> bytes:
    """JUnit XML: one <testcase> with a nested <failure> per reportable finding (CI-compatible). Each
    confirmed finding is a failing test, so a pipeline can gate on 'no confirmed findings'."""
    now = now or _utc_now()
    count = len(findings)
    testsuites = ET.Element("testsuites", {
        "name": TOOL_NAME,
        "tests": str(count),
        "failures": str(count),
        "errors": "0",
    })
    testsuite = ET.SubElement(testsuites, "testsuite", {
        "name": str(suite_name),
        "tests": str(count),
        "failures": str(count),
        "errors": "0",
        "skipped": "0",
        "timestamp": now,
    })
    for f in findings:
        fid = str(f.get("id", ""))
        title = str(f.get("title") or _rule_name(f))
        asset = str(f.get("asset", ""))
        severity = _severity(f)
        case_name = f"{fid} {title}".strip() if fid else title
        classname = _rule_name(f)
        testcase = ET.SubElement(testsuite, "testcase", {
            "classname": classname,
            "name": case_name,
            "time": "0",
        })
        failure = ET.SubElement(testcase, "failure", {
            "type": severity,
            "message": f"[{severity}] {title}" + (f" @ {asset}" if asset else ""),
        })
        failure.text = _failure_body(f)
    try:
        ET.indent(testsuites, space="  ")
    except AttributeError:  # pragma: no cover - Python <3.9
        pass
    return ET.tostring(testsuites, encoding="utf-8", xml_declaration=True)


# ------------------------------- issue-tracker export ------------------------------- #
def _priority(severity: str) -> str:
    """P1(critical)..P5(info) -- the neutral/GitHub priority token."""
    return SEVERITY_TO_PRIORITY.get(str(severity).lower(), "P5")


def _jira_priority(severity: str) -> str:
    """Jira priority NAME (Highest..Lowest)."""
    return SEVERITY_TO_JIRA_PRIORITY.get(str(severity).lower(), "Lowest")


def _component(finding: dict) -> str:
    """The affected component for a ticket: the asset's host (falls back to the raw asset)."""
    asset = str(finding.get("asset", "")).strip()
    if not asset:
        return ""
    m = re.match(r"^[a-zA-Z][a-zA-Z0-9+.\-]*://([^/]+)", asset)
    return m.group(1) if m else asset


def _issue_labels(finding: dict) -> list:
    """Stable label set: security + tool + severity + the vuln-class ids present on the finding."""
    labels = ["security", TOOL_NAME, f"severity:{_severity(finding)}"]
    cat = finding.get("category") or {}
    for k in ("cwe", "owasp", "wstg"):
        v = str(cat.get(k) or "").strip()
        if v:
            labels.append(_slug(v))
    return labels


def _issue_body(finding: dict) -> str:
    """Markdown remediation-ticket body: impact, reproduction, evidence refs, remediation, references."""
    parts = []
    fid = str(finding.get("id", "")).strip()
    sev = _severity(finding)
    header = f"**Finding `{fid}`** · severity **{sev}** · priority **{_priority(sev)}**" if fid \
        else f"severity **{sev}** · priority **{_priority(sev)}**"
    parts.append(header)
    asset = str(finding.get("asset", "")).strip()
    if asset:
        parts.append(f"**Asset:** `{asset}`")
    impact = str(finding.get("impact") or "").strip()
    if impact:
        parts.append(f"### Impact\n{impact}")
    repro = finding.get("reproduction") or []
    if isinstance(repro, list) and repro:
        steps = "\n".join(f"{i}. {step}" for i, step in enumerate(repro, 1))
        parts.append(f"### Reproduction\n{steps}")
    ev_refs = []
    for ev in finding.get("evidence") or []:
        if isinstance(ev, dict):
            ev_refs.append(str(ev.get("ref") or ev.get("file") or ev.get("type") or ""))
    ev_refs = [e for e in ev_refs if e]
    if ev_refs:
        parts.append("### Evidence\n" + "\n".join(f"- {e}" for e in ev_refs))
    remediation = str(finding.get("remediation") or "").strip()
    if remediation:
        parts.append(f"### Remediation\n{remediation}")
    refs = finding.get("references") or []
    if isinstance(refs, list) and refs:
        parts.append("### References\n" + "\n".join(f"- {r}" for r in refs))
    return "\n\n".join(parts)


def build_issue(finding: dict) -> dict:
    """One tracker-neutral remediation ticket for a finding, with ready-to-POST `github` + `jira` projections.
    The neutral core is human-readable; the projections map 1:1 onto the GitHub Issues / Jira create APIs."""
    fid = str(finding.get("id", "")).strip()
    sev = _severity(finding)
    title_text = str(finding.get("title") or _rule_name(finding))
    title = f"[{sev.capitalize()}] {title_text}"
    labels = _issue_labels(finding)
    body = _issue_body(finding)
    cat = finding.get("category") or {}
    track = finding.get("remediation_tracking") or {}

    issue = {
        "finding_id": fid,
        "title": title,
        "severity": sev,
        "priority": _priority(sev),
        "status": str(track.get("status") or "open"),
        "component": _component(finding),
        "asset": str(finding.get("asset", "")),
        "labels": labels,
        "body": body,
    }
    # optional remediation-tracking fields (omitted when absent, so a fresh finding yields a lean ticket)
    for k in ("sla", "due", "assignee", "ticket"):
        v = str(track.get(k) or "").strip()
        if v:
            issue[k] = v
    # optional vuln-class + scoring context
    for k in ("cwe", "owasp", "wstg"):
        if cat.get(k):
            issue[k] = str(cat[k])
    if finding.get("cvss_vector"):
        issue["cvss_vector"] = str(finding["cvss_vector"])
    refs = finding.get("references") or []
    if isinstance(refs, list) and refs:
        issue["references"] = [str(r) for r in refs]

    assignee = str(track.get("assignee") or "").strip()

    # GitHub Issues projection: POST /repos/{owner}/{repo}/issues  {title, body, labels, assignees}
    github = {"title": title, "body": body, "labels": labels}
    if assignee:
        github["assignees"] = [assignee]
    issue["github"] = github

    # Jira projection: POST /rest/api/3/issue  {fields:{summary, description, issuetype, labels, priority, ...}}
    jira_fields = {
        "summary": title,
        "description": body,
        "issuetype": {"name": "Bug"},
        "labels": labels,
        "priority": {"name": _jira_priority(sev)},
    }
    due = str(track.get("due") or "").strip()
    if due:
        jira_fields["duedate"] = due
    if assignee:
        jira_fields["assignee"] = {"name": assignee}
    issue["jira"] = {"fields": jira_fields}

    return issue


def build_issues(findings: list, now: str | None = None) -> dict:
    """The issues.json artifact: one remediation ticket per reportable finding (tracker-neutral + projections)."""
    now = now or _utc_now()
    issues = [build_issue(f) for f in findings]
    return {
        "version": 1,
        "generated": now,
        "tool": TOOL_NAME,
        "count": len(issues),
        "issues": issues,
    }


# ------------------------------- retest-status rollup ------------------------------- #
def _today(now: str | None = None) -> str:
    """The UTC date (YYYY-MM-DD) used to flag overdue remediations; derived from `now` for determinism."""
    s = now or _utc_now()
    return s[:10] if len(s) >= 10 else datetime.now(timezone.utc).strftime("%Y-%m-%d")


def retest_rollup(diff_report: dict, findings=None, today: str | None = None,
                  now: str | None = None) -> dict:
    """Fold the mechanical scan_diff delta together with the findings' remediation_tracking into a retest
    summary. `diff_report` is a scan_diff.py artifact (its `summary` carries new/fixed/unchanged/severity-changed/
    net_delta); `findings` is the current reportable set (for the per-finding tracking block). Pure: no I/O."""
    now = now or _utc_now()
    today = today or _today(now)
    summary = (diff_report or {}).get("summary") or {}
    delta = {k: summary.get(k, 0) for k in
             ("new", "fixed", "unchanged", "severity_changed", "net_delta")}

    status_counts: dict = {}
    overdue = []
    tracked = 0
    findings = findings or []
    for f in findings:
        track = f.get("remediation_tracking") or {}
        raw_status = str(track.get("status") or "").strip().lower()
        if track:
            tracked += 1
        status = raw_status or "untracked"
        status_counts[status] = status_counts.get(status, 0) + 1
        due = str(track.get("due") or "").strip()
        if due and due < today and raw_status not in _CLOSED_RETEST_STATUSES:
            overdue.append({
                "finding_id": str(f.get("id", "")),
                "severity": _severity(f),
                "due": due,
                "status": raw_status or "open",
            })
    overdue.sort(key=lambda r: (r["due"], r["finding_id"]))

    return {
        "version": 1,
        "generated": now,
        "as_of": today,
        "delta": delta,
        "tracked": tracked,
        "untracked": len(findings) - tracked,
        "status_counts": status_counts,
        "overdue": overdue,
    }


def load_consolidated(path) -> object:
    """Read a findings_consolidated.json (bare array or report object). Raises on unreadable/invalid JSON."""
    return json.loads(Path(path).read_text(encoding="utf-8"))


def write_exports(data, out_dir, scan_diff=None) -> dict:
    """Write exports/findings.sarif + exports/junit.xml + exports/issues.json from a loaded consolidated
    artifact. When `scan_diff` (a loaded scan_diff.py report) is given, ALSO write exports/retest_rollup.json.
    Returns {sarif, junit, issues, count[, retest_rollup]}. Atomic writes so a reader never sees a torn file."""
    out = Path(out_dir)
    findings = reportable_findings(data)
    now = _utc_now()
    sarif_path = out / "findings.sarif"
    junit_path = out / "junit.xml"
    issues_path = out / "issues.json"
    atomic_write(sarif_path, json.dumps(build_sarif(findings, now=now), indent=2) + "\n")
    atomic_write(junit_path, build_junit(findings, now=now).decode("utf-8") + "\n")
    atomic_write(issues_path, json.dumps(build_issues(findings, now=now), indent=2) + "\n")
    res = {"sarif": str(sarif_path), "junit": str(junit_path), "issues": str(issues_path),
           "count": len(findings)}
    if scan_diff is not None:
        rollup_path = out / "retest_rollup.json"
        atomic_write(rollup_path,
                     json.dumps(retest_rollup(scan_diff, findings, now=now), indent=2) + "\n")
        res["retest_rollup"] = str(rollup_path)
    return res


def _resolve_input(args) -> Path | None:
    """The consolidated findings path from --input, or <engagement>/report/findings_consolidated.json."""
    if args.input:
        return Path(args.input)
    if args.engagement:
        return Path(args.engagement) / "report" / "findings_consolidated.json"
    return None


def selftest() -> None:
    accepted = {"id": "RS-2026-001", "title": "Reflected XSS in search",
                "asset": "https://app.acme.com/search?q=1", "category": {"cwe": "CWE-79", "owasp": "A03"},
                "severity": "high", "confidence": "confirmed", "status": "verified",
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
                "impact": "Script runs in a victim session.", "remediation": "Encode output.",
                "evidence": [{"type": "request_response", "ref": "poc/xss.http"}],
                "reproduction": ["GET /search?q=<payload>", "observe alert"],
                "review": {"verdict": "accepted", "reviewer": "xss-reflected-verify"}}
    rejected = {"id": "RS-2026-002", "title": "Rejected noise", "asset": "https://app.acme.com/x",
                "category": {"cwe": "CWE-79"}, "severity": "low", "confidence": "tentative",
                "status": "rejected", "evidence": [{"type": "log", "ref": "x"}], "reproduction": ["x"],
                "review": {"verdict": "rejected", "reviewer": "xss-reflected-verify"}}
    dup = {"id": "RS-2026-003", "title": "Dup", "asset": "https://app.acme.com/search?q=9",
           "category": {"cwe": "CWE-79"}, "severity": "high", "confidence": "confirmed",
           "status": "duplicate", "evidence": [{"type": "log", "ref": "y"}], "reproduction": ["x"],
           "review": {"verdict": "accepted", "reviewer": "idor-verify"}}
    comp = {"id": "RS-2026-004", "title": "Kill chain", "asset": "https://app.acme.com/",
            "category": {"cwe": "CWE-79"}, "severity": "critical", "confidence": "confirmed",
            "status": "verified", "composite": True, "evidence": [{"type": "log", "ref": "z"}],
            "reproduction": ["x"], "review": {"verdict": "accepted", "reviewer": "attack-chain-discovery-verify"}}
    blocked = {"id": "RS-2026-005", "title": "Blind SQLi (demo limited)", "asset": "https://api.acme.com/items?id=1",
               "category": {"cwe": "CWE-89"}, "severity": "medium", "confidence": "confirmed",
               "status": "verified", "impact": "DB inference.", "evidence": [{"type": "tool_output", "ref": "p"}],
               "reproduction": ["x"], "review": {"verdict": "blocked", "reviewer": "sqli-blind-verify"}}

    # bare-array and object-wrapped shapes both resolve to the same reportable set.
    arr = [accepted, rejected, dup, comp, blocked]
    obj = {"engagement": "e", "findings": arr, "attack_chains": [comp]}
    want = {"RS-2026-001", "RS-2026-005"}
    assert {f["id"] for f in reportable_findings(arr)} == want, reportable_findings(arr)
    assert {f["id"] for f in reportable_findings(obj)} == want

    # SARIF: schema/version/level map + one rule per class + one result per reportable finding.
    sarif = build_sarif(reportable_findings(arr), now="2026-01-01T00:00:00Z")
    assert sarif["version"] == SARIF_VERSION and sarif["$schema"] == SARIF_SCHEMA
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == TOOL_NAME
    assert len(run["results"]) == 2, run["results"]
    levels = {r["properties"]["finding_id"]: r["level"] for r in run["results"]}
    assert levels["RS-2026-001"] == "error" and levels["RS-2026-005"] == "warning", levels
    rids = {r["id"] for r in run["tool"]["driver"]["rules"]}
    assert rids == {"cwe-79", "cwe-89"}, rids
    # every result's ruleIndex points at its rule
    for r in run["results"]:
        assert run["tool"]["driver"]["rules"][r["ruleIndex"]]["id"] == r["ruleId"]

    # JUnit: parseable, one failing testcase per reportable finding, counts consistent.
    xml_bytes = build_junit(reportable_findings(arr), now="2026-01-01T00:00:00Z")
    root = ET.fromstring(xml_bytes)
    suite = root.find("testsuite")
    assert suite.get("tests") == "2" and suite.get("failures") == "2" and suite.get("errors") == "0"
    cases = suite.findall("testcase")
    assert len(cases) == 2 and all(c.find("failure") is not None for c in cases)

    # empty input -> valid, empty exports (a clean engagement still produces well-formed files).
    empty = build_sarif([], now="2026-01-01T00:00:00Z")
    assert empty["runs"][0]["results"] == []
    empty_junit = ET.fromstring(build_junit([], now="2026-01-01T00:00:00Z"))
    assert empty_junit.find("testsuite").get("tests") == "0"

    # issues.json: one remediation ticket per reportable finding, with github + jira projections.
    issues = build_issues(reportable_findings(arr), now="2026-01-01T00:00:00Z")
    assert issues["count"] == 2 and len(issues["issues"]) == 2
    by_id = {i["finding_id"]: i for i in issues["issues"]}
    xss = by_id["RS-2026-001"]
    assert xss["title"] == "[High] Reflected XSS in search" and xss["priority"] == "P2"
    assert xss["jira"]["fields"]["priority"]["name"] == "High"
    assert xss["github"]["title"] == xss["title"] and "security" in xss["github"]["labels"]
    assert xss["component"] == "app.acme.com" and "cwe-79" in xss["labels"]
    assert xss["status"] == "open"                    # no remediation_tracking -> default open
    assert "Remediation" in xss["body"] and "Reproduction" in xss["body"]

    # remediation_tracking (optional) flows into the ticket + the jira duedate/assignee.
    tracked = dict(accepted, id="RS-2026-009",
                   remediation_tracking={"sla": "7d", "due": "2026-01-10", "status": "in-progress",
                                         "assignee": "appsec"})
    ti = build_issue(tracked)
    assert ti["status"] == "in-progress" and ti["due"] == "2026-01-10" and ti["sla"] == "7d"
    assert ti["jira"]["fields"]["duedate"] == "2026-01-10"
    assert ti["github"]["assignees"] == ["appsec"]

    # retest rollup: consumes a scan_diff summary + folds in remediation_tracking; flags overdue.
    diff = {"summary": {"new": 1, "fixed": 2, "unchanged": 3, "severity_changed": 0, "net_delta": -1}}
    overdue_f = dict(accepted, id="RS-2026-020",
                     remediation_tracking={"due": "2025-12-31", "status": "open"})
    fixed_f = dict(blocked, id="RS-2026-021",
                   remediation_tracking={"due": "2025-12-31", "status": "fixed"})   # closed -> not overdue
    roll = retest_rollup(diff, [overdue_f, fixed_f], now="2026-01-15T00:00:00Z")
    assert roll["delta"]["fixed"] == 2 and roll["delta"]["net_delta"] == -1
    assert roll["tracked"] == 2 and roll["untracked"] == 0
    assert roll["status_counts"] == {"open": 1, "fixed": 1}
    assert [o["finding_id"] for o in roll["overdue"]] == ["RS-2026-020"]            # fixed one excluded

    print("export_formats selftest: OK")


def main() -> int:
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:  # noqa: BLE001
        pass
    ap = argparse.ArgumentParser(
        description="Export an engagement's consolidated findings to SARIF 2.1.0 + JUnit XML + issues.json.")
    ap.add_argument("--input", help="path to findings_consolidated.json")
    ap.add_argument("--engagement", help="engagement dir (reads report/findings_consolidated.json)")
    ap.add_argument("--out-dir", help="output dir for findings.sarif + junit.xml + issues.json "
                                      "(default: <input dir>/exports or <engagement>/report/exports)")
    ap.add_argument("--scan-diff", dest="scan_diff",
                    help="a scan_diff.py report (scan_diff.schema.json); also writes retest_rollup.json")
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--json", action="store_true", dest="as_json")
    args = ap.parse_args()

    if args.selftest:
        selftest()
        return 0

    src = _resolve_input(args)
    if src is None:
        ap.error("choose --input <findings_consolidated.json> or --engagement <dir> (or --selftest)")
    if not src.is_file():
        print(json.dumps({"error": f"not found: {src}"}) if args.as_json else f"[!] not found: {src}")
        return 2
    try:
        data = load_consolidated(src)
    except (OSError, json.JSONDecodeError) as e:
        print(json.dumps({"error": f"unreadable: {e}"}) if args.as_json else f"[!] unreadable: {e}")
        return 2

    if args.out_dir:
        out_dir = Path(args.out_dir)
    elif args.engagement:
        out_dir = Path(args.engagement) / "report" / "exports"
    else:
        out_dir = src.parent / "exports"

    scan_diff = None
    if args.scan_diff:
        sd_path = Path(args.scan_diff)
        if not sd_path.is_file():
            print(json.dumps({"error": f"scan-diff not found: {sd_path}"}) if args.as_json
                  else f"[!] scan-diff not found: {sd_path}")
            return 2
        try:
            scan_diff = json.loads(sd_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as e:
            print(json.dumps({"error": f"scan-diff unreadable: {e}"}) if args.as_json
                  else f"[!] scan-diff unreadable: {e}")
            return 2

    res = write_exports(data, out_dir, scan_diff=scan_diff)
    if args.as_json:
        print(json.dumps(res, indent=2))
    else:
        print(f"# Export formats -- {res['count']} finding(s)")
        print(f"  SARIF 2.1.0 -> {res['sarif']}")
        print(f"  JUnit XML   -> {res['junit']}")
        print(f"  Issues JSON -> {res['issues']}")
        if res.get("retest_rollup"):
            print(f"  Retest roll -> {res['retest_rollup']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
