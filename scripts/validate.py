#!/usr/bin/env python3
"""
validate.py -- Redstrike framework linter (what CI runs). Stdlib only.

Checks across the repo:
  1. every skills/<skill>/review.md embeds a parseable JSON manifest with "artifacts"
  2. every skills/<skill> (except _contract) has SKILL.md + checklist.md + review.md
  3. a skill whose manifest declares a findings.json artifact has a verify.md
  4. every skills/_contract/*.schema.json is valid JSON
  5. every .claude/agents/*.md and .claude/skills/*/SKILL.md has frontmatter with name + description

Exit 0 = all good, 1 = problems (printed).
"""
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FENCE = re.compile(r"```json\s*(\{.*?\})\s*```", re.DOTALL)
FM = re.compile(r"^---\s*\n(.*?)\n---\s*\n", re.DOTALL)

errors = []
checked = {"skills": 0, "manifests": 0, "schemas": 0, "agents": 0, "bindings": 0}


def err(msg):
    errors.append(msg)


def load_manifest(review_path):
    text = review_path.read_text(encoding="utf-8", errors="replace")
    for m in FENCE.finditer(text):
        try:
            obj = json.loads(m.group(1))
        except json.JSONDecodeError as e:
            return None, f"invalid JSON manifest: {e}"
        if isinstance(obj, dict) and "artifacts" in obj:
            return obj, None
    return None, "no JSON manifest with 'artifacts'"


def frontmatter_keys(md_path):
    text = md_path.read_text(encoding="utf-8", errors="replace")
    m = FM.match(text)
    if not m:
        return None
    keys = {}
    for line in m.group(1).splitlines():
        if ":" in line and not line.startswith((" ", "\t")):
            keys[line.split(":", 1)[0].strip()] = True
    return keys


def check_frontmatter(md_path, label):
    keys = frontmatter_keys(md_path)
    if keys is None:
        err(f"{label}: missing frontmatter")
        return
    for k in ("name", "description"):
        if k not in keys:
            err(f"{label}: frontmatter missing '{k}'")


def check_depth_substance(rmap):
    """Lint routing-map.json's `depth_substance` threshold shape (the DEPTH-SUBSTANCE BAR a zero-finding
    `attempted` clear must prove before the completion gate counts it covered). A malformed/incomplete block
    would silently disable or mis-tune the bar — "a gate the workflow can route around is not real" — so any
    drift FAILS. The block is OPTIONAL (absent => coverage.py uses its built-in default); when present it
    must be {default:{min_attempts,min_variants}, classes?:{<category-id>:{min_attempts,min_variants}}} with
    non-negative integers and class keys that are real category ids. Returns a list of error strings."""
    out = []
    cfg = rmap.get("depth_substance")
    if cfg is None:
        return out
    if not isinstance(cfg, dict):
        return ["routing-map.json: 'depth_substance' must be an object {default, classes?}"]

    def _check_entry(where, obj):
        if not isinstance(obj, dict):
            out.append(f"routing-map.json: depth_substance {where} must be an object with integer "
                       f"min_attempts / min_variants")
            return
        for k in ("min_attempts", "min_variants"):
            if k not in obj:
                out.append(f"routing-map.json: depth_substance {where} is missing '{k}'")
            elif not isinstance(obj[k], int) or isinstance(obj[k], bool) or obj[k] < 0:
                out.append(f"routing-map.json: depth_substance {where} '{k}' must be a non-negative integer")

    if "default" not in cfg:
        out.append("routing-map.json: depth_substance must declare a 'default' {min_attempts, min_variants}")
    else:
        _check_entry("default", cfg["default"])
    classes = cfg.get("classes", {})
    if not isinstance(classes, dict):
        out.append("routing-map.json: depth_substance.classes must be an object keyed by category id")
    else:
        valid_ids = {c.get("id") for c in rmap.get("categories", [])}
        for cid, obj in classes.items():
            if cid not in valid_ids:
                out.append(f"routing-map.json: depth_substance.classes has unknown category id '{cid}'")
            _check_entry(f"classes['{cid}']", obj)
    return out


# --- VRT (Vulnerability Rating Taxonomy) primitives -------------------------------------------------
# The pinned bug-bounty rating taxonomy (skills/bug-bounty/refs/vrt/) is the offline source of truth for
# valid VRT paths + baseline priorities. These helpers flatten it and validate a finding's OPTIONAL
# `vrt{}` block: (a) FABRICATION — the claimed path/id must resolve to a real taxonomy node; (b)
# INFLATION — the claimed priority may not be MORE severe (a lower P-number) than the node's baseline
# unless priority_basis=argued-elevation carries a non-empty priority_rationale. This is the QW primitive;
# the full crosswalk/resolver + a verify_completion HARD gate are larger follow-ups (out of scope here).
VRT_DIR = ROOT / "skills" / "bug-bounty" / "refs" / "vrt"
VRT_TAXONOMY_PATH = VRT_DIR / "vulnerability-rating-taxonomy.json"
# Taxonomy ids a scope.yaml `program.taxonomy` may reference (the pinned sets we ship; `none` = pentest).
KNOWN_TAXONOMIES = {"vrt", "none"}
_VRT_PRIO_RE = re.compile(r"^[Pp]?([1-5])$")


def _vrt_priority_int(value):
    """'P3' / '3' / 3 -> 3 ; None / '' / 'varies' -> None. Raises ValueError on anything else."""
    if value is None:
        return None
    if isinstance(value, bool):
        raise ValueError(f"{value!r} is not a P1-P5 priority")
    if isinstance(value, int):
        if 1 <= value <= 5:
            return value
        raise ValueError(f"{value!r} is out of the P1-P5 range")
    s = str(value).strip()
    if not s or s.lower() == "varies":
        return None
    m = _VRT_PRIO_RE.match(s)
    if not m:
        raise ValueError(f"{value!r} is not a P1-P5 priority (or 'varies')")
    return int(m.group(1))


def _vrt_norm_path(p):
    """'A > B > C' -> ('a','b','c') (segment-wise stripped + lowercased; empty segments dropped)."""
    return tuple(seg.strip().lower() for seg in str(p).split(">") if seg.strip())


def flatten_vrt(taxonomy):
    """Flatten the pinned taxonomy's `content` tree to lookups:
         id_paths   { ('server_side_injection','content_spoofing','text_injection'): priority|None }
         name_paths { ('server-side injection','content spoofing','text injection'): priority|None }
         leaf_ids   { 'text_injection': [ (id_path_tuple, priority), ... ] }
       Records EVERY node (category/subcategory/variant), since the VRT assigns priorities at category and
       subcategory level too. `priority` is an int 1-5 or None ('varies')."""
    id_paths, name_paths, leaf_ids = {}, {}, {}

    def walk(node, idtrail, nametrail):
        nid = node.get("id")
        if not isinstance(nid, str) or not nid.strip():
            return
        it = idtrail + (nid.strip().lower(),)
        nm = node.get("name", nid)
        nt = nametrail + (str(nm).strip().lower(),)
        prio = node.get("priority", None)
        id_paths[it] = prio
        name_paths[nt] = prio
        leaf_ids.setdefault(it[-1], []).append((it, prio))
        for c in node.get("children") or []:
            if isinstance(c, dict):
                walk(c, it, nt)

    for cat in (taxonomy or {}).get("content", []):
        if isinstance(cat, dict):
            walk(cat, (), ())
    return {"id_paths": id_paths, "name_paths": name_paths, "leaf_ids": leaf_ids}


def resolve_vrt(vrt, flat):
    """Resolve a finding's vrt{} to (node_key, baseline_priority), or (None, None) if it does not exist.
       Accepts a `>`-joined id-path OR name-path in `path`, optionally disambiguated by a leaf `id`."""
    path = vrt.get("path")
    vid = vrt.get("id")
    if path:
        key = _vrt_norm_path(path)
        if key in flat["id_paths"]:
            return key, flat["id_paths"][key]
        if key in flat["name_paths"]:
            return key, flat["name_paths"][key]
    if isinstance(vid, str) and vid.strip():
        cands = flat["leaf_ids"].get(vid.strip().lower())
        if cands:
            if path:
                pk = _vrt_norm_path(path)
                for it, prio in cands:
                    if it == pk or it[-len(pk):] == pk:
                        return it, prio
            return cands[0]  # resolved to a real node (first match if the id is ambiguous)
    return None, None


def vrt_finding_errors(finding, flat, where="finding"):
    """Validate a single finding's OPTIONAL vrt{} block against the pinned taxonomy. Returns error
       strings (empty = OK). A finding without a vrt{} block is unaffected (normal pentest finding)."""
    out = []
    vrt = finding.get("vrt") if isinstance(finding, dict) else None
    if not isinstance(vrt, dict):
        return out
    key, baseline = resolve_vrt(vrt, flat)
    if key is None:
        label = vrt.get("path") or vrt.get("id") or "<empty>"
        out.append(f"{where}: vrt {label!r} does NOT resolve to a node in the pinned taxonomy "
                   f"(fabricated VRT category)")
        return out
    basis = vrt.get("priority_basis", "baseline")
    if basis not in ("baseline", "argued-elevation", "argued-reduction"):
        out.append(f"{where}: vrt.priority_basis {basis!r} must be "
                   f"baseline/argued-elevation/argued-reduction")
    rationale = (vrt.get("priority_rationale") or "").strip()
    claimed = None
    try:
        claimed = _vrt_priority_int(vrt.get("priority"))
    except ValueError as e:
        out.append(f"{where}: vrt.priority {e}")
    # lower P-number = MORE severe; stronger-than-baseline means claimed < baseline.
    inflated = claimed is not None and baseline is not None and claimed < baseline
    if inflated:
        if basis != "argued-elevation":
            out.append(f"{where}: vrt.priority P{claimed} is STRONGER than the taxonomy baseline "
                       f"P{baseline} but priority_basis is {basis!r} — inflation; require "
                       f"'argued-elevation' + a priority_rationale")
        elif not rationale:
            out.append(f"{where}: vrt.priority P{claimed} elevated above baseline P{baseline} "
                       f"(argued-elevation) but priority_rationale is empty")
    elif basis in ("argued-elevation", "argued-reduction") and not rationale:
        out.append(f"{where}: vrt.priority_basis {basis!r} requires a non-empty priority_rationale")
    return out


def severity_basis_errors(finding, where="finding"):
    """Validate a single finding's OPTIONAL `severity_basis` axis-reconciliation field for pure
       field-INTERNAL consistency (mirrors vrt_finding_errors). validate.py is stdlib-only and does NOT
       compute CVSS, so it does NOT check the drift DIRECTION (declared-vs-computed) — that is
       verify_completion._cvss_drift_check's job; here we only enforce the field's own invariants. Returns
       error strings (empty = OK). A finding without `severity_basis` is unaffected (default = baseline)."""
    out = []
    if not isinstance(finding, dict):
        return out
    basis = finding.get("severity_basis")
    if basis is None:
        return out  # absent -> baseline, nothing to check
    if basis not in ("baseline", "demonstrated-vs-potential", "argued-elevation"):
        out.append(f"{where}: severity_basis {basis!r} must be "
                   f"baseline/demonstrated-vs-potential/argued-elevation")
        return out
    rationale = str(finding.get("severity_rationale") or "").strip()
    if basis == "argued-elevation" and not rationale:
        out.append(f"{where}: severity_basis 'argued-elevation' requires a non-empty severity_rationale "
                   f"(the argument for rating business severity above the CVSS arithmetic)")
    if basis == "demonstrated-vs-potential" and finding.get("potential_severity") is None:
        out.append(f"{where}: severity_basis 'demonstrated-vs-potential' requires potential_severity to be "
                   f"set (the vector's best-case the demonstrated severity is measured against)")
    return out


def scope_program_errors(program, known=None, where="scope.yaml"):
    """Validate a scope.yaml `program` mapping (a dict). Returns error strings. Absent program => an
       ordinary pentest engagement, nothing to check."""
    known = KNOWN_TAXONOMIES if known is None else known
    out = []
    if not isinstance(program, dict):
        return out
    plat = program.get("platform", "none")
    if plat not in ("bugcrowd", "hackerone", "none", None, ""):
        out.append(f"{where}: program.platform {plat!r} must be bugcrowd/hackerone/none")
    tax = program.get("taxonomy", "none")
    if tax not in known:
        out.append(f"{where}: program.taxonomy {tax!r} is not a known/pinned taxonomy "
                   f"({sorted(known)})")
    return out


def _parse_simple_block(yaml_text, block):
    """Stdlib extractor for a one-level mapping under a top-level `block:` key in SIMPLE YAML (our
       template's program block is flat `key: value` lines). validate.py is stdlib-only (no PyYAML), so
       this reads just enough to lint the template; the runtime gate parses scope.yaml with real YAML."""
    out = {}
    in_block = False
    indent = None
    for ln in yaml_text.splitlines():
        if re.match(rf"^{re.escape(block)}\s*:\s*(#.*)?$", ln):
            in_block = True
            continue
        if not in_block:
            continue
        if not ln.strip() or ln.lstrip().startswith("#"):
            continue
        if not ln.startswith((" ", "\t")):
            break  # a non-indented line ends the block
        m = re.match(r"^(\s+)([A-Za-z0-9_]+)\s*:\s*(.*)$", ln)
        if not m:
            continue
        sp, k, v = m.groups()
        if indent is None:
            indent = len(sp)
        if len(sp) != indent:
            continue  # only the block's own direct keys
        v = v.split("#", 1)[0].strip().strip('"').strip("'")
        out[k] = v
    return out


def vrt_selftest(flat):
    """Deterministic VRT-validation self-check against the pinned taxonomy (mirrors the cvss self-test).
       Returns a list of failure strings; [] = all cases behaved as expected."""
    fails = []

    def expect(name, errs, want_fail):
        got_fail = bool(errs)
        if got_fail != want_fail:
            fails.append(f"vrt selftest [{name}]: expected {'FAIL' if want_fail else 'PASS'} but got "
                         + (f"FAIL {errs}" if got_fail else "PASS"))

    ssi_ti = "server_side_injection > content_spoofing > text_injection"   # baseline P5
    ssi_if = "server_side_injection > content_spoofing > iframe_injection"  # baseline P3
    # real path at baseline -> PASS (by id-path and by display-name path)
    expect("real-baseline", vrt_finding_errors(
        {"vrt": {"path": ssi_ti, "id": "text_injection", "priority": "P5", "priority_basis": "baseline"}}, flat), False)
    expect("real-name-path", vrt_finding_errors(
        {"vrt": {"path": "Server-Side Injection > Content Spoofing > Text Injection", "priority": "P5"}}, flat), False)
    # the real incident: a fabricated (non-existent) VRT category -> FAIL
    expect("fabricated", vrt_finding_errors(
        {"vrt": {"path": "Broken Access Control — Improper Authorization / Server-Side", "priority": "P3"}}, flat), True)
    # inflation: P3 on a P5-baseline class with no argued basis -> FAIL
    expect("inflation-nobasis", vrt_finding_errors(
        {"vrt": {"path": ssi_ti, "priority": "P3", "priority_basis": "baseline"}}, flat), True)
    # inflation declared argued-elevation but NO rationale -> FAIL
    expect("inflation-norationale", vrt_finding_errors(
        {"vrt": {"path": ssi_ti, "priority": "P3", "priority_basis": "argued-elevation"}}, flat), True)
    # inflation argued-elevation WITH rationale -> PASS (the legitimate RS-2026-062 shape)
    expect("inflation-argued-ok", vrt_finding_errors(
        {"vrt": {"path": ssi_ti, "priority": "P3", "priority_basis": "argued-elevation",
                 "priority_rationale": "demonstrated cross-user nickname spoofing, not plain text injection"}}, flat), False)
    # reduction (weaker than baseline) with argued-reduction + rationale -> PASS
    expect("reduction-ok", vrt_finding_errors(
        {"vrt": {"path": ssi_if, "priority": "P5", "priority_basis": "argued-reduction",
                 "priority_rationale": "no sensitive action is framed"}}, flat), False)
    # a bad priority token -> FAIL
    expect("bad-priority", vrt_finding_errors({"vrt": {"path": ssi_ti, "priority": "P9"}}, flat), True)
    # a normal finding with NO vrt block -> PASS (unaffected)
    expect("no-vrt", vrt_finding_errors({"id": "RS-2026-001", "severity": "low"}, flat), False)
    # scope program.taxonomy checks
    expect("scope-vrt-ok", scope_program_errors({"platform": "bugcrowd", "taxonomy": "vrt"}), False)
    expect("scope-none-ok", scope_program_errors({"platform": "none", "taxonomy": "none"}), False)
    expect("scope-bad-tax", scope_program_errors({"platform": "bugcrowd", "taxonomy": "madeup"}), True)
    expect("scope-bad-platform", scope_program_errors({"platform": "nope", "taxonomy": "none"}), True)
    return fails


def severity_basis_selftest():
    """Deterministic severity_basis-validation self-check (mirrors vrt_selftest). Pure field-internal
       consistency only (no CVSS). Returns a list of failure strings; [] = all cases behaved as expected."""
    fails = []

    def expect(name, errs, want_fail):
        got_fail = bool(errs)
        if got_fail != want_fail:
            fails.append(f"severity_basis selftest [{name}]: expected {'FAIL' if want_fail else 'PASS'} "
                         + (f"but got FAIL {errs}" if got_fail else "but got PASS"))

    # absent -> baseline, unaffected (an ordinary finding)
    expect("absent", severity_basis_errors({"id": "RS-2026-001", "severity": "high"}), False)
    # explicit baseline -> PASS
    expect("baseline", severity_basis_errors({"severity_basis": "baseline"}), False)
    # an unknown basis value -> FAIL
    expect("bad-value", severity_basis_errors({"severity_basis": "made-up"}), True)
    # argued-elevation WITH a rationale -> PASS (the shopware RS-2026-* inflation shape)
    expect("argued-ok", severity_basis_errors(
        {"severity_basis": "argued-elevation", "severity_rationale": "cross-tenant data integrity impact"}), False)
    # argued-elevation with NO rationale -> FAIL
    expect("argued-norationale", severity_basis_errors({"severity_basis": "argued-elevation"}), True)
    # argued-elevation with a blank/whitespace rationale -> FAIL
    expect("argued-blank", severity_basis_errors(
        {"severity_basis": "argued-elevation", "severity_rationale": "   "}), True)
    # demonstrated-vs-potential WITH potential_severity set -> PASS
    expect("dvp-ok", severity_basis_errors(
        {"severity_basis": "demonstrated-vs-potential", "severity": "low", "potential_severity": "high"}), False)
    # demonstrated-vs-potential WITHOUT potential_severity -> FAIL
    expect("dvp-nopotential", severity_basis_errors(
        {"severity_basis": "demonstrated-vs-potential", "severity": "low"}), True)
    return fails


def check_vrt():
    """23 — pinned VRT taxonomy + finding-vrt fabrication/inflation + scope program.taxonomy (the QW
       reporting-VRT primitives; wired here like the cvss/coverage self-tests)."""
    checked["vrt"] = 1
    if not VRT_TAXONOMY_PATH.is_file():
        err("skills/bug-bounty/refs/vrt/vulnerability-rating-taxonomy.json missing (the pinned VRT taxonomy)")
        return
    try:
        tax = json.loads(VRT_TAXONOMY_PATH.read_text(encoding="utf-8"))
    except json.JSONDecodeError as e:
        err(f"vulnerability-rating-taxonomy.json: invalid JSON: {e}")
        return
    meta = tax.get("_meta") if isinstance(tax, dict) else None
    if not isinstance(meta, dict):
        err("vulnerability-rating-taxonomy.json: missing provenance `_meta` block")
    else:
        for req in ("upstream_source", "upstream_ref", "upstream_version", "fetched_at", "refresh_policy"):
            if not meta.get(req):
                err(f"vulnerability-rating-taxonomy.json: _meta is missing provenance key '{req}'")
    flat = flatten_vrt(tax if isinstance(tax, dict) else {})
    if not flat["id_paths"]:
        err("vulnerability-rating-taxonomy.json: no paths parsed from `content` (empty/malformed taxonomy)")
        return
    if not any(p is not None for p in flat["id_paths"].values()):
        err("vulnerability-rating-taxonomy.json: no node carries a baseline priority "
            "(a taxonomy with no priorities cannot gate inflation)")
    anchor = ("server_side_injection", "content_spoofing", "text_injection")
    if flat["id_paths"].get(anchor) != 5:
        err("vulnerability-rating-taxonomy.json: anchor path "
            "server_side_injection>content_spoofing>text_injection must be baseline P5 "
            f"(got {flat['id_paths'].get(anchor)!r}) — pinned-taxonomy drift")
    for f in vrt_selftest(flat):
        err(f)
    # severity_basis axis-reconciliation field self-check (L-C) — the demonstrated-severity-vs-CVSS
    # reconciliation field validated alongside the VRT headline axis; wired here like vrt_selftest.
    checked["severity_basis"] = 1
    for f in severity_basis_selftest():
        err(f)
    # (c) the TEMPLATE scope.yaml program.taxonomy must reference a known/pinned taxonomy
    tmpl = ROOT / "engagements" / "_template" / "scope.yaml"
    if tmpl.is_file():
        prog = _parse_simple_block(tmpl.read_text(encoding="utf-8", errors="replace"), "program")
        if not prog:
            err("engagements/_template/scope.yaml: missing the structured `program:` block")
        else:
            for e in scope_program_errors(prog, where="engagements/_template/scope.yaml"):
                err(e)
    # (d) the CWE/finding-class -> VRT crosswalk: it must parse, carry provenance, and EVERY target path
    # must resolve to a real node in the pinned taxonomy (a crosswalk entry pointing at a non-existent VRT
    # node is a HARD failure — the resolver would hand the submission generator a fabricated path).
    check_vrt_crosswalk(flat)


def check_vrt_crosswalk(flat):
    """Validate skills/bug-bounty/refs/vrt/vrt_crosswalk.json: parse + provenance + every `path` resolves."""
    xw_path = VRT_DIR / "vrt_crosswalk.json"
    if not xw_path.is_file():
        err("skills/bug-bounty/refs/vrt/vrt_crosswalk.json missing (the CWE/class -> VRT crosswalk)")
        return
    try:
        xw = json.loads(xw_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as e:
        err(f"vrt_crosswalk.json: invalid JSON: {e}")
        return
    if not isinstance(xw, dict):
        err("vrt_crosswalk.json: top-level must be an object")
        return
    if not isinstance(xw.get("_meta"), dict):
        err("vrt_crosswalk.json: missing provenance `_meta` block")
    n_targets = 0
    for section in ("cwe", "class"):
        entries = xw.get(section)
        if entries is None:
            continue
        if not isinstance(entries, dict):
            err(f"vrt_crosswalk.json: `{section}` must be an object")
            continue
        for key, entry in entries.items():
            if isinstance(entry, dict) and isinstance(entry.get("candidates"), list):
                cands = [c for c in entry["candidates"] if isinstance(c, dict)]
            elif isinstance(entry, dict) and entry.get("path"):
                cands = [entry]
            else:
                err(f"vrt_crosswalk.json: {section}.{key} has no `path` or `candidates`")
                continue
            if not cands:
                err(f"vrt_crosswalk.json: {section}.{key} has an empty candidate list")
            for cand in cands:
                n_targets += 1
                p = cand.get("path")
                norm = _vrt_norm_path(p) if p else ()
                if not p or (norm not in flat["id_paths"] and norm not in flat["name_paths"]):
                    err(f"vrt_crosswalk.json: {section}.{key} target path {p!r} does NOT resolve in the "
                        f"pinned taxonomy (crosswalk points at a non-existent VRT node)")
                elif cand.get("id") and str(cand["id"]).strip().lower() != norm[-1]:
                    err(f"vrt_crosswalk.json: {section}.{key} id {cand['id']!r} is not the leaf of path "
                        f"{p!r} (expected {norm[-1]!r})")
    checked["vrt_crosswalk"] = n_targets


# 1 + 2 + 3 — skills
skills_dir = ROOT / "skills"
for sk in sorted(p for p in skills_dir.iterdir() if p.is_dir() and p.name != "_contract"):
    checked["skills"] += 1
    for req in ("SKILL.md", "checklist.md", "review.md"):
        if not (sk / req).is_file():
            err(f"{sk.name}: missing {req}")
    review = sk / "review.md"
    if review.is_file():
        checked["manifests"] += 1
        obj, problem = load_manifest(review)
        if problem:
            err(f"{sk.name}/review.md: {problem}")
        else:
            arts = obj.get("artifacts", [])
            if any(a.get("path") == "findings.json" for a in arts):
                if not (sk / "verify.md").is_file():
                    err(f"{sk.name}: manifest declares findings.json but has no verify.md")
            # a `schema` ref must resolve to a real _contract schema, else the runtime
            # gate (verify_completion.check_artifact) SILENTLY skips validation for it.
            for a in arts:
                ref = a.get("schema")
                if not ref:
                    continue
                checked["schema_refs"] = checked.get("schema_refs", 0) + 1
                aid = a.get("id", a.get("path", "?"))
                if not (isinstance(ref, str) and ref.startswith("skills/_contract/")
                        and ref.endswith(".schema.json")):
                    err(f"{sk.name}/review.md: artifact '{aid}' schema ref '{ref}' "
                        f"is not a skills/_contract/*.schema.json path")
                elif not (ROOT / ref).is_file():
                    err(f"{sk.name}/review.md: artifact '{aid}' references missing schema '{ref}'")

# 4 — schemas
for schema in sorted((skills_dir / "_contract").glob("*.schema.json")):
    checked["schemas"] += 1
    try:
        json.loads(schema.read_text(encoding="utf-8"))
    except json.JSONDecodeError as e:
        err(f"{schema.name}: invalid JSON: {e}")

# 4b — schema versioning: finding / attack_chain / *_context artifacts must declare a `version` field so
# their shape can evolve without silently breaking consumers (extends the map_version pattern). A drift
# guard: if the field is dropped, this fails.
for scm in sorted((skills_dir / "_contract").glob("*_context.schema.json")) + [
        skills_dir / "_contract" / "attack_chain.schema.json"]:
    if not scm.is_file():
        continue
    try:
        d = json.loads(scm.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        continue  # already reported by check 4
    checked["schema_version"] = checked.get("schema_version", 0) + 1
    if "version" not in (d.get("properties") or {}):
        err(f"{scm.name}: schema must declare a root 'version' property (schema-versioning drift)")
fsp = skills_dir / "_contract" / "finding.schema.json"
if fsp.is_file():
    try:
        fd = json.loads(fsp.read_text(encoding="utf-8"))
        checked["schema_version"] = checked.get("schema_version", 0) + 1
        if "version" not in ((fd.get("$defs", {}).get("finding", {}) or {}).get("properties") or {}):
            err("finding.schema.json: $defs/finding must declare a 'version' property (schema-versioning drift)")
    except json.JSONDecodeError:
        pass

# 4c — recon-completeness schema drift guard: recon_depth.schema.json backs BOTH the content-discovery
# recon-depth floor (recall_audit.recon_depth_gaps) AND the per-source provenance floor
# (recall_audit.source_provenance_gaps) + the cross-feeder subdomain reconciliation. The HARD close-gates
# (_recon_depth_errors / _recon_source_errors / _subdomain_reconciliation_errors) depend on this contract, so
# assert the schema is present and declares its two consumers (hosts[] + source_provenance) so it can't
# silently rot away. The source maps are intentionally open (additionalProperties) because recon output
# varies; the engine's RECON_RUNGS / OSINT_SOURCES / HOSTDISC_SOURCES are the authoritative source names.
rdsp = skills_dir / "_contract" / "recon_depth.schema.json"
if not rdsp.is_file():
    err("recon_depth.schema.json missing (the recon-completeness declaration the recon-depth / recon-source / "
        "subdomain-reconciliation close-gates read)")
else:
    try:
        rdd = json.loads(rdsp.read_text(encoding="utf-8"))
        checked["recon_depth_schema"] = 1
        _rdprops = (rdd.get("properties") or {})
        _rddefs = (rdd.get("$defs") or {})
        for _need in ("hosts", "source_provenance"):
            if _need not in _rdprops:
                err(f"recon_depth.schema.json: missing top-level '{_need}' property (the recon-completeness "
                    "gate contract covers BOTH hosts[] depth AND per-source provenance)")
        for _need in ("rung", "host", "source_entry", "source_provenance"):
            if _need not in _rddefs:
                err(f"recon_depth.schema.json: missing $defs/{_need} (schema drift vs the recall_audit engine)")
    except json.JSONDecodeError as e:
        err(f"recon_depth.schema.json: invalid JSON: {e}")

# 5 — .claude agents + skill bindings
agents_dir = ROOT / ".claude" / "agents"
if agents_dir.is_dir():
    for a in sorted(agents_dir.glob("*.md")):
        checked["agents"] += 1
        check_frontmatter(a, f".claude/agents/{a.name}")

cskills = ROOT / ".claude" / "skills"
if cskills.is_dir():
    for sd in sorted(p for p in cskills.iterdir() if p.is_dir()):
        checked["bindings"] += 1
        skill_md = sd / "SKILL.md"
        if not skill_md.is_file():
            err(f".claude/skills/{sd.name}: missing SKILL.md")
        else:
            check_frontmatter(skill_md, f".claude/skills/{sd.name}/SKILL.md")

# 6 — cvss calculator self-check (deterministic scoring reporting/verify rely on)
sys.path.insert(0, str(ROOT / "scripts"))
try:
    import cvss as _cvss
    for vec, want_score, want_rating in _cvss._SELFTEST:
        checked["cvss"] = checked.get("cvss", 0) + 1
        try:
            score, rating, _ = _cvss.score_vector(vec)
        except Exception as e:  # noqa: BLE001
            err(f"cvss: {vec} raised {e}")
            continue
        if abs(score - want_score) > 1e-9 or rating != want_rating:
            err(f"cvss: {vec} -> {score} {rating}, expected {want_score} {want_rating}")
except ImportError as e:
    err(f"cvss: cannot import scripts/cvss.py: {e}")

# 6b — vrt resolver self-check (the deterministic CWE/class -> VRT crosswalk + resolver the bug-bounty
# submission generator relies on). Wired like the cvss self-test so CI runs it on every push.
try:
    import vrt as _vrt
    checked["vrt_selftest"] = 1
    _vrt.selftest()
except BaseException as e:  # noqa: BLE001 — selftest asserts; a data-load failure must surface here too
    err(f"vrt.py selftest failed: {e}")

# 7 — routing map covers every executor exactly once (so a new class can't silently become an orphan)
map_path = ROOT / "skills" / "_contract" / "routing-map.json"
if not map_path.is_file():
    err("skills/_contract/routing-map.json missing")
else:
    try:
        rmap = json.loads(map_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as e:
        rmap = None
        err(f"routing-map.json: invalid JSON: {e}")
    if rmap:
        checked["routing"] = 1
        executors = {p.name for p in skills_dir.iterdir()
                     if p.is_dir() and (p / "verify.md").is_file()}
        mapped = [a for c in rmap.get("categories", []) for a in c.get("agents", [])]
        mapped_set = set(mapped)
        for miss in sorted(executors - mapped_set):
            err(f"routing-map.json: executor '{miss}' is routed by no category (orphan — wire a trigger)")
        for extra in sorted(mapped_set - executors):
            err(f"routing-map.json: agent '{extra}' has no skills/{extra}/ dir")
        if len(mapped) != len(mapped_set):
            dups = sorted({a for a in mapped if mapped.count(a) > 1})
            err(f"routing-map.json: executor(s) mapped to >1 category: {', '.join(dups)}")
        vocab = set(rmap.get("signals", {}))
        for c in rmap.get("categories", []):
            for t in c.get("triggers", []):
                if t not in vocab:
                    err(f"routing-map.json: category '{c['id']}' uses undefined signal '{t}'")
            if not c.get("baseline") and c.get("phase") != "capability" and not c.get("skip_reason"):
                err(f"routing-map.json: category '{c['id']}' is non-baseline but has no skip_reason")

        # 7b — signal provenance: every category trigger signal must have a DECLARED emitter in
        # signal_sources, else it is a STARVED EXECUTOR — nothing emits the signal, so the category
        # silently skips itself on a signal-driven coverage plan (the subdomain-takeover/asset:dangling-dns
        # leak). Producers must be a real recon-feeder skills/ dir or a special (operator/post-ex/pipeline).
        sources = {k: v for k, v in rmap.get("signal_sources", {}).items() if k != "_comment"}
        SPECIAL_PRODUCERS = {"operator", "post-exploitation", "pipeline"}
        skill_dirs = {p.name for p in (ROOT / "skills").iterdir() if p.is_dir()}
        for c in rmap.get("categories", []):
            if c.get("phase") == "capability":
                continue
            for t in c.get("triggers", []):
                if not sources.get(t):
                    err(f"routing-map.json: category '{c['id']}' trigger '{t}' has NO producer in "
                        f"signal_sources — starved executor (nothing emits '{t}', so it silently skips)")
        for sig, producers in sources.items():
            if sig not in vocab:
                err(f"routing-map.json: signal_sources has unknown signal '{sig}' (not in the vocab)")
            if not isinstance(producers, list) or not producers:
                err(f"routing-map.json: signal_sources['{sig}'] must be a non-empty producer list")
                continue
            for p in producers:
                if p not in SPECIAL_PRODUCERS and p not in skill_dirs:
                    err(f"routing-map.json: signal_sources['{sig}'] names unknown producer '{p}' "
                        f"(not a skills/ feeder, not a special {sorted(SPECIAL_PRODUCERS)})")
        for sig in sorted(vocab - set(sources)):
            err(f"routing-map.json: signal '{sig}' is in the vocab but has no signal_sources producer "
                f"(dead signal — give it a producer or remove it)")
        checked["signal_provenance"] = len(sources)

        # 7c — signal-vocabulary schema sync: skills/_contract/signals.schema.json enumerates the SAME
        # closed vocabulary routing-map.json declares, so coordination artifacts (the re-convergence inbox,
        # coverage_ledger.signals_used, the signals feeder) can be validated against one source. Any drift in
        # either direction is a FAIL — a signal in the vocab but not the schema can't be validated, and a
        # signal in the schema but not the vocab routes to nothing (the sink:dom-backlink leak shape).
        sig_schema_path = ROOT / "skills" / "_contract" / "signals.schema.json"
        if not sig_schema_path.is_file():
            err("skills/_contract/signals.schema.json missing (the signal-vocabulary schema)")
        else:
            try:
                sig_schema = json.loads(sig_schema_path.read_text(encoding="utf-8"))
            except json.JSONDecodeError as e:
                sig_schema = None
                err(f"signals.schema.json: invalid JSON: {e}")
            if sig_schema is not None:
                checked["signal_vocab"] = 1
                schema_vocab = set((sig_schema.get("$defs", {}).get("signal", {}) or {}).get("enum", []) or [])
                if not schema_vocab:
                    err("signals.schema.json: $defs/signal/enum is empty or missing (no vocabulary)")
                for extra in sorted(schema_vocab - vocab):
                    err(f"signals.schema.json: enum has '{extra}' which routing-map.json does not declare "
                        f"(a signal that routes to nothing)")
                for missing in sorted(vocab - schema_vocab):
                    err(f"signals.schema.json: enum is MISSING '{missing}' from the routing-map vocab "
                        f"(it could not be validated at ingest)")

        # 7d — depth-substance threshold shape (the DEPTH-SUBSTANCE BAR config; see check_depth_substance)
        for _dse in check_depth_substance(rmap):
            err(_dse)
        checked["depth_substance"] = checked.get("depth_substance", 0) + 1

        # 7e — KIND_ROUTES route-target drift guard: surface.py's KIND_ROUTES maps each coarse surface KIND
        # to the category ids whose executors SHOULD consume a surface of that kind, and
        # surface.untested_by_category drives the per-element BREADTH gate off those `routed_to` targets. If a
        # category CONSUMES a param/form/header-family surface (its trigger is in surface.PARAM_FORM_HEADER_
        # SIGNALS) but is NOT a KIND_ROUTES target, a discovered param/form/header is never "owed" to it, so
        # the breadth gate is BLIND to that class's gap (the leak that left parameter-pollution /
        # prototype-pollution / crlf-injection / email-injection / ldap-injection with ZERO breadth
        # enforcement). This lints the table against the routing map so it can't rot — mirroring the
        # VALID_KINDS schema-enum drift guard, but for the route TARGETS vs the routing-map triggers.
        try:
            import importlib.util as _ilu7e
            _kspec = _ilu7e.spec_from_file_location("rs_surface_kindroutes", ROOT / "scripts" / "surface.py")
            _km = _ilu7e.module_from_spec(_kspec)
            _kspec.loader.exec_module(_km)
            _kind_routes = getattr(_km, "KIND_ROUTES", None)
            _pfh_signals = getattr(_km, "PARAM_FORM_HEADER_SIGNALS", None)
        except Exception as _e7e:  # noqa: BLE001
            _kind_routes, _pfh_signals = None, None
            err(f"surface.py: could not load KIND_ROUTES for the route-target drift guard: {_e7e}")
        if _kind_routes is not None and _pfh_signals:
            _route_targets = {cat for targets in _kind_routes.values() for cat in (targets or [])}
            _pfh = set(_pfh_signals)
            for c in rmap.get("categories", []):
                # capability MECHANISMS (browser-exploit/exploit-generator) own no breadth surface — the
                # finding belongs to the invoking class — so they are not KIND_ROUTES targets by design.
                if c.get("phase") == "capability":
                    continue
                _hit = set(c.get("triggers", []) or []) & _pfh
                if _hit and c["id"] not in _route_targets:
                    err(f"surface.py KIND_ROUTES: category '{c['id']}' consumes a param/form/header surface "
                        f"(triggers {sorted(_hit)}) but is NOT a KIND_ROUTES target — a discovered "
                        f"param/form/header is never owed to it, so the per-element breadth gate is blind to "
                        f"its gap. Add '{c['id']}' to the right KIND_ROUTES kind(s) in scripts/surface.py.")
            checked["kind_routes"] = len(_route_targets)

# --- shared module-selftest runner ------------------------------------------------------------------------
# ONE implementation of the identical path-load -> exec -> stdout-suppressed .selftest() -> checked[key]=1
# block the self-testing scripts below each repeated verbatim. Behaviour-preserving: an absent target is
# skipped (every target ships in-repo; the inline blocks guarded is_file the same way), the module is
# registered in sys.modules under its lint name so a module that defines dataclasses resolves, an optional
# extra_check(module) runs AFTER a passing selftest for the few blocks with an extra invariant, and any
# failure routes to err() with the identical "<file>.py selftest failed: <e>" message.
def _run_module_selftest(rel_path, key, *, extra_check=None):
    p = ROOT / rel_path
    if not p.is_file():
        return
    try:
        import importlib.util
        import io
        import contextlib
        mod_name = f"rs_{key}_lint"
        spec = importlib.util.spec_from_file_location(mod_name, p)
        mod = importlib.util.module_from_spec(spec)
        sys.modules[mod_name] = mod
        spec.loader.exec_module(mod)
        with contextlib.redirect_stdout(io.StringIO()):
            mod.selftest()
        if extra_check is not None:
            extra_check(mod)
        checked[key] = 1
    except BaseException as e:  # noqa: BLE001 — selftest asserts / may sys.exit on a bad spec
        err(f"{p.name} selftest failed: {e}")


def _reproduce_extra(mod):
    # the harness threshold must mirror the scorer's race/timing flag threshold (no drift)
    if mod.RELIABILITY_MIN != 0.8:
        err(f"reproduce.py: RELIABILITY_MIN {mod.RELIABILITY_MIN} must mirror evidence_score's 0.8")


# 8 — coverage.py routing/ledger self-test
_run_module_selftest("scripts/coverage.py", "coverage")

# 8b — sqli_union self-test (UNION column-count derivation must stay open-ended; Juice Shop 10-col regression)
_run_module_selftest("scripts/sqli_union.py", "sqli_union")

# 8b2 — jwt_placements self-test (forged token must ride a header AND a cookie; no header-only clean)
_run_module_selftest("scripts/jwt_placements.py", "jwt_placements")

# 8b3 — dangling_dns self-test (recon emits asset:dangling-dns so subdomain-takeover isn't skipped)
_run_module_selftest("scripts/dangling_dns.py", "dangling_dns")

# 8c — escalation ladder self-test (empty-class escalation decisions stay deterministic)
_run_module_selftest("scripts/escalation.py", "escalation")

# 8e0 — recon_norm self-test (the ONE canonical recon normalizer: host_key / host_name / node_key /
# url_path / param_key — the single source of truth the four gate-spine normalizers route through)
_run_module_selftest("scripts/recon_norm.py", "recon_norm")

# 8e — surface-coverage ledger self-test (route/validate/plan stay deterministic)
_run_module_selftest("scripts/surface.py", "surface")

# 8f — reconverge self-test (finding->recon re-convergence fixpoint stays deterministic + terminates)
_run_module_selftest("scripts/reconverge.py", "reconverge")

# 8f2 — recon_converge self-test (intra-recon feeder->feeder seeding fixpoint stays deterministic)
_run_module_selftest("scripts/recon_converge.py", "recon_converge")

# 8f3 — surface_diff self-test (recon-surface diff across runs: auth-gate flips + new-surface routing)
_run_module_selftest("scripts/surface_diff.py", "surface_diff")

# 8d — recall_audit self-test (the "what did we miss?" altitude stays deterministic)
_run_module_selftest("scripts/recall_audit.py", "recall_audit")

# 8f2 — reproduce self-test (the MEASURED per-finding reproducibility harness that PRODUCES the
# reliability_runs/reliability_hits evidence_score consumes: hit-counting by the finding's own criterion,
# the bounded-K + rate-limit loop, and the hard refusal to auto-repeat non-idempotent/destructive probes).
# extra_check: the harness threshold must mirror the scorer's race/timing flag threshold (no drift).
_run_module_selftest("scripts/reproduce.py", "reproduce", extra_check=_reproduce_extra)

# 8g — dedup self-test (deterministic cross-agent de-duplication: canonical key + merge selection)
_run_module_selftest("scripts/dedup.py", "dedup")

# 8h — chain_validate self-test (attack-chain integrity: step->accepted finding + composite flag)
_run_module_selftest("scripts/chain_validate.py", "chain_validate")

# 8i — structvalidate self-test (the shared stdlib structural validator console.py serves artifacts
# through; keeps strict/lenient + the js-analysis drift-catch deterministic)
_run_module_selftest("scripts/structvalidate.py", "structvalidate")

# 8j — residuals self-test (the close-time artifact-residual reaper + reconcile + process-reap plan stay
# deterministic: reconcile cleaned/uncleaned/flagged, collapse folding, and the reaper targeting ONLY
# engagement-spawned pids — pure logic, no process is spawned/killed)
_run_module_selftest("scripts/residuals.py", "residuals")

# 8j2 — conversion_kit self-test (D1: the Operator Conversion Kit aggregator stays deterministic —
# blocker classification, the one-action/confirm mapping, the finding/coverage/residual source extractors,
# the severity-first ranking, and markdown rendering — pure logic, read-only, adds no attack capability)
_run_module_selftest("scripts/conversion_kit.py", "conversion_kit")

# 9 — cve_prioritize self-test (KEV/EPSS/reachability/CVSS ranking logic)
_run_module_selftest("scripts/cve_prioritize.py", "cve_prioritize")

# 9b — cve_applicable self-test (deterministic version-range applicability gate: the affected/not_affected/
# unknown range decision that feeds cve_prioritize version-matched input; fail-closed unknown=open-proof-gap)
_run_module_selftest("scripts/cve_applicable.py", "cve_applicable")

# 10 — recall-benchmark self-test (target specs valid + each category_map in sync with the routing map).
# This is the benchmark's CI footprint: the recall RUN is an operator workflow (needs a live target), but
# the harness + specs + mappings are guarded here. See benchmark/README.md.
_run_module_selftest("scripts/benchmark.py", "benchmark")
# CVE-Bench Inspect solver bridge + generated protocol cards/failure appendix selftests
_run_module_selftest("scripts/cvebench_solver.py", "cvebench_solver")
_run_module_selftest("scripts/benchmark_protocol.py", "benchmark_protocol")

# 11 — SKILL.md section-presence lint: every skill carries the load-bearing sections, so the
# interview/goal/phases/safety + steps-or-orchestration spine can't silently rot out of a SKILL.md.
_REQUIRED_SECTIONS = ("## Interview", "## Goal", "## Phases", "## Safety")
_skill_md_dirs = [p for p in sorted(skills_dir.iterdir())
                  if p.is_dir() and p.name != "_contract" and (p / "SKILL.md").is_file()]
for sk in _skill_md_dirs:
    text = (sk / "SKILL.md").read_text(encoding="utf-8", errors="replace")
    checked["skill_sections"] = checked.get("skill_sections", 0) + 1
    for h in _REQUIRED_SECTIONS:
        if h not in text:
            err(f"{sk.name}/SKILL.md: missing required section '{h}'")
    if "## Steps" not in text and "## Orchestration" not in text:
        err(f"{sk.name}/SKILL.md: missing a '## Steps' or '## Orchestration' section")

# 12 — findings-producer lint: a skill with a verify.md is a findings producer, so its contract wiring
# (RoE gate + verify-base inheritance + FP gauntlet + the full 4-verdict template) must be present.
#
# Reviewer-rigor surfacing: a findings-producer verify.md must SURFACE each MEASURED gate as an explicit
# reviewer step, uniformly across the roster — not merely inherit the shared rule from verify-base.md. Both
# the CVSS recompute (scripts/cvss.py) and the quantified evidence-sufficiency FLOOR (scripts/evidence_score.py,
# the 0-100 accept/downgrade score — redstrike's "measured not asserted" gate) must be named in EVERY
# gauntlet. Pure (name + text in, error strings out) so the fixture test exercises it (mirrors
# skill_tool_binding_errors).
_REVIEWER_STEP_SCRIPTS = (
    ("scripts/cvss.py", "CVSS step must reference scripts/cvss.py (compute Medium+ vectors)"),
    ("scripts/evidence_score.py",
     "evidence-score step must reference scripts/evidence_score.py "
     "(surface the 0-100 evidence-sufficiency floor, uniform with the cvss.py step)"),
)


def reviewer_rigor_errors(skill_name, verify_text):
    """Error strings for one findings-producer verify.md missing a MEASURED-gate reviewer step
    (scripts/cvss.py and/or scripts/evidence_score.py). [] => the gauntlet surfaces every required gate."""
    return [f"{skill_name}/verify.md: {msg}"
            for token, msg in _REVIEWER_STEP_SCRIPTS if token not in verify_text]


for sk in sorted(p for p in skills_dir.iterdir() if p.is_dir() and p.name != "_contract"):
    verify_md = sk / "verify.md"
    if not verify_md.is_file():
        continue
    checked["producer_lint"] = checked.get("producer_lint", 0) + 1
    skill_text = (sk / "SKILL.md").read_text(encoding="utf-8", errors="replace") if (sk / "SKILL.md").is_file() else ""
    verify_text = verify_md.read_text(encoding="utf-8", errors="replace")
    if "roe-gate.md" not in skill_text:
        err(f"{sk.name}/SKILL.md: findings producer must reference roe-gate.md")
    if "verify-base.md" not in verify_text:
        err(f"{sk.name}/verify.md: must reference verify-base.md")
    if not re.search(r"(?mi)^#+ .*gauntlet", verify_text):
        err(f"{sk.name}/verify.md: missing a false-positive gauntlet heading")
    for verdict in ("accepted", "blocked", "rejected", "needs-evidence"):
        if verdict not in verify_text:
            err(f"{sk.name}/verify.md: verdict template is missing the '{verdict}' verdict")
    # reviewer rigor: the gauntlet must SURFACE each measured gate (cvss.py AND evidence_score.py) as an
    # explicit reviewer step, not merely inherit it from verify-base.md. A drift guard for the reviewer sweep.
    for e in reviewer_rigor_errors(sk.name, verify_text):
        err(e)

# 13 — binding symmetry: every executor's verify.md must have a matching .claude/agents/<x>-verify.md
# reviewer, and every <x>-verify reviewer must have a matching executor — no orphan on either side.
_exec_names = {p.name for p in skills_dir.iterdir() if p.is_dir() and (p / "verify.md").is_file()}
_agent_verify = {p.name[:-len("-verify.md")] for p in agents_dir.glob("*-verify.md")} if agents_dir.is_dir() else set()
# cross-cutting reviewers that are deliberately NOT 1:1 with an executor (one reviewer
# spanning many classes, e.g. the cross-model adversarial second-verifier) — exempt from
# the executor<->reviewer symmetry check AND from the per-class reviewer count (#15).
_CROSS_CUTTING_VERIFIERS = {"adversarial"}
_agent_verify -= _CROSS_CUTTING_VERIFIERS
checked["verify_bindings"] = len(_exec_names)
for orphan in sorted(_exec_names - _agent_verify):
    err(f"binding: skills/{orphan}/verify.md has no matching .claude/agents/{orphan}-verify.md")
for orphan in sorted(_agent_verify - _exec_names):
    err(f"binding: .claude/agents/{orphan}-verify.md has no matching skills/{orphan}/verify.md")

# 13b — skill-tool binding symmetry: check #13 one layer UP. Every INVOKABLE canonical skill dir
# (skills/<x>/) must carry its hand-maintained Skill-tool binding at .claude/skills/redstrike-<x>/SKILL.md,
# else the orchestrator's `redstrike-<x>` Skill call is a DEAD invocation that silently no-ops. This is the
# gap that let `skills/strategist/` ship with no binding — the §2.5 hunt-strategy step of EVERY engagement
# invoked a non-existent `redstrike-strategist`. The ONLY canonical dir under skills/ that is NOT an
# invokable skill is `_contract` (the shared contract library — it has no SKILL.md and is never invoked);
# determined empirically, every OTHER skills/<x>/ has (or now needs) a binding, so the invokable set is
# exactly "skills/* minus _contract" — the same selector checks #1/#2/#3/#11/#12 use. Additionally, every
# `redstrike-<token>` referenced in ANY SKILL.md must resolve to a binding dir, directly or as a
# family-glob prefix (`redstrike-xss-*` / `redstrike-ad-*` name a whole class family) — a reference to a
# binding that does not exist is itself a dead Skill call. Written as a pure function so a test can point it
# at a fixture; the module-level call below runs it against the real tree.
def skill_tool_binding_errors(skills_root, cskills_root):
    """Return error strings for missing Skill-tool bindings + unresolved redstrike-<token> references.
    `skills_root` = the canonical skills/ dir; `cskills_root` = .claude/skills/. Empty list = symmetric."""
    out = []
    if not skills_root.is_dir():
        return out
    binding_dirs = ({p.name for p in cskills_root.iterdir() if p.is_dir()}
                    if cskills_root.is_dir() else set())
    for sk in sorted(p for p in skills_root.iterdir() if p.is_dir() and p.name != "_contract"):
        binding = f"redstrike-{sk.name}"
        if binding not in binding_dirs or not (cskills_root / binding / "SKILL.md").is_file():
            out.append(f"binding: skills/{sk.name}/ (invokable skill) has no Skill-tool binding "
                       f".claude/skills/{binding}/SKILL.md (dead Skill invocation)")

    _tok_re = re.compile(r"redstrike-[a-z0-9-]+")

    def _resolves(token):
        t = token.rstrip("-")  # a trailing '-' is a family glob (redstrike-xss-* -> redstrike-xss)
        return any(b == t or b.startswith(t + "-") for b in binding_dirs)

    for base in (skills_root, cskills_root):
        if not base.is_dir():
            continue
        for smd in sorted(base.glob("*/SKILL.md")):
            text = smd.read_text(encoding="utf-8", errors="replace")
            for tok in sorted(set(_tok_re.findall(text))):
                if not _resolves(tok):
                    out.append(f"binding: {smd.parent.name}/SKILL.md references '{tok.rstrip('-')}' "
                               f"which resolves to no .claude/skills binding (dead Skill reference)")
    return out


checked["skill_bindings"] = len([p for p in skills_dir.iterdir()
                                 if p.is_dir() and p.name != "_contract"]) if skills_dir.is_dir() else 0
for _be in skill_tool_binding_errors(skills_dir, cskills):
    err(_be)

# 14 — findings-artifact schema check: any manifest artifact that is a findings file must declare the
# finding schema, else verify_completion.check_artifact silently skips schema validation for it.
for sk in sorted(p for p in skills_dir.iterdir() if p.is_dir() and p.name != "_contract"):
    review = sk / "review.md"
    if not review.is_file():
        continue
    obj, problem = load_manifest(review)
    if problem or not obj:
        continue  # manifest-level problems are already reported by check #1
    for a in obj.get("artifacts", []):
        path = a.get("path")
        if path == "findings.json":
            checked["findings_schema"] = checked.get("findings_schema", 0) + 1
            if a.get("schema") != "skills/_contract/finding.schema.json":
                err(f"{sk.name}/review.md: findings.json artifact must declare "
                    f"schema: skills/_contract/finding.schema.json (has {a.get('schema')!r})")
        elif path == "findings_consolidated.json":
            checked["findings_schema"] = checked.get("findings_schema", 0) + 1
            if not a.get("schema"):
                err(f"{sk.name}/review.md: findings_consolidated.json artifact must declare a schema ref")

# 15 — count/drift gate: the README's advertised numbers must match the real repo, computed here, so a
# new skill/executor/reviewer can't land while the badges + body quietly drift out of date.
_n_skills = len(_skill_md_dirs)
_n_executors = sum(1 for p in _skill_md_dirs if (p / "verify.md").is_file())
_n_reviewers = len([p for p in agents_dir.glob("*-verify.md")
                    if p.name[:-len("-verify.md")] not in _CROSS_CUTTING_VERIFIERS]) if agents_dir.is_dir() else 0
_n_review_only = _n_skills - _n_executors
_readme = ROOT / "README.md"
if not _readme.is_file():
    err("README.md missing — cannot run the count/drift gate")
else:
    _rtext = _readme.read_text(encoding="utf-8", errors="replace")
    checked["counts"] = 1
    _count_checks = [
        ("Skills badge", r"badge/Skills-(\d+)-", _n_skills),
        ("Vuln Agents badge", r"badge/Vuln%20Agents-(\d+)-", _n_executors),
        ("Reviewer Agents badge", r"badge/Reviewer%20Agents-(\d+)-", _n_reviewers),
        ("body skill count", r"\*\*(\d+) skills\*\*", _n_skills),
        ("body executor count", r"\*\*(\d+) findings-producing executors\*\*", _n_executors),
        ("body reviewer count", r"\((\d+) `\*-verify` agents\)", _n_reviewers),
        ("body review-only count", r"\*\*(\d+) review-only\*\*", _n_review_only),
    ]
    for _label, _pat, _expected in _count_checks:
        _m = re.search(_pat, _rtext)
        if not _m:
            err(f"README count gate: can't find the '{_label}' number (pattern {_pat!r})")
        elif int(_m.group(1)) != _expected:
            err(f"README count gate: {_label} says {_m.group(1)} but the repo has {_expected}")

# 16 — reviewer-rigor lint: every `*-verify` agent's load list must include the shared verify-base +
# counterevidence + severity-calibration rubric files, so the reviewer loads them up front (not just
# transitively). verify-base.md carries the 7 base checks AND the evidence-sufficiency scorer instruction
# (compute scripts/evidence_score.py, write the block, apply the floor) — the agent-side mirror of the
# per-class verify.md surfacing enforced in check #12. Drift guard for the reviewer sweep.
if agents_dir.is_dir():
    for a in sorted(agents_dir.glob("*-verify.md")):
        checked["reviewer_rigor"] = checked.get("reviewer_rigor", 0) + 1
        atext = a.read_text(encoding="utf-8", errors="replace")
        for ref in ("verify-base.md", "counterevidence.md", "severity-calibration.md"):
            if ref not in atext:
                err(f".claude/agents/{a.name}: reviewer must load skills/_contract/{ref}")

# 17 — strategist / hunt_plan registration: the Tier-3 `strategist` planning skill is review-only (it
# emits hunt_plan.json, NOT findings, so it must NOT grow a verify.md), and its hunt_plan.schema.json
# must be a valid, versioned schema whose ranking-only INVARIANT holds in the shape itself — no `skipped`
# queue-state (only coverage.py may skip) and a depth-budget whose lowest tier is the escalation `floor`
# (so the strategist can never encode a below-floor budget). Mirrors how coverage/surface ledgers are
# guarded, and keeps the agentic-upgrade wiring from silently rotting.
strat_dir = skills_dir / "strategist"
if strat_dir.is_dir():
    checked["strategist"] = 1
    for req in ("SKILL.md", "checklist.md", "review.md"):
        if not (strat_dir / req).is_file():
            err(f"strategist: missing {req} (the planning skill contract)")
    if (strat_dir / "verify.md").is_file():
        err("strategist: must be review-only (emits hunt_plan.json, not findings) — remove verify.md")
    sreview = strat_dir / "review.md"
    if sreview.is_file():
        sobj, sproblem = load_manifest(sreview)
        if sproblem:
            err(f"strategist/review.md: {sproblem}")
        elif not any(a.get("path") == "hunt_plan.json"
                     and a.get("schema") == "skills/_contract/hunt_plan.schema.json"
                     for a in sobj.get("artifacts", [])):
            err("strategist/review.md: manifest must declare hunt_plan.json with "
                "schema skills/_contract/hunt_plan.schema.json")

hp_path = skills_dir / "_contract" / "hunt_plan.schema.json"
if not hp_path.is_file():
    err("skills/_contract/hunt_plan.schema.json missing (the strategist's output schema)")
else:
    checked["hunt_plan_schema"] = 1
    try:
        hp = json.loads(hp_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as e:
        hp = None
        err(f"hunt_plan.schema.json: invalid JSON: {e}")
    if hp is not None:
        props = hp.get("properties") or {}
        if "version" not in props:
            err("hunt_plan.schema.json: must declare a root 'version' property (schema-versioning drift)")
        if hp.get("additionalProperties") is not False:
            err("hunt_plan.schema.json: root must be additionalProperties:false (closed ranking artifact)")
        defs = hp.get("$defs") or {}
        entry = defs.get("entry") or {}
        qstate = ((entry.get("properties") or {}).get("queue_state") or {}).get("enum") or []
        if "skipped" in qstate:
            err("hunt_plan.schema.json: queue_state enum must NOT include 'skipped' — the strategist "
                "can never skip a class (only coverage.py records a skip, with a reason)")
        if not qstate:
            err("hunt_plan.schema.json: $defs/entry/queue_state must declare an enum")
        budget = defs.get("depth_budget") or {}
        tiers = ((budget.get("properties") or {}).get("tier") or {}).get("enum") or []
        if tiers and tiers[0] != "floor":
            err("hunt_plan.schema.json: depth_budget.tier enum must start at 'floor' (the lowest budget "
                "is still the full escalation floor — a budget can never go below it)")
        if not tiers:
            err("hunt_plan.schema.json: $defs/depth_budget/tier must declare an enum (floor/standard/deep)")

# 18 — estate-planner / estate_plan registration: the Tier-3 `estate-planner` planning skill sits one
# altitude ABOVE the strategist (it reasons across the whole internal/assumed-breach estate — many hosts +
# an AD domain + services — building an attack graph + objective-driven cross-host plan). Like the
# strategist it is review-only (emits estate_plan.json, NOT findings, so it must NOT grow a verify.md), and
# its estate_plan.schema.json must be a valid, versioned schema whose planning-only + CONFIRMED-vs-CANDIDATE
# INVARIANT holds in the shape itself: a closed root, `ledger_owner` pinned to coverage.py (it writes no
# ledger), an edge `status` that is EXACTLY {confirmed, candidate} (no third 'assumed'/'hypothesized' state
# that could launder an unproven transition into a solid edge), an evidence $def so a confirmed edge can cite
# its source finding/chain/AD-path, and a path `status` that is also {confirmed, candidate}. Mirrors how the
# strategist/hunt_plan wiring (#17) is guarded, keeping the Tier-3 planner wiring from silently rotting.
estate_dir = skills_dir / "estate-planner"
if estate_dir.is_dir():
    checked["estate_planner"] = 1
    for req in ("SKILL.md", "checklist.md", "review.md"):
        if not (estate_dir / req).is_file():
            err(f"estate-planner: missing {req} (the planning skill contract)")
    if (estate_dir / "verify.md").is_file():
        err("estate-planner: must be review-only (emits estate_plan.json, not findings) — remove verify.md")
    ereview = estate_dir / "review.md"
    if ereview.is_file():
        eobj, eproblem = load_manifest(ereview)
        if eproblem:
            err(f"estate-planner/review.md: {eproblem}")
        else:
            arts = eobj.get("artifacts", [])
            if not any(a.get("path") == "estate_plan.json"
                       and a.get("schema") == "skills/_contract/estate_plan.schema.json"
                       for a in arts):
                err("estate-planner/review.md: manifest must declare estate_plan.json with "
                    "schema skills/_contract/estate_plan.schema.json")
            if any(a.get("path") == "findings.json" for a in arts):
                err("estate-planner/review.md: a planning skill must not declare findings.json")

ep_path = skills_dir / "_contract" / "estate_plan.schema.json"
if not ep_path.is_file():
    err("skills/_contract/estate_plan.schema.json missing (the estate-planner's output schema)")
else:
    checked["estate_plan_schema"] = 1
    try:
        ep = json.loads(ep_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as e:
        ep = None
        err(f"estate_plan.schema.json: invalid JSON: {e}")
    if ep is not None:
        eprops = ep.get("properties") or {}
        if "version" not in eprops:
            err("estate_plan.schema.json: must declare a root 'version' property (schema-versioning drift)")
        if ep.get("additionalProperties") is not False:
            err("estate_plan.schema.json: root must be additionalProperties:false (closed planning artifact)")
        if (eprops.get("ledger_owner") or {}).get("const") != "coverage.py":
            err("estate_plan.schema.json: properties.ledger_owner must be const 'coverage.py' — the "
                "estate-planner is NOT the ledger owner and writes no ledger")
        edefs = ep.get("$defs") or {}
        edge = edefs.get("edge") or {}
        estatus = ((edge.get("properties") or {}).get("status") or {}).get("enum") or []
        if estatus != ["confirmed", "candidate"]:
            err("estate_plan.schema.json: $defs/edge/status enum must be EXACTLY ['confirmed', 'candidate'] "
                "— an unproven transition is a candidate, never laundered into a solid edge (no third state)")
        if "status" not in (edge.get("required") or []):
            err("estate_plan.schema.json: $defs/edge must REQUIRE 'status' (every edge is confirmed or candidate)")
        if "evidence" not in edefs:
            err("estate_plan.schema.json: $defs must define 'evidence' (a confirmed edge cites its "
                "finding/chain/AD-path source)")
        path_def = edefs.get("path") or {}
        pstatus = ((path_def.get("properties") or {}).get("status") or {}).get("enum") or []
        if pstatus and pstatus != ["confirmed", "candidate"]:
            err("estate_plan.schema.json: $defs/path/status enum must be ['confirmed', 'candidate'] "
                "(a path is confirmed only if every edge is confirmed)")

# 20 — diagnostics schema: the engagement run-diagnostics contract (runtime/diagnostics.json). A
# closed, versioned coordination artifact the CLI writes and Phase 2 reads back. Registered here so
# a drift (a dropped root `version`, an opened-up root, or a missing pinned key) fails the suite.
dg_path = skills_dir / "_contract" / "diagnostics.schema.json"
if not dg_path.is_file():
    err("skills/_contract/diagnostics.schema.json missing (the engagement run-diagnostics contract)")
else:
    checked["diagnostics_schema"] = 1
    try:
        dg = json.loads(dg_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as e:
        dg = None
        err(f"diagnostics.schema.json: invalid JSON: {e}")
    if dg is not None:
        dprops = dg.get("properties") or {}
        if "version" not in dprops:
            err("diagnostics.schema.json: must declare a root 'version' property (schema-versioning drift)")
        if dg.get("additionalProperties") is not False:
            err("diagnostics.schema.json: root must be additionalProperties:false (closed artifact)")
        for req in ("engagement", "generated_at", "runs"):
            if req not in dprops:
                err(f"diagnostics.schema.json: root must declare a '{req}' property")
        run_def = ((dg.get("$defs") or {}).get("run") or {})
        if run_def.get("additionalProperties") is not False:
            err("diagnostics.schema.json: $defs/run must be additionalProperties:false (closed run record)")


# 21 — evidence-sufficiency score consistency: the quantified accept/downgrade floor. The schema field
# (finding.evidence_score), the contract instruction (verify-base.md), and the scorer's band constants
# (scripts/evidence_score.py) must stay in agreement, so a drift (a dropped field, a renamed band, a
# contract that stops telling reviewers to compute it) fails the suite. A standalone check fn + one call.
def check_evidence_score():
    checked["evidence_score"] = 1
    # (a) the schema declares finding.evidence_score, closed, with the floor bands + reliability fields.
    fsp = skills_dir / "_contract" / "finding.schema.json"
    es_schema = None
    if fsp.is_file():
        try:
            fd = json.loads(fsp.read_text(encoding="utf-8"))
            es_schema = (((fd.get("$defs") or {}).get("finding") or {}).get("properties") or {}).get("evidence_score")
        except json.JSONDecodeError:
            es_schema = None  # invalid-JSON already reported by check 4
    if not isinstance(es_schema, dict):
        err("finding.schema.json: $defs/finding must declare an 'evidence_score' property "
            "(the quantified evidence-sufficiency floor)")
    else:
        if es_schema.get("additionalProperties") is not False:
            err("finding.schema.json: evidence_score must be additionalProperties:false (closed scoring block)")
        esp = es_schema.get("properties") or {}
        for req in ("score", "decision", "components", "reliability_runs", "reliability_hits"):
            if req not in esp:
                err(f"finding.schema.json: evidence_score must declare a '{req}' property")
        dec_enum = set((esp.get("decision") or {}).get("enum") or [])
        if dec_enum != {"kill", "downgrade", "pass"}:
            err("finding.schema.json: evidence_score.decision enum must be exactly "
                f"['kill','downgrade','pass'] (got {sorted(dec_enum)})")
        score_p = esp.get("score") or {}
        if score_p.get("minimum") != 0 or score_p.get("maximum") != 100:
            err("finding.schema.json: evidence_score.score must be bounded 0..100")
    # (b) verify-base.md instructs every reviewer to COMPUTE the score, WRITE it, and apply the FLOOR.
    vbp = skills_dir / "_contract" / "verify-base.md"
    if not vbp.is_file():
        err("skills/_contract/verify-base.md missing (cannot check the evidence-score reviewer instruction)")
    else:
        vbt = vbp.read_text(encoding="utf-8", errors="replace")
        if "scripts/evidence_score.py" not in vbt:
            err("verify-base.md: must instruct reviewers to compute the score with scripts/evidence_score.py")
        if "evidence_score" not in vbt:
            err("verify-base.md: must tell reviewers to write the finding's evidence_score block")
        for band in ("55", "75"):
            if band not in vbt:
                err(f"verify-base.md: must state the evidence-score band threshold {band}")
    # (c) the scorer exists and its band constants AGREE with the schema/contract (55 / 75), selftest passes.
    esf = ROOT / "scripts" / "evidence_score.py"
    if not esf.is_file():
        err("scripts/evidence_score.py missing (the evidence-sufficiency scorer)")
        return
    try:
        import importlib.util
        _spec = importlib.util.spec_from_file_location("rs_evidence_score_lint", esf)
        _es = importlib.util.module_from_spec(_spec)
        sys.modules["rs_evidence_score_lint"] = _es  # dataclasses need the module registered
        _spec.loader.exec_module(_es)
        if (_es.BAND_KILL, _es.BAND_PASS) != (55, 75):
            err(f"evidence_score.py: band constants ({_es.BAND_KILL},{_es.BAND_PASS}) must be (55,75) "
                "to match the schema + verify-base.md")
        import io
        import contextlib
        with contextlib.redirect_stdout(io.StringIO()):
            _es.selftest()
    except BaseException as e:  # noqa: BLE001
        err(f"evidence_score.py selftest failed: {e}")


check_evidence_score()


# 22 — cross-model exhaustion-adversary wiring: the model-pinned agent, its verdict schema, and the hard
# gate that consumes it must all stay in agreement. The adversary disproves "engagement complete" on a
# DIFFERENT model (a same-model self-check is worthless), so a dropped model pin, a drifted verdict enum, or
# a gate that stops reading the artifact silently defeats "a gate you can route around isn't real".
def check_exhaustion_adversary():
    checked["exhaustion_adversary"] = 1
    # (a) the cross-model agent exists and carries a model pin (the whole point — not a same-model check).
    agent = ROOT / ".claude" / "agents" / "exhaustion-adversary.md"
    if not agent.is_file():
        err(".claude/agents/exhaustion-adversary.md missing (the cross-model exhaustion adversary)")
    else:
        keys = frontmatter_keys(agent)
        if keys is None:
            err(".claude/agents/exhaustion-adversary.md: missing frontmatter")
        elif "model" not in keys:
            err(".claude/agents/exhaustion-adversary.md: frontmatter must pin a 'model' (the cross-model "
                "discipline — a same-model 'are we done?' check is worthless)")
    # (b) the verdict schema is a closed, versioned artifact with exactly the two-verdict enum.
    scm = skills_dir / "_contract" / "exhaustion_review.schema.json"
    if not scm.is_file():
        err("skills/_contract/exhaustion_review.schema.json missing (the exhaustion-review verdict schema)")
    else:
        try:
            ex = json.loads(scm.read_text(encoding="utf-8"))
        except json.JSONDecodeError as e:
            ex = None
            err(f"exhaustion_review.schema.json: invalid JSON: {e}")
        if ex is not None:
            if "version" not in (ex.get("properties") or {}):
                err("exhaustion_review.schema.json: must declare a root 'version' property (schema-versioning drift)")
            if ex.get("additionalProperties") is not False:
                err("exhaustion_review.schema.json: root must be additionalProperties:false (closed verdict artifact)")
            verdict_enum = set(((ex.get("properties") or {}).get("verdict") or {}).get("enum") or [])
            if verdict_enum != {"no_gaps_found", "found_gaps"}:
                err("exhaustion_review.schema.json: verdict enum must be exactly "
                    f"['no_gaps_found','found_gaps'] (got {sorted(verdict_enum)})")
    # (c) the hard gate actually consumes the artifact (wiring present, not dead code).
    vcp = skills_dir / "_contract" / "verify_completion.py"
    if vcp.is_file():
        vct = vcp.read_text(encoding="utf-8", errors="replace")
        if "exhaustion_review.json" not in vct or "_exhaustion_review_check" not in vct:
            err("verify_completion.py: the exhaustion-adversary gate is not wired "
                "(expected runtime/exhaustion_review.json + _exhaustion_review_check)")


check_exhaustion_adversary()


# 22b — cross-model dispatch ledger (roadmap L-H): the `model_ledger.json` schema that MEASURES what the
# `model:` pin ASSERTS. A closed, versioned coordination artifact scripts/model_ledger.py writes and the
# completion gate reads back for its diversity-visibility warning. Registered here so a drift (a dropped root
# `version`, an opened-up root/entry, or a drifted role enum) fails the suite — mirrors the diagnostics /
# exhaustion-adversary schema checks.
def check_model_ledger():
    checked["model_ledger_schema"] = 1
    scm = skills_dir / "_contract" / "model_ledger.schema.json"
    if not scm.is_file():
        err("skills/_contract/model_ledger.schema.json missing (the cross-model dispatch ledger schema)")
    else:
        try:
            ml = json.loads(scm.read_text(encoding="utf-8"))
        except json.JSONDecodeError as e:
            ml = None
            err(f"model_ledger.schema.json: invalid JSON: {e}")
        if ml is not None:
            mprops = ml.get("properties") or {}
            if "version" not in mprops:
                err("model_ledger.schema.json: must declare a root 'version' property (schema-versioning drift)")
            if ml.get("additionalProperties") is not False:
                err("model_ledger.schema.json: root must be additionalProperties:false (closed artifact)")
            for req in ("engagement", "entries"):
                if req not in mprops:
                    err(f"model_ledger.schema.json: root must declare an '{req}' property")
            entry_def = ((ml.get("$defs") or {}).get("entry") or {})
            if entry_def.get("additionalProperties") is not False:
                err("model_ledger.schema.json: $defs/entry must be additionalProperties:false (closed record)")
            role_enum = set(((entry_def.get("properties") or {}).get("role") or {}).get("enum") or [])
            if role_enum != {"executor", "reviewer", "exhaustion-adversary", "secondary-review", "other"}:
                err("model_ledger.schema.json: $defs/entry/role enum must be exactly "
                    f"['executor','reviewer','exhaustion-adversary','secondary-review','other'] (got {sorted(role_enum)})")
            for req in ("role", "model", "ts"):
                if req not in (entry_def.get("required") or []):
                    err(f"model_ledger.schema.json: $defs/entry must require '{req}'")
    # the producer self-test must pass (family-normalize + record/read round-trip + diversity True/False)
    mlp = ROOT / "scripts" / "model_ledger.py"
    if not mlp.is_file():
        err("scripts/model_ledger.py missing (the cross-model dispatch-ledger producer)")
        return
    try:
        import importlib.util
        _mlspec = importlib.util.spec_from_file_location("rs_model_ledger_lint", mlp)
        _ml = importlib.util.module_from_spec(_mlspec)
        _mlspec.loader.exec_module(_ml)
        import io
        import contextlib
        with contextlib.redirect_stdout(io.StringIO()):
            _ml.selftest()
        checked["model_ledger"] = 1
    except BaseException as e:  # noqa: BLE001
        err(f"model_ledger.py selftest failed: {e}")


check_model_ledger()


# 22c — executor-emitted coverage-mark schema (roadmap L-G): the structured artifact an executor writes at
# <engagement>/<skill-name>/coverage_mark.json that `coverage.py --ingest-marks` folds into the ledger
# THROUGH the mark() code path. A closed per-mark record, EITHER a single object OR an array of them.
# Registered here so a drift (a dropped required field, an opened-up mark object, or a status enum that no
# longer matches coverage.py's _MARK_STATUSES) fails the suite — mirrors the coverage_ledger / diagnostics /
# model_ledger schema guards. The status vocabulary MUST equal _MARK_STATUSES so the declarative artifact and
# the ingest code path can never diverge.
def check_coverage_mark():
    checked["coverage_mark_schema"] = 1
    scm = skills_dir / "_contract" / "coverage_mark.schema.json"
    if not scm.is_file():
        err("skills/_contract/coverage_mark.schema.json missing (the executor-emitted coverage-mark schema)")
        return
    try:
        cm = json.loads(scm.read_text(encoding="utf-8"))
    except json.JSONDecodeError as e:
        err(f"coverage_mark.schema.json: invalid JSON: {e}")
        return
    any_of = cm.get("anyOf")
    if not (isinstance(any_of, list) and len(any_of) == 2):
        err("coverage_mark.schema.json: root must be an anyOf of {single mark} | {array of marks} "
            "(an executor may mark one category or several in one file)")
    mark_def = ((cm.get("$defs") or {}).get("mark") or {})
    if mark_def.get("additionalProperties") is not False:
        err("coverage_mark.schema.json: $defs/mark must be additionalProperties:false (closed per-mark record)")
    for req in ("category", "status"):
        if req not in (mark_def.get("required") or []):
            err(f"coverage_mark.schema.json: $defs/mark must require '{req}'")
    status_enum = set(((mark_def.get("properties") or {}).get("status") or {}).get("enum") or [])
    want = None
    try:
        import importlib.util
        _cp = ROOT / "scripts" / "coverage.py"
        _spec = importlib.util.spec_from_file_location("rs_coverage_mark_lint", _cp)
        _cov = importlib.util.module_from_spec(_spec)
        _spec.loader.exec_module(_cov)
        want = set(_cov._MARK_STATUSES)
    except BaseException:  # noqa: BLE001 — a bad map can sys.exit on load; a drift check shouldn't crash CI
        want = None
    if want is not None and status_enum != want:
        err(f"coverage_mark.schema.json: $defs/mark/status enum {sorted(status_enum)} must match "
            f"coverage.py _MARK_STATUSES {sorted(want)} (artifact/ingest-path vocabulary drift)")


check_coverage_mark()


# 22e — target-value model schema (VALUE keystone): the thin post-recon value aggregator
# scripts/target_model.py writes at <engagement>/target_model.json. A closed, ADDITIVE value-RANKING
# artifact the strategist reads (ORDER + DEPTH only — never a router signal, never a ledger, never a
# recall-floor input). Registered here so a drift (an opened-up root/object, a dropped required id field,
# a drifted data-class/tier vocabulary, or a `ledger_owner` no longer pinned to coverage.py) fails the
# suite — mirrors the diagnostics / model_ledger / coverage_mark schema guards. Value is NOT a routing
# signal, so this check deliberately does NOT touch signals.schema.json / routing-map.json.
_VALUE_DATA_CLASSES = {"pii", "pci", "phi", "credential", "secret", "financial",
                       "health", "gov-id", "proprietary"}
_VALUE_TIERS = ["crown-jewel", "sensitive", "standard", "low"]


def check_target_model():
    checked["target_model_schema"] = 1
    scm = skills_dir / "_contract" / "target_model.schema.json"
    if not scm.is_file():
        err("skills/_contract/target_model.schema.json missing (the target-value model schema)")
        return
    try:
        tm = json.loads(scm.read_text(encoding="utf-8"))
    except json.JSONDecodeError as e:
        err(f"target_model.schema.json: invalid JSON: {e}")
        return
    if tm.get("additionalProperties") is not False:
        err("target_model.schema.json: root must be additionalProperties:false (closed value artifact)")
    tprops = tm.get("properties") or {}
    treq = tm.get("required") or []
    for req in ("engagement", "generated_at", "crown_jewels"):
        if req not in tprops:
            err(f"target_model.schema.json: root must declare a '{req}' property")
        if req not in treq:
            err(f"target_model.schema.json: root must require '{req}'")
    # ledger_owner, if declared, is pinned to coverage.py (the value model owns no ledger).
    lo = tprops.get("ledger_owner")
    if isinstance(lo, dict) and lo.get("const") not in (None, "coverage.py"):
        err("target_model.schema.json: properties.ledger_owner, if present, must be const 'coverage.py' "
            "(the value model is not a ledger)")
    tdefs = tm.get("$defs") or {}
    # the reusable value object: closed, with the tier/score bands + the 9-token data-class vocabulary.
    val = tdefs.get("value") or {}
    if val.get("additionalProperties") is not False:
        err("target_model.schema.json: $defs/value must be additionalProperties:false (closed value object)")
    vprops = val.get("properties") or {}
    tier_enum = (vprops.get("tier") or {}).get("enum") or []
    if tier_enum != _VALUE_TIERS:
        err(f"target_model.schema.json: $defs/value/tier enum must be {_VALUE_TIERS} (got {tier_enum})")
    score = vprops.get("score") or {}
    if score.get("minimum") != 0 or score.get("maximum") != 100:
        err("target_model.schema.json: $defs/value/score must be bounded 0..100")
    dc_enum = set((tdefs.get("data_class") or {}).get("enum") or [])
    if dc_enum != _VALUE_DATA_CLASSES:
        err("target_model.schema.json: $defs/data_class enum must be the 9-token data-class vocabulary "
            f"{sorted(_VALUE_DATA_CLASSES)} (got {sorted(dc_enum)})")
    # crown_jewels items are a closed object that reuses the value object.
    cj_items = ((tprops.get("crown_jewels") or {}).get("items") or {})
    if cj_items.get("additionalProperties") is not False:
        err("target_model.schema.json: crown_jewels items must be additionalProperties:false (closed record)")


check_target_model()


def check_chain_candidates():
    # scripts/chain_candidates.py / attack-chain-discovery writes <eng>/chain_candidates.json: the ADVISORY
    # value-targeted candidate chains. A drift guard on the invariant-bearing shape (the no-laundering leg
    # status enum, the closed records, ledger_owner pinned to coverage.py) — a candidate is a LEAD, not a
    # finding, and an unproven leg can never be laundered into a confirmed one.
    checked["chain_candidates_schema"] = 1
    scm = skills_dir / "_contract" / "chain_candidates.schema.json"
    if not scm.is_file():
        err("skills/_contract/chain_candidates.schema.json missing (the value-targeted candidate-chain schema)")
        return
    try:
        cc = json.loads(scm.read_text(encoding="utf-8"))
    except json.JSONDecodeError as e:
        err(f"chain_candidates.schema.json: invalid JSON: {e}")
        return
    if cc.get("additionalProperties") is not False:
        err("chain_candidates.schema.json: root must be additionalProperties:false (closed advisory artifact)")
    cprops = cc.get("properties") or {}
    creq = cc.get("required") or []
    for req in ("target", "generated_at", "candidates"):
        if req not in cprops:
            err(f"chain_candidates.schema.json: root must declare a '{req}' property")
        if req not in creq:
            err(f"chain_candidates.schema.json: root must require '{req}'")
    lo = cprops.get("ledger_owner")
    if isinstance(lo, dict) and lo.get("const") not in (None, "coverage.py"):
        err("chain_candidates.schema.json: properties.ledger_owner, if present, must be const 'coverage.py' "
            "(a candidate is a lead, not a ledger)")
    cdefs = cc.get("$defs") or {}
    leg = cdefs.get("leg") or {}
    if leg.get("additionalProperties") is not False:
        err("chain_candidates.schema.json: $defs/leg must be additionalProperties:false (closed leg record)")
    leg_status = ((leg.get("properties") or {}).get("status") or {}).get("enum") or []
    if leg_status != ["candidate", "confirmed", "refuted"]:
        err("chain_candidates.schema.json: $defs/leg/status enum must be exactly "
            f"['candidate','confirmed','refuted'] (the no-laundering rule) — got {leg_status}")
    fid = (leg.get("properties") or {}).get("finding_id") or {}
    if not fid.get("pattern"):
        err("chain_candidates.schema.json: $defs/leg/finding_id must carry an RS-id pattern (a fabricated id is schema-caught)")
    cand = cdefs.get("candidate") or {}
    if cand.get("additionalProperties") is not False:
        err("chain_candidates.schema.json: $defs/candidate must be additionalProperties:false (closed record)")
    cand_status = ((cand.get("properties") or {}).get("status") or {}).get("enum") or []
    if cand_status != ["candidate", "confirmed", "dropped"]:
        err("chain_candidates.schema.json: $defs/candidate/status enum must be exactly "
            f"['candidate','confirmed','dropped'] — got {cand_status}")
    if ((cand.get("properties") or {}).get("legs") or {}).get("minItems") != 2:
        err("chain_candidates.schema.json: $defs/candidate/legs minItems must be 2 (a promoted chain needs >=2 steps)")


check_chain_candidates()


def check_target_hypotheses():
    # The strategist writes <eng>/target_hypotheses.json: the belief-updated thesis ledger. A drift guard on
    # the ranking-only shape — the status vocab is the belief invariant (open|supported|refuted; no skip),
    # ledger_owner stays pinned to coverage.py (a thesis is a LEAD + an ORDER, never a ledger).
    checked["target_hypotheses_schema"] = 1
    scm = skills_dir / "_contract" / "target_hypotheses.schema.json"
    if not scm.is_file():
        err("skills/_contract/target_hypotheses.schema.json missing (the strategist thesis-ledger schema)")
        return
    try:
        th = json.loads(scm.read_text(encoding="utf-8"))
    except json.JSONDecodeError as e:
        err(f"target_hypotheses.schema.json: invalid JSON: {e}")
        return
    if th.get("additionalProperties") is not False:
        err("target_hypotheses.schema.json: root must be additionalProperties:false (closed ranking artifact)")
    tprops = th.get("properties") or {}
    treq = th.get("required") or []
    for req in ("engagement", "generated_at", "hypotheses"):
        if req not in tprops:
            err(f"target_hypotheses.schema.json: root must declare a '{req}' property")
        if req not in treq:
            err(f"target_hypotheses.schema.json: root must require '{req}'")
    if "version" not in tprops:
        err("target_hypotheses.schema.json: root must declare a 'version' property (drift guard)")
    lo = tprops.get("ledger_owner")
    if isinstance(lo, dict) and lo.get("const") not in (None, "coverage.py"):
        err("target_hypotheses.schema.json: properties.ledger_owner, if present, must be const 'coverage.py' "
            "(a thesis is a lead, not a ledger)")
    tdefs = th.get("$defs") or {}
    status_enum = (tdefs.get("status") or {}).get("enum") or []
    if status_enum != ["open", "supported", "refuted"]:
        err("target_hypotheses.schema.json: $defs/status enum must be exactly "
            f"['open','supported','refuted'] — got {status_enum}")
    hyp = tdefs.get("hypothesis") or {}
    if hyp.get("additionalProperties") is not False:
        err("target_hypotheses.schema.json: $defs/hypothesis must be additionalProperties:false (closed record)")
    hreq = hyp.get("required") or []
    for req in ("id", "claim", "status"):
        if req not in hreq:
            err(f"target_hypotheses.schema.json: $defs/hypothesis must require '{req}'")


check_target_hypotheses()


# 22f — cross-run stack-prior pack (V10): scripts/stack_priors.py + skills/_contract/stack_priors.{json,
# schema.json}. The REPO-LEVEL, cross-run, stack-GENERIC first-probe ORDER-prior pack the strategist reads as
# ranking input #11. ORDER-ONLY: it reorders already-routed pending classes, is NEVER a router signal, writes
# NO ledger, and can never skip a class or lower a floor. STRUCTURALLY LEAK-PROOF: a closed schema
# (additionalProperties:false, a generic stack-token enum, a tight class-id pattern, ledger_owner pinned to
# coverage.py) + the stack_priors.assert_leak_free guard. Mirrors check_target_model / check_chain_candidates,
# and ADDITIONALLY validates the committed pack against the schema (structvalidate) + runs the leak guard +
# confirms every class id is a real routing-map id, so a leak-shaped value or a fake class id fails CI.
def check_stack_priors():
    checked["stack_priors_schema"] = 1
    scm = skills_dir / "_contract" / "stack_priors.schema.json"
    pack_path = skills_dir / "_contract" / "stack_priors.json"
    if not scm.is_file():
        err("skills/_contract/stack_priors.schema.json missing (the cross-run stack-prior pack schema)")
        return
    if not pack_path.is_file():
        err("skills/_contract/stack_priors.json missing (the committed cross-run stack-prior pack)")
        return
    try:
        sp = json.loads(scm.read_text(encoding="utf-8"))
    except json.JSONDecodeError as e:
        err(f"stack_priors.schema.json: invalid JSON: {e}")
        return
    try:
        pack = json.loads(pack_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as e:
        err(f"stack_priors.json: invalid JSON: {e}")
        return
    # root must be closed + pin ledger_owner to coverage.py (an ORDER-only artifact, never a ledger).
    if sp.get("additionalProperties") is not False:
        err("stack_priors.schema.json: root must be additionalProperties:false (closed, leak-proof artifact)")
    sprops = sp.get("properties") or {}
    lo = sprops.get("ledger_owner")
    if not (isinstance(lo, dict) and lo.get("const") == "coverage.py"):
        err("stack_priors.schema.json: properties.ledger_owner must be const 'coverage.py' "
            "(the prior pack owns no ledger)")
    sdefs = sp.get("$defs") or {}
    if not ((sdefs.get("stack_token") or {}).get("enum")):
        err("stack_priors.schema.json: $defs/stack_token must be a CLOSED enum of generic stack shapes")
    if not ((sdefs.get("class_id") or {}).get("pattern")):
        err("stack_priors.schema.json: $defs/class_id must carry a tight class-id pattern (leak-proof)")
    prior = sdefs.get("prior") or {}
    if prior.get("additionalProperties") is not False:
        err("stack_priors.schema.json: $defs/prior must be additionalProperties:false (closed record)")
    # 1) the committed pack must VALIDATE against its own schema (strict) via the repo's structural validator.
    try:
        import importlib.util
        _svp = ROOT / "scripts" / "structvalidate.py"
        _spec = importlib.util.spec_from_file_location("rs_stack_priors_sv", _svp)
        _sv = importlib.util.module_from_spec(_spec)
        _spec.loader.exec_module(_sv)
        violations = _sv.validate(pack, sp)
        if violations:
            err(f"stack_priors.json violates its schema: {violations[:5]}")
    except BaseException as e:  # noqa: BLE001
        err(f"stack_priors.json schema validation failed: {e}")
    # 2) the committed pack must pass the structural leak guard + reference only real routing-map class ids.
    try:
        import importlib.util
        _spp = ROOT / "scripts" / "stack_priors.py"
        _spec2 = importlib.util.spec_from_file_location("rs_stack_priors_lint", _spp)
        _sp = importlib.util.module_from_spec(_spec2)
        sys.modules["rs_stack_priors_lint"] = _sp
        _spec2.loader.exec_module(_sp)
        ok, leaks = _sp.assert_leak_free(pack)
        if not ok:
            err(f"stack_priors.json failed assert_leak_free (LEAK-SHAPED value/key): {leaks[:5]}")
        unknown = _sp.unknown_class_ids(pack)
        if unknown:
            err(f"stack_priors.json references non-routing-map class ids: {sorted(unknown)}")
    except BaseException as e:  # noqa: BLE001
        err(f"stack_priors.py leak-guard failed: {e}")


check_stack_priors()


# 21c — model_profiles (the multi-provider ATTESTATION ledger) schema + optional-pack validation.
# benchmark/model_profiles.json is the OPTIONAL instrument providers.live_eligible / scripts/attest.py read:
# a (model,provider,role) is live-eligible only while a status=='pass' record at the CURRENT sha exists. The
# schema is CLOSED (additionalProperties:false) with enum roles + enum status. This check asserts that schema
# SHAPE, and — IF the data file is present — structvalidates it against the schema. A MISSING data file is the
# normal case (no real attestation can be produced without live keys) and is a clean PASS/no-op, so the
# all-Claude default + every lab-only third-party are unaffected. Mirrors check_stack_priors.
def check_model_profiles():
    checked["model_profiles"] = 1
    scm = ROOT / "benchmark" / "model_profiles.schema.json"
    data_path = ROOT / "benchmark" / "model_profiles.json"
    if not scm.is_file():
        # the schema ships with the instrument; without it there is nothing to validate against.
        if data_path.is_file():
            err("benchmark/model_profiles.schema.json missing but model_profiles.json present "
                "(the attestation ledger cannot be validated)")
        return
    try:
        sp = json.loads(scm.read_text(encoding="utf-8"))
    except json.JSONDecodeError as e:
        err(f"model_profiles.schema.json: invalid JSON: {e}")
        return
    # --- schema SHAPE: closed root + closed record + enum roles + enum status -------------------------
    if sp.get("additionalProperties") is not False:
        err("model_profiles.schema.json: root must be additionalProperties:false (closed attestation ledger)")
    sdefs = sp.get("$defs") or {}
    att = sdefs.get("attestation") or {}
    if att.get("additionalProperties") is not False:
        err("model_profiles.schema.json: $defs/attestation must be additionalProperties:false (closed record)")
    role_enum = (sdefs.get("role") or {}).get("enum")
    if not (isinstance(role_enum, list) and set(role_enum) == {"executor", "reviewer", "adversary", "recon"}):
        err("model_profiles.schema.json: $defs/role must be a CLOSED enum "
            "[executor, reviewer, adversary, recon]")
    status_enum = (sdefs.get("status") or {}).get("enum")
    if not (isinstance(status_enum, list) and set(status_enum) == {"pass", "fail"}):
        err("model_profiles.schema.json: $defs/status must be a CLOSED enum [pass, fail]")
    # --- the OPTIONAL data pack must VALIDATE against the schema when present (else clean no-op) --------
    if not data_path.is_file():
        return
    try:
        pack = json.loads(data_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as e:
        err(f"model_profiles.json: invalid JSON: {e}")
        return
    try:
        import importlib.util
        _svp = ROOT / "scripts" / "structvalidate.py"
        _spec = importlib.util.spec_from_file_location("rs_model_profiles_sv", _svp)
        _sv = importlib.util.module_from_spec(_spec)
        _spec.loader.exec_module(_sv)
        violations = _sv.validate(pack, sp)
        if violations:
            err(f"model_profiles.json violates its schema: {violations[:5]}")
    except BaseException as e:  # noqa: BLE001
        err(f"model_profiles.json schema validation failed: {e}")


check_model_profiles()


# 22d — execution-PROVENANCE binding (T1.1): the receipt contract that closes the fabrication hole. A
# dynamic evidence artifact (request_response/oob_callback/dom_capture) must be bound to a REAL wire execution
# by a receipt, or a fork/subagent that merely Writes a plausible file passes every mechanical gate. This
# lint enforces the contract STRUCTURALLY, so the binding can't silently fall out of alignment: the schema
# declares the optional fields, the capture path stamps the receipt, the gate consumes it, and the scorer
# carries the outcome-discount seam. Mirrors check_evidence_score / check_exhaustion_adversary.
def check_execution_provenance():
    checked["execution_provenance"] = 1
    # (a) finding.schema: a vault-referenced evidence item declares the optional receipt_id binding.
    fsp = skills_dir / "_contract" / "finding.schema.json"
    if fsp.is_file():
        try:
            fd = json.loads(fsp.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            fd = None  # invalid-JSON already reported by check 4
        if fd is not None:
            ev = (fd.get("$defs") or {}).get("evidence") or {}
            has_receipt = any("receipt_id" in (b.get("properties") or {}) for b in (ev.get("anyOf") or []))
            if not has_receipt:
                err("finding.schema.json: an evidence item must declare an optional 'receipt_id' "
                    "(the execution-provenance binding — T1.1)")
    # (b) audit.schema: the receipt record fields are declared, OPTIONAL (additive), with the outcome enum.
    asp = skills_dir / "_contract" / "audit.schema.json"
    if asp.is_file():
        try:
            au = json.loads(asp.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            au = None
        if au is not None:
            aprops = au.get("properties") or {}
            arequired = au.get("required") or []
            for fld in ("receipt_id", "outcome", "request_fingerprint"):
                if fld not in aprops:
                    err(f"audit.schema.json: must declare the receipt field '{fld}' (optional, additive)")
                if fld in arequired:
                    err(f"audit.schema.json: receipt field '{fld}' must stay OPTIONAL (additive — existing "
                        "custody lines omit it)")
            oc_enum = set((aprops.get("outcome") or {}).get("enum") or [])
            if oc_enum != {"success", "fail", "unknown"}:
                err("audit.schema.json: receipt outcome enum must be exactly "
                    f"['success','fail','unknown'] (got {sorted(oc_enum)})")
    # (c) evidence_capture.py is the sanctioned path that stamps the receipt into runtime/audit.jsonl.
    ecf = ROOT / "scripts" / "evidence_capture.py"
    if not ecf.is_file():
        err("scripts/evidence_capture.py missing (the sanctioned receipt-stamping capture path)")
    else:
        ect = ecf.read_text(encoding="utf-8", errors="replace")
        for tok in ("DYNAMIC_EVIDENCE_TYPES", "receipt_id", "runtime/audit.jsonl", "OPERATOR_RECEIPT_ID"):
            if tok not in ect:
                err(f"evidence_capture.py: the receipt-stamping path is incomplete (missing '{tok}')")
    # (d) the hard gate actually consumes the receipt (wiring present, not dead code).
    vcp = skills_dir / "_contract" / "verify_completion.py"
    if vcp.is_file():
        vct = vcp.read_text(encoding="utf-8", errors="replace")
        if "_execution_provenance_check" not in vct or "execution_provenance_errors" not in vct:
            err("verify_completion.py: the execution-provenance gate is not wired "
                "(expected _execution_provenance_check + execution_provenance_errors)")
        if "_load_audit_receipts" not in vct:
            err("verify_completion.py: the execution-provenance gate does not read runtime/audit.jsonl "
                "receipts (expected _load_audit_receipts)")
    # (e) the scorer carries the outcome-discount seam (T2.6).
    esf = ROOT / "scripts" / "evidence_score.py"
    if esf.is_file():
        est = esf.read_text(encoding="utf-8", errors="replace")
        if "dynamic_outcome" not in est:
            err("evidence_score.py: the execution-outcome discount seam (dynamic_outcome) is missing (T2.6)")


check_execution_provenance()


# 23 — loop_reason drift-lint: the structured stop-reason vocabulary (KEYSTONE B) lives in THREE homes that
# must never silently desync — runloop.LOOP_REASONS (the canonical frozenset the loop persists), the
# diagnostics.schema loop_reason enum (the on-disk contract the fleet/solo-resume/console branch on), and
# the fleet supervisor's reason constants/sets. Assert the schema enum == the canonical set exactly, and the
# fleet's reasons are a subset of it. (runloop/fleet are relative-import package modules, so load them via
# the package, not spec_from_file_location.)
def check_loop_reason_drift():
    checked["loop_reason_drift"] = 1
    diag_schema = skills_dir / "_contract" / "diagnostics.schema.json"
    if not diag_schema.is_file():
        err("skills/_contract/diagnostics.schema.json missing (loop_reason drift-lint)")
        return
    try:
        schema = json.loads(diag_schema.read_text(encoding="utf-8"))
    except json.JSONDecodeError as e:
        err(f"diagnostics.schema.json: invalid JSON: {e}")
        return
    enum = ((((schema.get("$defs") or {}).get("run") or {}).get("properties") or {})
            .get("loop_reason") or {}).get("enum")
    if not isinstance(enum, list) or not enum:
        err("diagnostics.schema.json: $defs/run/properties/loop_reason must carry a non-empty enum")
        return
    cli_dir = ROOT / "cli"
    try:
        import importlib
        if str(cli_dir) not in sys.path:
            sys.path.insert(0, str(cli_dir))
        _runloop = importlib.import_module("redstrike_cli.runloop")
    except BaseException as e:  # noqa: BLE001
        err(f"loop_reason drift-lint: cannot import redstrike_cli.runloop: {e}")
        return
    canonical = sorted(_runloop.LOOP_REASONS)
    if sorted(enum) != canonical:
        err(f"loop_reason drift: diagnostics.schema enum {sorted(set(enum))} != "
            f"runloop.LOOP_REASONS {canonical} — the on-disk contract and the canonical stop-reason set "
            "desynced (update skills/_contract/diagnostics.schema.json or runloop.LOOP_REASONS together)")
    try:
        _fleet = importlib.import_module("redstrike_cli.fleet")
        fleet_reasons = (set(_fleet._CEILING_PARTIAL_REASONS) | set(_fleet._COOLOFF_REASONS)
                         | {_fleet.LR_MAX_INVOCATIONS, _fleet.LR_WALL_CLOCK, _fleet.LR_BLOCKED_ON_TRANSPORT})
        extra = fleet_reasons - set(_runloop.LOOP_REASONS)
        if extra:
            err(f"loop_reason drift: fleet reasons {sorted(extra)} are not in runloop.LOOP_REASONS — the "
                "fleet supervisor's stop-reason literals desynced from the canonical set (single-source them "
                "from runloop)")
    except BaseException as e:  # noqa: BLE001
        err(f"loop_reason drift-lint: cannot import redstrike_cli.fleet: {e}")


check_loop_reason_drift()


# 23b — recon-normalizer drift-lint (T2.1): the recon host/URL-path/param keying is now defined ONCE in
# scripts/recon_norm.py (the canonical rule). The four gate-spine modules that USED to each roll their own
# divergent host-normalizer (surface._host_only kept the port; surface_diff._norm_host stripped the default;
# recall_audit._recon_host_norm stripped all ports; diagnostics._live_hosts didn't normalize) MUST now route
# through recon_norm — that drift was the recall bug (H-F). Mirrors the KIND_ROUTES route-target drift guard:
# assert each module imports/references recon_norm AND that its named normalizer function delegates (is a thin
# alias) rather than re-rolling the logic. This keeps the ONE canonical rule from rotting back into four.
RECON_NORM_GATE_SPINE = {
    "scripts/surface.py": ["_host_only"],
    "scripts/surface_diff.py": ["_norm_host"],
    "scripts/recall_audit.py": ["_recon_host_norm"],
    "cli/redstrike_cli/diagnostics.py": ["_live_hosts"],
}


def check_recon_norm_drift():
    import ast
    checked["recon_norm_drift"] = 0
    canon = ROOT / "scripts" / "recon_norm.py"
    if not canon.is_file():
        err("recon_norm drift-lint: scripts/recon_norm.py (the ONE canonical normalizer) is missing")
        return
    for rel, fns in RECON_NORM_GATE_SPINE.items():
        p = ROOT / rel
        if not p.is_file():
            err(f"recon_norm drift-lint: {rel} missing (gate-spine normalizer host)")
            continue
        src = p.read_text(encoding="utf-8", errors="replace")
        # (a) the module must reference recon_norm at all (it imports + delegates to it). `_recon_norm`
        #     (the diagnostics path-load wrapper) contains the substring, so both import styles pass.
        if "recon_norm" not in src:
            err(f"recon_norm drift-lint: {rel} never references recon_norm — route its host-normalization "
                "through the ONE canonical normalizer (scripts/recon_norm.py).")
            continue
        try:
            tree = ast.parse(src)
        except SyntaxError as e:
            err(f"recon_norm drift-lint: cannot parse {rel}: {e}")
            continue
        found = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef) and node.name in fns:
                found.add(node.name)
                body = ast.get_source_segment(src, node) or ""
                if "recon_norm" not in body:
                    err(f"recon_norm drift-lint: {rel}::{node.name} re-rolls its own host normalizer instead "
                        "of routing through recon_norm — the four gate-spine normalizers MUST share the one "
                        "canonical rule (H-F). Make it a thin alias to recon_norm.")
                else:
                    checked["recon_norm_drift"] += 1
        for missing in sorted(set(fns) - found):
            err(f"recon_norm drift-lint: {rel} no longer defines {missing} — the drift-lint watch-list is "
                "stale (a gate-spine normalizer was renamed; update RECON_NORM_GATE_SPINE in validate.py).")


check_recon_norm_drift()


# 24 — reviewer-count reconcile: the per-class `*-verify` reviewer population (the reviewer-discipline
# coverage denominator) is computed in THREE places — validate's own `_n_reviewers` (check #15),
# `benchmark._count_reviewers` (the rd_coverage total), and `gen_reviewer_fixtures.TOTAL_REVIEWERS` (the
# generated-suite denominator). They disagreed historically: benchmark + gen counted the cross-cutting
# `adversarial-verify` while validate excluded it, so reported coverage was capped at N/(N+1) and could never
# read 100%. Assert all three agree (same cross-cutting exclusion) so the fix can't silently regress.
def check_reviewer_count_reconcile():
    checked["reviewer_count_reconcile"] = 1
    import importlib.util
    counts = {"validate._n_reviewers": _n_reviewers}
    for modname, path, attr in (
        ("benchmark", ROOT / "scripts" / "benchmark.py", "_count_reviewers"),
        ("gen_reviewer_fixtures", ROOT / "scripts" / "gen_reviewer_fixtures.py", "TOTAL_REVIEWERS"),
    ):
        if not path.is_file():
            err(f"reviewer-count reconcile: {path.name} missing")
            return
        try:
            spec = importlib.util.spec_from_file_location(f"rs_{modname}_count_lint", path)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            val = getattr(mod, attr)
            counts[f"{modname}.{attr}"] = val() if callable(val) else val
        except BaseException as e:  # noqa: BLE001
            err(f"reviewer-count reconcile: cannot read {modname}.{attr}: {e}")
            return
    if len(set(counts.values())) != 1:
        err(f"reviewer-count drift: the per-class reviewer count disagrees across sources {counts} — "
            "validate._n_reviewers, benchmark._count_reviewers and gen_reviewer_fixtures.TOTAL_REVIEWERS must "
            "all exclude the same cross-cutting reviewers (e.g. adversarial-verify)")


check_reviewer_count_reconcile()

check_vrt()

# report — guarded so the module can be imported (e.g. by scripts/tests/test_vrt.py) to exercise its
# pure helpers without the top-level scan exiting the interpreter. Running it as a script is unchanged.
if __name__ == "__main__":
    print("Redstrike validate.py")
    print("  checked: " + ", ".join(f"{v} {k}" for k, v in checked.items()))
    if errors:
        print(f"\nFAIL -- {len(errors)} problem(s):")
        for e in errors:
            print(f"  - {e}")
        sys.exit(1)
    print("\nPASS -- framework is consistent.")
    sys.exit(0)
