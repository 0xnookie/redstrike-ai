#!/usr/bin/env python3
"""
ci_scope.py -- CI diff-scoped continuous mode: SCOPE an engagement to only the CHANGED attack surface,
then return a CI-gating result. Stdlib only.

WHAT THIS IS (and what it is NOT):
  This is a SCOPING / ORCHESTRATION mode, not a new attack class, not a findings producer, not a reviewer.
  It COMPOSES three pieces that already exist, it does not duplicate them:
    - surface_diff.py  -> the recon SURFACE delta between a prior run and now (new/changed endpoints,
                          subdomains, auth-gate flips, tech drift, newly-exposed secrets).
    - a git diff of an authorized white-box SOURCE checkout (base..head) -> the changed files, mapped to
                          the routes/sinks they touch.
    - coverage.py plan() -> the deterministic router that turns a SIGNAL SET into a coverage decision per
                          category (pending / skipped-with-a-reason / baseline / n-a). REUSED verbatim.
    - scan_diff.py      -> the finding-level delta (new/fixed/unchanged) vs a baseline run, for the gate.
    - export_formats.py -> SARIF 2.1.0 + JUnit XML (the machine-readable CI artifacts).

HOW THE DIFF-SCOPE WORKS (the one genuinely new idea, and why it is invariant-safe):
  The CHANGED surface is reduced to the set of routing SIGNALS it OBSERVABLY produces (a changed `/api/*`
  endpoint -> endpoint:api + param:any; a host that drifted to Next.js -> tech:nextjs; a changed CI config
  file -> artifact:ci-pipeline; and so on). That restricted signal set is then fed to the SAME
  `coverage.py plan()` the orchestrator already uses. The consequence is exactly the intended narrowing,
  with none of the recall hazards:
    * a class the changed surface genuinely implicates  -> its trigger signal is present -> `pending` (run).
    * a class the change does NOT touch                 -> no trigger signal -> `skipped`, WITH its reason.
    * a universal baseline class (headers/secrets/...)  -> `pending` regardless (never narrowed away).
  So the diff-scope narrows WHICH surface is in play; it NEVER lowers the escalation floor of a class that
  DOES run, and it NEVER *silently* drops a class — coverage.py remains the sole authority that records a
  skip, and every out-of-scope class is written down with a reason. The diff-scope is an EXPLICIT,
  operator-chosen narrowing (base..head is recorded in ci_scope.json), not a stealth recall cut. For
  full-estate depth assurance the operator runs a normal (non-diff-scoped) engagement.

  HONEST LIMITS: the surface -> signal mapping only asserts signals it can OBSERVE (a query string, a path
  shape, a scheme, a fingerprinted stack, a changed source file). It deliberately does NOT fabricate
  probe-confirmed signals (param:injectable / sink:template / sink:command) off a bare new endpoint — those
  come into diff-scope only when a git-diff of source shows the sink, or a prior recon surfaced it. A brand
  new subdomain, whose deeper surface cannot be read without re-recon, still gets the full always-on
  baseline sweep (and is flagged for a recon re-run).

THE CI-GATING RESULT (the exit-code contract):
  `ci_gate` consumes a scan_diff.py report (this run's findings vs a baseline run) and returns a verdict:
    exit 0  -> PASS: no NEW in-scope finding at/above the threshold appeared vs the baseline.
    exit 1  -> FAIL: a new in-scope finding appeared (or a finding's severity was RAISED to >= threshold).
    exit 2  -> usage / unreadable input (never confused with a clean pass).
  `--min-severity` raises the bar (e.g. only fail the pipeline on a new High/Critical). The same run also
  emits the existing SARIF/JUnit exports + a short new/fixed/unchanged diff summary.

Pure logic (signals_from_*, order_classes, compute_scope, build_ci_scope, ci_gate, render_*) so it
unit-tests with no network and no engine; a thin CLI wires it to the engagement artifacts + git.
`python scripts/ci_scope.py --selftest`.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

SCHEMA_VERSION = 1


# --------------------------------- sibling-module loading --------------------------------- #
# Resolve the sibling scripts BY PATH (never by bare name) so an installed same-name PyPI package can never
# shadow ours -- `coverage` in particular is a popular third-party package, and importing it instead of
# scripts/coverage.py would break routing. scripts/ is ensured on sys.path so each loaded module's own
# `from atomicio import ...` / `import dedup` still resolve to their siblings, consistent with the repo
# convention. Falls back to a plain import only when the sibling file is somehow absent.
def _load_sibling(mod_name: str, file_name: str):
    here = Path(__file__).resolve().parent
    if str(here) not in sys.path:
        sys.path.insert(0, str(here))
    target = here / file_name
    if not target.is_file():
        return __import__(mod_name)
    existing = sys.modules.get(mod_name)
    if existing is not None and getattr(existing, "__file__", "") == str(target):
        return existing
    import importlib.util as _ilu
    spec = _ilu.spec_from_file_location(mod_name, str(target))
    mod = _ilu.module_from_spec(spec)
    sys.modules[mod_name] = mod
    spec.loader.exec_module(mod)
    return mod


atomic_write = _load_sibling("atomicio", "atomicio.py").atomic_write
surface_diff = _load_sibling("surface_diff", "surface_diff.py")
scan_diff = _load_sibling("scan_diff", "scan_diff.py")
coverage = _load_sibling("coverage", "coverage.py")


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# --------------------------------- tech -> signal --------------------------------- #
# Observable stack fingerprints -> the routing-map `tech:` / `feature:` signal they imply. Keys are matched
# as case-insensitive substrings of a tech token, longest key first (so "asp.net core" hits aspnet, not a
# stray "net"). Only stacks the routing-map actually routes on are listed.
_TECH_SIGNALS = {
    "nextjs": "tech:nextjs",
    "next.js": "tech:nextjs",
    "next": "tech:nextjs",
    "wordpress": "tech:wordpress",
    "shopware": "tech:shopware",
    "sharepoint": "tech:sharepoint",
    "asp.net": "tech:aspnet",
    "aspnet": "tech:aspnet",
    "spring boot": "tech:springboot",
    "springboot": "tech:springboot",
    "spring": "tech:springboot",
    "node": "tech:js-node",
    "node.js": "tech:js-node",
    "nodejs": "tech:js-node",
    "express": "tech:js-node",
    "mongodb": "tech:nosql",
    "mongo": "tech:nosql",
    "couchdb": "tech:nosql",
    "ldap": "tech:ldap",
    "openldap": "tech:ldap",
    "active directory": "tech:ldap",
    "mlflow": "tech:ml-serving",
    "triton": "tech:ml-serving",
    "torchserve": "tech:ml-serving",
    "jupyter": "tech:ml-serving",
    "kubeflow": "tech:ml-serving",
    "gradio": "tech:ml-serving",
    "ollama": "tech:ml-serving",
    "vllm": "tech:ml-serving",
    "vcenter": "tech:edge-appliance",
}


def signal_for_tech(tech: str):
    """The routing `tech:` signal a fingerprinted stack implies, or None. Longest-substring match so a more
    specific stack wins over a generic one."""
    t = str(tech or "").strip().lower()
    if not t:
        return None
    for key in sorted(_TECH_SIGNALS, key=len, reverse=True):
        if key in t:
            return _TECH_SIGNALS[key]
    return None


# --------------------------------- url -> signals --------------------------------- #
_LOGIN_RE = re.compile(r"(^|/)(login|signin|sign-in|log-in)(/|$|\.)", re.I)
_AUTH_RE = re.compile(r"(^|/)(login|signin|sign-in|auth|authenticate|sso|oauth|openid|token|session|account/login)", re.I)
_RESET_RE = re.compile(r"(reset|forgot|forgotten|recover|change-?password)", re.I)
_REGISTER_RE = re.compile(r"(^|/)(register|signup|sign-up|join|create-?account)(/|$|\.)", re.I)
_API_RE = re.compile(r"(^|/)(api|v\d+|rest|odata|jsonrpc|rpc)(/|$|\.)", re.I)
_REDIRECT_KEYS = ("redirect", "redirect_uri", "redirecturl", "return", "returnurl", "return_to",
                  "returnto", "next", "url", "dest", "destination", "continue", "callback", "go", "to")


def signals_from_url(url: str) -> set:
    """The routing signals OBSERVABLE from a single endpoint/host string. Conservative: it asserts only what
    the URL itself shows (a query string => it takes params; a path shape => API/auth/upload/...; a scheme =>
    https/ws). It never asserts a probe-confirmed signal (injectable/template/command). Pure."""
    u = str(url or "").strip()
    if not u:
        return set()
    # urlsplit needs a scheme or a leading `//` to populate netloc; a bare host gets the `//host` form.
    parsed = urlsplit(u if "://" in u else "//" + u)
    scheme = (parsed.scheme or "").lower()
    path = (parsed.path or "").lower()
    query = (parsed.query or "").lower()
    has_path = bool(path.strip("/"))

    sig: set = set()
    # A reachable endpoint with a query string observably exposes request parameters; a path-bearing endpoint
    # is assumed to take params too (recall-safe) so xss / parameter-pollution re-test on any changed route.
    if query or has_path:
        sig.add("param:any")
    if scheme == "https":
        sig.add("endpoint:https")
    if scheme in ("ws", "wss"):
        sig.add("endpoint:websocket")

    if "graphql" in path or re.search(r"(^|/)gql(/|$)", path):
        sig.add("endpoint:graphql")
        sig.add("endpoint:api")
    if _API_RE.search(path) or "/api/" in path or path.endswith("/api"):
        sig.add("endpoint:api")
    if "upload" in path:
        sig.add("endpoint:upload")
    if _AUTH_RE.search(path):
        sig.add("flow:auth")
    if _LOGIN_RE.search(path):
        sig.add("flow:login-form")
    if _RESET_RE.search(path):
        sig.add("flow:password-reset")
        sig.add("flow:auth")
    if _REGISTER_RE.search(path):
        sig.add("flow:registration")

    # redirect-controlling parameter, from a query key name or a redirect-ish path segment.
    qkeys = {kv.split("=", 1)[0] for kv in query.split("&") if kv}
    if qkeys & set(_REDIRECT_KEYS) or re.search(r"(^|/)(redirect|out|go|away|link)(/|$)", path):
        sig.add("param:redirect")
    return sig


# --------------------------------- surface diff -> signals --------------------------------- #
def signals_from_surface_diff(report: dict):
    """Reduce a surface_diff.py report to the routing signals + per-signal evidence the CHANGED surface
    observably produces. New/newly-reachable surface (new subdomains, new nodes, auth-gate-opened flips --
    exactly surface_diff.to_observations' set) -> url-derived signals; tech drift -> `tech:` signals;
    newly-exposed secrets are noted (the `secrets` class is a universal baseline, so no extra signal needed,
    but the evidence is recorded). Returns (signals:set, evidence:dict{signal: [sources]}). Pure."""
    report = report or {}
    signals: set = set()
    evidence: dict = {}

    def add(sig, src):
        if not sig:
            return
        signals.add(sig)
        evidence.setdefault(sig, [])
        if src and src not in evidence[sig]:
            evidence[sig].append(src)

    # new reachable surface (same selection surface_diff already routes back for re-testing)
    for s in report.get("new_subdomains", []) or []:
        add("param:any", f"new-subdomain:{s}")  # a bare host: baselines sweep it; flag for recon re-run
        for sig in signals_from_url(s):
            add(sig, f"new-subdomain:{s}")
    for n in report.get("new_nodes", []) or []:
        key = n.get("key", "") if isinstance(n, dict) else str(n)
        for sig in signals_from_url(key):
            add(sig, f"new-node:{key}")
    for f in report.get("status_flips", []) or []:
        if f.get("classification") == "auth-gate-opened":
            key = f.get("key", "")
            for sig in signals_from_url(key):
                add(sig, f"auth-gate-opened:{key}")

    # tech drift -> re-run the matching framework class + cve-intelligence (cve is a baseline anyway).
    for t in report.get("tech_drift", []) or []:
        key = t.get("key", "") if isinstance(t, dict) else ""
        for tech in (t.get("added") or []) if isinstance(t, dict) else []:
            sig = signal_for_tech(tech)
            if sig:
                add(sig, f"tech-drift:{key}:+{tech}")

    # newly-exposed secrets: record the evidence (the `secrets` baseline class already always runs).
    for s in report.get("new_secrets", []) or []:
        evidence.setdefault("_new_secrets", [])
        if s not in evidence["_new_secrets"]:
            evidence["_new_secrets"].append(s)
    return signals, evidence


# --------------------------------- changed source files -> signals --------------------------------- #
# Path / extension heuristics for the git-diff-of-source variant, used when a source structural map
# (source_context.json) is absent or does not cover a changed file. Each rule contributes the routing
# signals a changed file of that shape observably implicates. Conservative (recall-safe): errs toward
# including a class when a changed file plausibly touches its surface.
_CI_PIPELINE_RE = re.compile(r"(^|/)(\.github/workflows/|\.gitlab-ci\.yml$|jenkinsfile$|\.circleci/|"
                             r"azure-pipelines\.yml$|bitbucket-pipelines\.yml$|\.drone\.yml$)", re.I)
_DEP_MANIFEST_RE = re.compile(r"(^|/)(package\.json|package-lock\.json|yarn\.lock|pnpm-lock\.yaml|"
                              r"requirements.*\.txt|poetry\.lock|pipfile(\.lock)?|composer\.(json|lock)|"
                              r"go\.(mod|sum)|gemfile(\.lock)?|cargo\.(toml|lock)|pom\.xml|build\.gradle.*)$", re.I)
_TEMPLATE_RE = re.compile(r"\.(html?|twig|ejs|pug|jade|hbs|handlebars|erb|blade\.php|jinja2?|j2|mustache|liquid)$", re.I)
_ROUTE_DIR_RE = re.compile(r"(^|/)(routes?|controllers?|handlers?|views?|endpoints?|resolvers?|pages/api|app/api)(/|$)", re.I)
_AUTH_FILE_RE = re.compile(r"(auth|login|session|passport|jwt|oauth|token|middleware)", re.I)
_UPLOAD_FILE_RE = re.compile(r"(upload|multipart|attachment|file-?store)", re.I)
_JS_EXT_RE = re.compile(r"\.(js|mjs|cjs|jsx|ts|tsx|vue|svelte)$", re.I)


def signals_from_changed_files(changed_files, source_context: dict = None):
    """Map a list of changed source file paths (relative, from `git diff --name-only base..head`) to the
    routing signals they implicate, plus per-signal evidence. A white-box source checkout is always
    `source:available` (code-audit / ci-cd route), so that signal is added whenever any file changed.

    When a `source_context.json` structural map is provided, a changed file that matches a mapped route/sink
    file is routed by the structural map's own class -> trigger-signal mapping (more precise than the path
    heuristic); the path heuristic is the fallback for files the map does not cover. Returns
    (signals:set, evidence:dict). Pure (no git, no I/O)."""
    files = [str(f).strip().replace("\\", "/") for f in (changed_files or []) if str(f).strip()]
    signals: set = set()
    evidence: dict = {}

    def add(sig, src):
        if not sig:
            return
        signals.add(sig)
        evidence.setdefault(sig, [])
        if src and src not in evidence[sig]:
            evidence[sig].append(src)

    if files:
        add("source:available", "source-checkout")

    # structural-map routing (precise) -- a changed file that a mapped route/sink lives in pulls in that
    # route's class via the class's routing-map triggers.
    ctx_signals_by_file = _source_context_signals_by_file(source_context) if source_context else {}

    for f in files:
        low = f.lower()
        matched_ctx = False
        for mapped_file, sigs in ctx_signals_by_file.items():
            if low == mapped_file or low.endswith("/" + mapped_file) or mapped_file.endswith("/" + low):
                for sig in sigs:
                    add(sig, f"source-map:{f}")
                matched_ctx = True
        if matched_ctx:
            continue
        # path / extension heuristic fallback
        if _CI_PIPELINE_RE.search(low):
            add("artifact:ci-pipeline", f"changed-file:{f}")
        if _DEP_MANIFEST_RE.search(low):
            add("artifact:dependency-manifest", f"changed-file:{f}")
        if _TEMPLATE_RE.search(low):
            add("sink:html-reflect", f"changed-file:{f}")
        if _JS_EXT_RE.search(low):
            add("tech:js-node", f"changed-file:{f}")
            add("param:json", f"changed-file:{f}")
        if _ROUTE_DIR_RE.search(low):
            add("endpoint:api", f"changed-file:{f}")
            add("param:any", f"changed-file:{f}")
        if _AUTH_FILE_RE.search(low):
            add("flow:auth", f"changed-file:{f}")
        if _UPLOAD_FILE_RE.search(low):
            add("endpoint:upload", f"changed-file:{f}")
    return signals, evidence


def _source_context_signals_by_file(source_context: dict) -> dict:
    """Best-effort: from a source-audit structural map, build {lowercased file path -> set(trigger signals)}
    so a changed file routes by the class(es) its routes/sinks belong to. Tolerant of shape drift -- reads
    `routes[]`, `sinks[]` and `chain_candidates[]`, each of which may carry a `file`/`path`/`location` and a
    routed `class`/`category`/`agent`/`signal`. An unknown shape simply contributes nothing (the path
    heuristic then covers the file). Pure."""
    out: dict = {}
    if not isinstance(source_context, dict):
        return out
    cat_by_agent = _agents_to_category()

    def file_of(rec):
        for k in ("file", "path", "location", "src", "source_file"):
            v = rec.get(k)
            if isinstance(v, str) and v.strip():
                return v.strip().lower().replace("\\", "/").split(":", 1)[0]
        loc = rec.get("loc") or rec.get("where")
        if isinstance(loc, str) and loc.strip():
            return loc.strip().lower().replace("\\", "/").split(":", 1)[0]
        return ""

    def sigs_of(rec):
        got: set = set()
        # an explicit routing signal on the record wins
        for k in ("signal", "signals", "trigger", "triggers"):
            v = rec.get(k)
            if isinstance(v, str) and ":" in v:
                got.add(v)
            elif isinstance(v, list):
                got.update(s for s in v if isinstance(s, str) and ":" in s)
        # else map its routed class/agent -> that category's routing-map triggers. `route_sequence` is the
        # chain_candidate[] ordered executor list; `route`/`category` are the per-candidate sink routing.
        for k in ("class", "category", "agent", "routed_to", "route", "route_sequence", "routes"):
            v = rec.get(k)
            cand = v if isinstance(v, list) else [v]
            for name in cand:
                if not isinstance(name, str):
                    continue
                cat = cat_by_agent.get(name.strip().lower(), name.strip().lower())
                got.update(_category_triggers(cat))
        return got

    recs = []
    for key in ("routes", "sinks", "chain_candidates", "candidates", "findings", "leads"):
        v = source_context.get(key)
        if isinstance(v, list):
            recs.extend(r for r in v if isinstance(r, dict))
    for r in recs:
        f = file_of(r)
        s = sigs_of(r)
        if f and s:
            out.setdefault(f, set()).update(s)
    return out


# --------------------------------- routing-map helpers (reuse coverage.load_map) --------------------------------- #
_MAP_CACHE = None


def routing_map() -> dict:
    """The canonical routing map (coverage.load_map). Cached; falls back to a direct read if load_map is
    unavailable for any reason."""
    global _MAP_CACHE
    if _MAP_CACHE is None:
        try:
            _MAP_CACHE = coverage.load_map()
        except Exception:  # noqa: BLE001
            p = Path(__file__).resolve().parents[1] / "skills" / "_contract" / "routing-map.json"
            _MAP_CACHE = json.loads(p.read_text(encoding="utf-8"))
    return _MAP_CACHE


def _category_triggers(cat_id: str) -> set:
    """The set of routing signals that trigger category `cat_id` (empty for a baseline/triggerless class)."""
    for c in routing_map().get("categories", []):
        if c.get("id") == cat_id:
            return set(c.get("triggers", []) or [])
    return set()


def _agents_to_category() -> dict:
    """{agent-slug -> category-id} and {category-id -> category-id}, so a structural map that names an agent
    (e.g. 'idor') or a category (e.g. 'authz') both resolve to a routable category id."""
    out: dict = {}
    for c in routing_map().get("categories", []):
        cid = c.get("id")
        if not cid:
            continue
        out[cid] = cid
        for a in c.get("agents", []) or []:
            out[str(a).lower()] = cid
    return out


def _category_meta() -> dict:
    return {c["id"]: c for c in routing_map().get("categories", []) if c.get("id")}


# --------------------------------- compute the diff-scope --------------------------------- #
def compute_scope(signals: set, requested_phases=None, engagement: str = "") -> dict:
    """Route the diff-scope SIGNAL SET through the SAME coverage.py plan() the orchestrator uses. Returns the
    coverage-plan dict (categories each pending / skipped-with-reason / baseline / n-a / pipeline). Pure
    wrapper -- it adds nothing to the router, so the diff-scope decision is identical to a normal plan fed
    the same signals. An EMPTY signal set means 'nothing observable changed' -> only baselines run (the
    recall-safe universal floor); None would mean 'no signal data' (attempt-all) which is NOT the diff-scope
    semantic, so callers pass a concrete (possibly empty) set."""
    phases = set(requested_phases or [])
    return coverage.plan(routing_map(), set(signals or set()), phases, engagement=engagement)


# strategist ORDERING semantics (ORDER ONLY — never changes whether a class runs or its escalation floor).
# Mirrors the documented strategist rule: session-independent classes first (they run without a live user
# session), then by implicated breadth (how many trigger signals fired), then a stable alphabetical tie-break.
_DEP_BAND = {"independent": 0, "mixed": 1, "dependent": 2}


def order_classes(plan: dict) -> list:
    """The in-diff-scope hunt order over the plan's runnable (pending/baseline) web+capability classes.
    ORDER ONLY: it reuses the strategist's session-dependence-aware ranking; it can never skip a class,
    change a status, or lower a floor. Returns a list of ordered class entries (the plan's category dicts,
    enriched with `rank` + `session_dependence`). Pure."""
    meta = _category_meta()
    runnable = [c for c in plan.get("categories", [])
                if c.get("status") in ("pending", "pipeline")]

    def key(c):
        m = meta.get(c["id"], {})
        dep = m.get("session_dependence", "mixed")
        band = _DEP_BAND.get(dep, 1)
        # pipeline (chaining / exploit-gen) stages run last — they consume findings produced earlier.
        phase_rank = 1 if c.get("status") == "pipeline" else 0
        breadth = -len(c.get("triggers_matched", []) or [])  # more matched triggers => earlier
        baseline_rank = 0 if "baseline" in str(c.get("reason", "")) else 0  # baselines keep value order
        return (phase_rank, band, breadth, baseline_rank, c["id"])

    ordered = sorted(runnable, key=key)
    out = []
    for i, c in enumerate(ordered, start=1):
        e = dict(c)
        e["rank"] = i
        e["session_dependence"] = meta.get(c["id"], {}).get("session_dependence", "mixed")
        out.append(e)
    return out


def build_ci_scope(*, surface_report=None, changed_files=None, source_context=None,
                   base="", head="", requested_phases=None, engagement="", generated=None,
                   baseline_ref="") -> dict:
    """Assemble the ci_scope.json artifact: the changed surface, the derived diff-scope signal set, the
    routed plan (implicated vs out-of-scope classes), and the ordered hunt queue. Pure: no I/O, no git.

    ``baseline_ref`` (the prior full-run surface snapshot / engagement the delta was computed against) is
    recorded as ``baseline_engagement_ref`` so a downstream consumer (the coverage ledger's scope provenance,
    then recall-audit / exhaustion-adversary) can treat an 'unchanged-surface' skip as justified ONLY against
    a NAMED prior full run — never a free-floating narrowing. '' when no baseline was given."""
    surface_signals, surface_ev = signals_from_surface_diff(surface_report or {})
    source_signals, source_ev = signals_from_changed_files(changed_files or [], source_context)

    signals = set(surface_signals) | set(source_signals)
    # merge evidence (surface + source), dropping the private _new_secrets bookkeeping key into its own slot
    evidence: dict = {}
    new_secrets = []
    for ev in (surface_ev, source_ev):
        for k, v in ev.items():
            if k == "_new_secrets":
                new_secrets = v
                continue
            evidence.setdefault(k, [])
            for src in v:
                if src not in evidence[k]:
                    evidence[k].append(src)

    mode = _mode(surface_report, changed_files)
    plan = compute_scope(signals, requested_phases=requested_phases, engagement=engagement)
    ordered = order_classes(plan)

    implicated = [c for c in plan["categories"] if c["status"] == "pending"]
    out_of_scope = [{"class": c["id"], "reason": c.get("reason", "")}
                    for c in plan["categories"] if c["status"] == "skipped"]

    sd_summary = (surface_report or {}).get("summary", {}) if surface_report else {}
    changed_surface = {
        "new_subdomains": list((surface_report or {}).get("new_subdomains", []) or []),
        "new_nodes": [n.get("key", "") if isinstance(n, dict) else str(n)
                      for n in (surface_report or {}).get("new_nodes", []) or []],
        "auth_gate_opened": [f.get("key", "") for f in (surface_report or {}).get("status_flips", []) or []
                             if f.get("classification") == "auth-gate-opened"],
        "tech_drift": [t.get("key", "") for t in (surface_report or {}).get("tech_drift", []) or []
                       if isinstance(t, dict)],
        "new_secrets": new_secrets,
        "changed_files": list(changed_files or []),
    }
    net_delta = sd_summary.get("net_surface_delta")

    return {
        "version": SCHEMA_VERSION,
        "generated": generated or _utc_now(),
        "engagement": engagement,
        "mode": mode,
        "base": str(base or ""),
        "head": str(head or ""),
        "baseline_engagement_ref": str(baseline_ref or ""),
        "explicit_operator_scope": True,
        "note": ("Explicit operator-chosen CI diff-scope: only the CHANGED attack surface is in play. "
                 "Unchanged surface is deliberately OUT of scope and recorded below (never silently "
                 "dropped). Every in-scope class still owes its full escalation floor; coverage.py remains "
                 "the sole skip authority. For whole-estate depth assurance, run a normal (non-diff-scoped) "
                 "engagement."),
        "changed_surface": changed_surface,
        "net_surface_delta": net_delta,
        "diff_scope_signals": sorted(signals),
        "signal_evidence": {k: evidence[k] for k in sorted(evidence)},
        "active_phases": plan.get("active_phases", []),
        "implicated_classes": [
            {"class": c["id"], "phase": c.get("phase", ""), "status": c["status"],
             "triggers_matched": c.get("triggers_matched", []), "reason": c.get("reason", "")}
            for c in implicated],
        "baseline_classes": [c["id"] for c in implicated
                             if "baseline" in str(c.get("reason", ""))],
        "out_of_scope_classes": out_of_scope,
        "hunt_order": [{"rank": e["rank"], "class": e["id"], "status": e["status"],
                        "session_dependence": e["session_dependence"],
                        "triggers_matched": e.get("triggers_matched", [])}
                       for e in ordered],
    }


def _mode(surface_report, changed_files) -> str:
    has_surface = bool(surface_report)
    has_source = bool(changed_files)
    if has_surface and has_source:
        return "combined"
    if has_source:
        return "source-git-diff"
    return "surface-diff"


def scope_signals_doc(signals) -> list:
    """The diff-scope signal set as the bare JSON list `coverage.py --plan --signals <file>` consumes, so a
    subsequent restricted hunt routes through the SAME planner (out-of-scope classes skip with a reason)."""
    return sorted(set(signals or []))


# --------------------------------- the CI gate --------------------------------- #
_SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def ci_gate(findings_diff: dict, *, min_severity: str = None, fail_on_severity_raise: bool = True) -> dict:
    """The CI-gating verdict from a scan_diff.py report (this run's findings vs a baseline run).

    A NEW finding at/above `min_severity` fails the gate; a finding whose severity was RAISED to >=
    `min_severity` also fails (a regression) when `fail_on_severity_raise`. `min_severity=None` means ANY
    new finding fails. Returns {status, exit_code, min_severity, counts, failing[], reason}. Pure.
      exit 0 = pass (nothing new in-scope >= threshold), exit 1 = fail. (2 is reserved for usage errors.)"""
    summary = (findings_diff or {}).get("summary", {}) or {}
    floor = _SEV_RANK.get(str(min_severity or "").lower()) if min_severity else None

    def at_or_above(sev):
        if floor is None:
            return True
        return _SEV_RANK.get(str(sev or "").lower(), -1) >= floor

    failing = []
    for row in (findings_diff or {}).get("new", []) or []:
        if at_or_above(row.get("severity")):
            failing.append({"id": row.get("id", ""), "severity": row.get("severity", ""),
                            "title": row.get("title", ""), "asset": row.get("asset", ""),
                            "why": "new"})
    if fail_on_severity_raise:
        for row in (findings_diff or {}).get("severity_changed", []) or []:
            if row.get("direction") == "raised" and at_or_above(row.get("current_severity")):
                failing.append({"id": row.get("id", ""),
                                "severity": row.get("current_severity", ""),
                                "title": row.get("title", ""), "asset": row.get("asset", ""),
                                "why": f"severity raised {row.get('baseline_severity','')}->"
                                       f"{row.get('current_severity','')}"})

    counts = {k: summary.get(k, 0) for k in ("new", "fixed", "unchanged", "severity_changed", "net_delta")}
    status = "fail" if failing else "pass"
    if failing:
        reason = (f"{len(failing)} new/regressed in-scope finding(s)"
                  + (f" at or above {min_severity}" if min_severity else "")
                  + " vs the baseline")
    else:
        reason = ("no new in-scope finding"
                  + (f" at or above {min_severity}" if min_severity else "")
                  + " vs the baseline"
                  + (f" ({counts['fixed']} fixed)" if counts.get("fixed") else ""))
    return {
        "status": status,
        "exit_code": 1 if failing else 0,
        "min_severity": str(min_severity or "any"),
        "counts": counts,
        "failing": failing,
        "reason": reason,
    }


# --------------------------------- human render --------------------------------- #
def render_markdown(ci_scope: dict, gate: dict = None) -> str:
    cs = ci_scope.get("changed_surface", {})
    lines = [
        "# CI diff-scope",
        "",
        f"_mode: **{ci_scope.get('mode','')}** · base: `{ci_scope.get('base') or 'n/a'}` → "
        f"head: `{ci_scope.get('head') or 'n/a'}`_",
        "",
        "## Changed surface",
        "",
        "| Change | Count |",
        "|---|---|",
        f"| New subdomains | {len(cs.get('new_subdomains', []))} |",
        f"| New/changed endpoints | {len(cs.get('new_nodes', []))} |",
        f"| Auth-gate opened | {len(cs.get('auth_gate_opened', []))} |",
        f"| Tech drift | {len(cs.get('tech_drift', []))} |",
        f"| Newly exposed secrets | {len(cs.get('new_secrets', []))} |",
        f"| Changed source files | {len(cs.get('changed_files', []))} |",
        "",
        f"**Diff-scope signals:** {', '.join(ci_scope.get('diff_scope_signals', [])) or '(none observable)'}",
        "",
        "## In-scope classes (hunt order)",
        "",
    ]
    order = ci_scope.get("hunt_order", [])
    if order:
        lines += ["| # | Class | Status | Session | Triggers |", "|---|---|---|---|---|"]
        for e in order:
            trig = ", ".join(e.get("triggers_matched", [])) or "baseline/pipeline"
            lines.append(f"| {e['rank']} | {e['class']} | {e['status']} | "
                         f"{e.get('session_dependence','')} | {trig} |")
    else:
        lines.append("_none — no surface change implicated a class_")
    lines += ["", f"_Out-of-scope (unchanged surface, recorded): {len(ci_scope.get('out_of_scope_classes', []))} "
              "class(es) skipped with a reason._", ""]
    if gate is not None:
        lines += [
            "## CI gate",
            "",
            f"**{gate['status'].upper()}** (exit {gate['exit_code']}) — {gate['reason']}",
            "",
            f"new {gate['counts']['new']} · fixed {gate['counts']['fixed']} · "
            f"unchanged {gate['counts']['unchanged']} · severity-changed {gate['counts']['severity_changed']} "
            f"(net {gate['counts']['net_delta']:+d})",
            "",
        ]
        if gate["failing"]:
            lines += ["| ID | Severity | Title | Why |", "|---|---|---|---|"]
            for f in gate["failing"]:
                lines.append(f"| {f['id']} | {f['severity']} | {f['title']} | {f['why']} |")
            lines.append("")
    return "\n".join(lines) + "\n"


def summary_line(ci_scope: dict, gate: dict = None) -> str:
    n_in = len(ci_scope.get("hunt_order", []))
    n_out = len(ci_scope.get("out_of_scope_classes", []))
    base = (f"diff-scope [{ci_scope.get('mode','')}] — {len(ci_scope.get('diff_scope_signals', []))} signal(s), "
            f"{n_in} class(es) in scope / {n_out} out")
    if gate is not None:
        base += f" · gate {gate['status'].upper()} (exit {gate['exit_code']})"
    return base


# --------------------------------- thin loaders / git --------------------------------- #
def _read_json(p):
    try:
        return json.loads(Path(p).read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001
        return None


def git_changed_files(source_dir, base: str, head: str = "HEAD", timeout: float = 30.0):
    """`git -C <source_dir> diff --name-only base..head` -> the changed file list. Returns [] on any error
    (no git, not a repo, bad ref) -- the caller then has an empty source delta, never a crash. Read-only."""
    import subprocess
    sd = Path(source_dir)
    if not (sd / ".git").exists() and not sd.is_dir():
        return []
    rng = f"{base}..{head}" if base else head
    try:
        out = subprocess.run(["git", "-C", str(sd), "diff", "--name-only", rng],
                             capture_output=True, text=True, timeout=timeout)
    except Exception:  # noqa: BLE001
        return []
    if out.returncode != 0:
        return []
    return [ln.strip() for ln in out.stdout.splitlines() if ln.strip()]


def load_source_context(eng_dir):
    """Best-effort read of a source-audit structural map (source_context.json) from an engagement dir, so a
    changed file routes by the class its routes/sinks belong to. None when absent."""
    eng = Path(eng_dir)
    for rel in ("source-audit/source_context.json", "source_context.json",
                "source-audit/source-context.json"):
        data = _read_json(eng / rel)
        if isinstance(data, dict):
            return data
    return None


# --------------------------------- selftest --------------------------------- #
def selftest() -> None:
    # --- url -> observable signals ---
    assert "endpoint:api" in signals_from_url("https://app.acme.com/api/orders?id=1")
    assert "param:any" in signals_from_url("https://app.acme.com/api/orders?id=1")
    assert "endpoint:https" in signals_from_url("https://app.acme.com/api/orders?id=1")
    assert "flow:login-form" in signals_from_url("https://app.acme.com/account/login")
    assert "flow:auth" in signals_from_url("https://app.acme.com/account/login")
    assert "endpoint:graphql" in signals_from_url("https://api.acme.com/graphql")
    assert "endpoint:upload" in signals_from_url("https://app.acme.com/profile/upload")
    assert "param:redirect" in signals_from_url("https://app.acme.com/go?returnUrl=/x")
    assert "flow:password-reset" in signals_from_url("https://app.acme.com/account/reset-password")
    # it must NOT fabricate a probe-confirmed signal from a bare endpoint
    assert "param:injectable" not in signals_from_url("https://app.acme.com/api/orders?id=1")
    assert "sink:template" not in signals_from_url("https://app.acme.com/render?tpl=x")
    assert signals_from_url("") == set()

    # --- tech -> signal ---
    assert signal_for_tech("Next.js 14.2") == "tech:nextjs"
    assert signal_for_tech("ASP.NET Core") == "tech:aspnet"
    assert signal_for_tech("nginx") is None

    # --- surface diff -> signals (reuse a real surface_diff report) ---
    base = {"subdomains": ["app.acme.com"],
            "nodes": {"https://app.acme.com/api/orders": {"status": 403, "tech": ["nginx"]}},
            "secrets": []}
    curr = {"subdomains": ["app.acme.com", "beta.acme.com"],
            "nodes": {"https://app.acme.com/api/orders": {"status": 200, "tech": ["nginx", "next.js"]},
                      "https://app.acme.com/login": {"status": 200, "tech": ["nginx"]}},
            "secrets": ["stripe-key@beta"]}
    sd = surface_diff.build_report(base, curr, generated="2026-01-01T00:00:00Z")
    sigs, ev = signals_from_surface_diff(sd)
    assert "endpoint:api" in sigs, sigs            # the auth-gate-opened /api/orders
    assert "tech:nextjs" in sigs, sigs             # the tech drift -> next.js
    assert "flow:login-form" in sigs, sigs         # the new /login node
    assert "_new_secrets" in ev and ev["_new_secrets"] == ["stripe-key@beta"]

    # --- changed source files -> signals (path heuristic) ---
    fsigs, fev = signals_from_changed_files(
        ["src/routes/orders.js", ".github/workflows/deploy.yml", "templates/profile.html", "package.json"])
    assert "source:available" in fsigs
    assert "endpoint:api" in fsigs and "param:any" in fsigs      # routes/ dir
    assert "tech:js-node" in fsigs                               # .js
    assert "artifact:ci-pipeline" in fsigs                       # workflow file
    assert "sink:html-reflect" in fsigs                          # template
    assert "artifact:dependency-manifest" in fsigs               # package.json
    assert signals_from_changed_files([]) == (set(), {})

    # --- source_context structural-map routing (precise) ---
    ctx = {"chain_candidates": [
        {"file": "src/search.py", "class": "sqli", "signal": "param:injectable"},
        {"file": "src/fetch.py", "class": "ssrf"}]}
    csig, _ = signals_from_changed_files(["src/search.py"], ctx)
    assert "param:injectable" in csig, csig       # the map asserted it (white-box), honest to carry it
    csig2, _ = signals_from_changed_files(["src/fetch.py"], ctx)
    assert "param:url-fetching" in csig2, csig2    # ssrf's trigger pulled from the routing map

    # --- compute_scope routes through coverage.plan (invariant-safe skip-with-reason) ---
    plan = compute_scope({"endpoint:api", "tech:nextjs", "flow:auth", "flow:login-form"})
    by_id = {c["id"]: c for c in plan["categories"]}
    # api endpoint signal -> the api class is pending (implicated)
    assert by_id["api"]["status"] == "pending", by_id["api"]
    # next.js drift -> framework-nextjs pending
    assert by_id["framework-nextjs"]["status"] == "pending"
    # auth flow -> auth pending; a login-form also implicates ldap-injection
    assert by_id["auth"]["status"] == "pending"
    assert by_id["ldap-injection"]["status"] == "pending"
    # a class the change does NOT touch is SKIPPED, WITH a reason (never silently dropped)
    assert by_id["xxe"]["status"] == "skipped" and by_id["xxe"]["reason"]
    # a universal baseline runs regardless of the diff-scope
    assert by_id["security-headers"]["status"] == "pending"
    assert by_id["secrets"]["status"] == "pending"
    # the recall floor is NOT lowered: an implicated class is `pending` (owes its full ladder), never a
    # weaker state; no class is marked a strategist-style skip here (coverage.py owns the skip + reason).
    assert all(c["status"] in ("pending", "skipped", "n/a", "pipeline") for c in plan["categories"])

    # an empty diff (nothing observable changed) runs ONLY the baselines, never attempt-all
    empty_plan = compute_scope(set())
    empty_by = {c["id"]: c for c in empty_plan["categories"]}
    assert empty_by["security-headers"]["status"] == "pending"   # baseline still runs
    assert empty_by["sqli"]["status"] == "skipped"               # nothing implicated it

    # --- order_classes: session-independent before dependent, pipeline last, drops nothing ---
    ordered = order_classes(plan)
    classes_in = {c["id"] for c in plan["categories"] if c["status"] in ("pending", "pipeline")}
    assert {e["id"] for e in ordered} == classes_in, "ordering drops no runnable class"
    # among the PENDING (non-pipeline) classes, session-independent ones front-load before dependent ones
    pend = [e for e in ordered if e["status"] == "pending"]
    dep_ranks = [e["rank"] for e in pend if e["session_dependence"] == "dependent"]
    indep_ranks = [e["rank"] for e in pend if e["session_dependence"] == "independent"]
    if dep_ranks and indep_ranks:
        assert max(indep_ranks) < min(dep_ranks), "independent classes must be front-loaded"
    pipe = [e for e in ordered if e["status"] == "pipeline"]
    if pipe:
        assert min(e["rank"] for e in pipe) > max(e["rank"] for e in pend), \
            "pipeline/capability stages run last"

    # --- build_ci_scope: the full artifact ---
    scope = build_ci_scope(surface_report=sd, changed_files=["src/routes/orders.js"],
                           base="v1.0.0", head="v1.1.0", generated="2026-01-01T00:00:00Z",
                           baseline_ref="acme-2026-10")
    assert scope["mode"] == "combined" and scope["explicit_operator_scope"] is True
    assert scope["base"] == "v1.0.0" and scope["head"] == "v1.1.0"
    assert scope["baseline_engagement_ref"] == "acme-2026-10"       # a named prior full-run baseline
    assert build_ci_scope(changed_files=["x.js"])["baseline_engagement_ref"] == ""  # absent when none given
    assert "endpoint:api" in scope["diff_scope_signals"]
    assert any(c["class"] == "api" for c in scope["implicated_classes"])
    assert all("reason" in c and c["reason"] for c in scope["out_of_scope_classes"])
    assert scope["changed_surface"]["new_subdomains"] == ["beta.acme.com"]
    assert scope["hunt_order"] and scope["hunt_order"][0]["rank"] == 1

    # --- ci_gate: exit-code contract ---
    def F(fid, asset, cwe="CWE-79", sev="high"):
        return {"id": fid, "asset": asset, "category": {"cwe": cwe}, "severity": sev, "title": f"t-{fid}",
                "confidence": "confirmed", "status": "verified", "evidence": [{"type": "log", "ref": "r"}],
                "reproduction": ["x"]}
    # a new finding fails the gate
    diff_new = scan_diff.build_report([], [F("RS-1", "https://app.acme.com/a?id=1")],
                                     generated="2026-01-01T00:00:00Z")
    g = ci_gate(diff_new)
    assert g["status"] == "fail" and g["exit_code"] == 1 and len(g["failing"]) == 1
    # min-severity raises the bar: a new LOW does not fail a High gate
    diff_low = scan_diff.build_report([], [F("RS-2", "https://app.acme.com/b?id=1", sev="low")])
    assert ci_gate(diff_low, min_severity="high")["exit_code"] == 0
    assert ci_gate(diff_low)["exit_code"] == 1          # ... but ANY new finding fails the default gate
    # only fixed findings -> pass
    diff_fixed = scan_diff.build_report([F("RS-3", "https://app.acme.com/c?id=1")], [])
    gf = ci_gate(diff_fixed)
    assert gf["status"] == "pass" and gf["exit_code"] == 0 and gf["counts"]["fixed"] == 1
    # a severity RAISE is a regression that fails
    base_f = [F("RS-4", "https://app.acme.com/d?id=1", sev="low")]
    curr_f = [F("RS-5", "https://app.acme.com/d?id=2", sev="critical")]
    diff_raise = scan_diff.build_report(base_f, curr_f)
    assert ci_gate(diff_raise, min_severity="high")["exit_code"] == 1

    # --- renders are well-formed ---
    md = render_markdown(scope, ci_gate(diff_new))
    assert "CI diff-scope" in md and "CI gate" in md
    assert "diff-scope" in summary_line(scope, ci_gate(diff_new))

    print("ci_scope selftest: OK")


# --------------------------------- CLI --------------------------------- #
def _resolve_surface_report(args):
    """Build the surface_diff report from (--baseline-engagement|--surface-baseline) vs (--engagement|
    --surface-current). A surface diff needs TWO points, so it is computed ONLY when a baseline is given --
    `--engagement` alone (no baseline) is not a surface delta. Returns the report dict, or None."""
    if not (args.surface_baseline or args.baseline_engagement):
        return None
    base = surface_diff._resolve_snapshot(args.surface_baseline, args.baseline_engagement, "baseline")
    cur = surface_diff._resolve_snapshot(args.surface_current, args.engagement, "current") \
        if (args.surface_current or args.engagement) else None
    if base is None and cur is None:
        return None
    return surface_diff.build_report(base or {}, cur or {},
                                     baseline_source=str(args.surface_baseline or args.baseline_engagement or ""),
                                     current_source=str(args.surface_current or args.engagement or ""))


def main(argv=None) -> int:
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:  # noqa: BLE001
        pass
    ap = argparse.ArgumentParser(
        description="CI diff-scoped mode: scope an engagement to the CHANGED attack surface + return a "
                    "CI-gating result (composes surface_diff + coverage routing + scan_diff + exports).")
    ap.add_argument("--engagement", help="engagement dir — reads its recon artifacts as the CURRENT surface")
    ap.add_argument("--surface-baseline", help="prior surface snapshot JSON (normalized snapshot or host_discovery.json)")
    ap.add_argument("--baseline-engagement", help="build the baseline surface snapshot from this engagement dir")
    ap.add_argument("--surface-current", help="current surface snapshot JSON (default: --engagement's recon)")
    ap.add_argument("--source-dir", help="an authorized source checkout to git-diff (base..head)")
    ap.add_argument("--base", help="git base ref for the source diff (e.g. a tag/sha/branch)")
    ap.add_argument("--head", default="HEAD", help="git head ref for the source diff (default: HEAD)")
    ap.add_argument("--changed-file", action="append", metavar="PATH",
                    help="explicit changed file (repeatable) — an alternative to --source-dir git-diff")
    ap.add_argument("--baseline-findings", help="prior findings_consolidated.json to gate THIS run against")
    ap.add_argument("--current-findings",
                    help="this run's findings_consolidated.json (default: <engagement>/report/findings_consolidated.json)")
    ap.add_argument("--min-severity", choices=["critical", "high", "medium", "low", "info"],
                    help="only FAIL the gate on a new/raised finding at or above this severity (default: any)")
    ap.add_argument("--out", help="write ci_scope.json here (default: <engagement>/runtime/ci_scope.json)")
    ap.add_argument("--emit-signals", help="write the diff-scope signal list here (coverage.py --plan --signals input)")
    ap.add_argument("--md", help="also write a Markdown summary here")
    ap.add_argument("--exports-dir", help="write SARIF/JUnit of the current findings here")
    ap.add_argument("--json", action="store_true", dest="as_json", help="print the ci_scope + gate as JSON")
    ap.add_argument("--dry-run", action="store_true",
                    help="compute + print the diff-scope (and the gate, if a baseline is given); write NO "
                         "files and always exit 0 (a CI preview)")
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args(argv)

    if args.selftest:
        selftest()
        return 0

    # 1) CHANGED surface
    surface_report = _resolve_surface_report(args)
    changed_files = list(args.changed_file or [])
    if args.source_dir and not changed_files:
        if not args.base:
            ap.error("--source-dir needs --base <ref> (the git base to diff head against)")
        changed_files = git_changed_files(args.source_dir, args.base, args.head)
    if surface_report is None and not changed_files:
        ap.error("no change input — pass surface inputs (--engagement/--baseline-engagement/--surface-*) "
                 "and/or a source diff (--source-dir --base, or --changed-file)")

    source_context = load_source_context(args.engagement) if args.engagement else None
    # The prior full-run the delta was computed against, named so an 'unchanged-surface' skip is justified
    # only against a named baseline (recorded into ci_scope.json → the coverage ledger's scope provenance).
    baseline_ref = (Path(args.baseline_engagement).name if args.baseline_engagement
                    else (args.surface_baseline or ""))
    scope = build_ci_scope(surface_report=surface_report, changed_files=changed_files,
                           source_context=source_context, base=args.base or "", head=args.head or "",
                           engagement=(Path(args.engagement).name if args.engagement else ""),
                           baseline_ref=baseline_ref)

    # 2) write the diff-scope artifacts (skipped on a dry-run preview)
    out_path = Path(args.out) if args.out else (
        Path(args.engagement) / "runtime" / "ci_scope.json" if args.engagement else None)
    if out_path and not args.dry_run:
        atomic_write(out_path, json.dumps(scope, indent=2) + "\n")
    sig_path = Path(args.emit_signals) if args.emit_signals else (
        Path(args.engagement) / "runtime" / "diff_scope_signals.json" if args.engagement else None)
    if sig_path and not args.dry_run:
        atomic_write(sig_path, json.dumps(scope_signals_doc(scope["diff_scope_signals"]), indent=2) + "\n")

    # 3) the CI gate (optional — only when a baseline findings set is given)
    gate = None
    if args.baseline_findings:
        cur_findings_path = Path(args.current_findings) if args.current_findings else (
            Path(args.engagement) / "report" / "findings_consolidated.json" if args.engagement else None)
        base_data = _read_json(args.baseline_findings)
        cur_data = _read_json(cur_findings_path) if cur_findings_path else []
        if base_data is None:
            print(f"[!] unreadable baseline findings: {args.baseline_findings}")
            return 2
        findings_diff = scan_diff.build_report(base_data, cur_data if cur_data is not None else [],
                                               baseline_source=str(args.baseline_findings),
                                               current_source=str(cur_findings_path or ""))
        gate = ci_gate(findings_diff, min_severity=args.min_severity)
        # the existing machine-readable exports (SARIF/JUnit) of the current findings (skipped on dry-run)
        if (args.exports_dir or args.engagement) and not args.dry_run:
            try:
                export_formats = _load_sibling("export_formats", "export_formats.py")
                out_dir = Path(args.exports_dir) if args.exports_dir else (
                    Path(args.engagement) / "report" / "exports")
                export_formats.write_exports(cur_data if cur_data is not None else [], out_dir,
                                             scan_diff=findings_diff)
            except Exception as e:  # noqa: BLE001 — exports are best-effort; never flip the gate
                print(f"[!] exports skipped: {e}")

    if args.md and not args.dry_run:
        atomic_write(Path(args.md), render_markdown(scope, gate))

    if args.as_json:
        print(json.dumps({"ci_scope": scope, "gate": gate}, indent=2))
    else:
        tag = "# [dry-run] " if args.dry_run else "# "
        print(tag + summary_line(scope, gate))
        if out_path and not args.dry_run:
            print(f"  ci_scope -> {out_path}")
        if sig_path and not args.dry_run:
            print(f"  signals  -> {sig_path}  (feed: coverage.py --plan --signals <file>)")
        if gate is not None:
            print(f"  gate: {gate['status'].upper()} — {gate['reason']}")
            for f in gate["failing"]:
                print(f"    - [{f['severity']}] {f['id']} {f['title']} ({f['why']})")

    # A dry-run is a PREVIEW: it computes + prints but never fails the pipeline.
    if args.dry_run:
        return 0
    return gate["exit_code"] if gate is not None else 0


if __name__ == "__main__":
    sys.exit(main())
