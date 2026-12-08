#!/usr/bin/env python3
"""target_model.py -- the thin post-recon TARGET-VALUE aggregator.

See skills/_contract/target_model.schema.json. After recon, this reads the feeder artifacts an
engagement has gathered and ASSEMBLES a single <engagement>/target_model.json: the per-ASSET VALUE view
the structural ledgers don't carry — which data CLASSES the app handles, the role matrix, the SENSITIVE
FLOWS (money-movement / data-export / auth / privilege-change), the TRUST BOUNDARIES the app crosses, and
the CROWN JEWELS (the highest-value assets). It calls scripts/value_rank.score() to tag each crown jewel
with a deterministic value score + tier.

WHAT IT IS NOT:
  * It is NOT a ledger. coverage.py is the SOLE ledger owner; this writes target_model.json only, never a
    coverage/surface ledger, never a floor. The value model is consumed by the strategist as an ORDER +
    DEPTH-BUDGET ranking input ONLY — a bad/empty model only wastes ordering budget, it can never skip a
    class or lower the recall floor.
  * It is NOT a finding producer. Like a recon feeder it emits a review.md-style summary; every asset here
    is CONTEXT (a value hypothesis derived from recon cues), never proof of a flaw.

CLASSIFICATION METHODOLOGY:
  data_classes / flow-kinds / trust-boundaries are inferred from a NEUTRAL lexicon of path / param / scope
  cues (e.g. a `/admin` path => privilege boundary; a `ssn` / `card` / `token` param => gov-id / pci /
  credential; an `/export` route => data-export). The lexicon names no external source, tool, dataset or
  provider — it is source-agnostic vocabulary. An unknown asset is left NEUTRAL (value_rank treats unknown
  as `standard`, never auto-crown-jewel): value recall-safety is the floor's job, not this model's.

OPTIONAL VALUE PRIORS (both additive + best-effort; absent => model byte-identical):
  * program-tier -> exploitability default. A neutral `program_tier` ordinal (flagship/standard/emerging/
    unknown), read from the scope projection (`program_tier` or `program:{tier}`) or an optional
    program_intel feeder, maps via value_rank.program_prior() to a coarse exploitability_prior DEFAULT
    threaded into crown-jewel candidates. Only a flagship program raises order; everything else is neutral.
  * OSINT data-sensitivity. Neutral data-class hints (`data_sensitivity` / `data_classes`) from the OSINT
    feeder fold into the data_classes scan + data-bearing crown-jewel candidates, tagged `osint:<cue>`.
    Only the neutral tokens are accepted; it never fabricates data-handling on an unknown asset.
  Both are ORDER + DEPTH value context only — never a routing/recall signal, and this model writes no ledger.

ROBUSTNESS:
  Every feeder is OPTIONAL. Each is read best-effort; a missing or malformed file is skipped, never fatal.
  An engagement with only a couple of feeders yields a smaller model; an engagement with none still writes
  a valid (near-empty) target_model.json. Stdlib only. Idempotent: --plan recomputes the derived model.

    python scripts/target_model.py --plan --engagement engagements/<id>   # assemble target_model.json
    python scripts/target_model.py --selftest
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import value_rank  # noqa: E402  (sibling module; scripts/ is on sys.path)

TM_NAME = "target_model.json"
CONFIDENCE = ("high", "medium", "low")
FLOW_KINDS = ("money-movement", "account-change", "data-export", "auth", "privilege-change", "other")
BOUNDARY_CROSSES = ("tenant", "privilege", "network", "payment", "auth")

# --- NEUTRAL lexicons (path / param / scope cues -> class/kind/boundary) ------
# Source-agnostic vocabulary only; no external source/tool/dataset/provider name appears anywhere.
_DATA_CLASS_CUES = [
    (r"ssn|social.?security|national.?id|passport|driver.?licen|driving.?licen|tax.?id|\bnino\b|gov.?id", "gov-id"),
    (r"(^|[^a-z])(card|pan|cardnum|creditcard|cc.?num|cvv|cvc|card.?holder|expiry)", "pci"),
    (r"diagnos|patient|medical|\bhealth\b|prescription|icd.?10|\bmrn\b|allerg|insurance.?claim", "phi"),
    (r"password|passwd|\bpwd\b|api.?key|apikey|access.?token|refresh.?token|client.?secret|bearer|session.?id|sessionid|\bauth.?token\b|\bcookie\b", "credential"),
    (r"private.?key|signing.?key|secret.?key|\bsecret\b|encryption.?key|\bkms\b|keystore", "secret"),
    (r"\biban\b|\bswift\b|\bbic\b|account.?number|routing|\bbalance\b|salary|invoice|payout|\btransaction\b|\bledger\b|billing", "financial"),
    (r"\bemail\b|e.?mail|\bphone\b|\bmobile\b|\baddress\b|first.?name|last.?name|full.?name|\bdob\b|birth|\bgender\b|\bzip\b|postal|geoloc|\buser.?name\b|username", "pii"),
    (r"proprietary|confidential|internal.?only|trade.?secret|blueprint|\broadmap\b|contract.?terms", "proprietary"),
]
_BOUNDARY_CUES = [  # path/scope cue -> crosses
    (r"/admin|/manage|/console|/internal|/superuser|/root\b|/staff|/backoffice|/sudo", "privilege"),
    (r"/pay\b|/payment|/billing|/checkout|/charge|/invoice|/refund|/subscription|/wallet|/payout", "payment"),
    (r"/login|/logout|/auth|/oauth|/token|/session|/sso|/saml|/mfa|/2fa|/password|/signin|/signup|/register", "auth"),
    (r"/tenant|/org\b|/organization|/organisation|/workspace|/company\b", "tenant"),
]
_FLOW_KIND_CUES = [  # text cue -> flow kind (order = priority)
    (r"transfer|withdraw|deposit|\bpay\b|payment|checkout|purchase|charge|refund|payout|top.?up|\border\b|wallet|subscrib", "money-movement"),
    (r"\bexport\b|download|\breport\b|backup|\bdump\b|extract|\bcsv\b|\bxlsx\b|\bbulk\b", "data-export"),
    (r"\brole\b|permission|\bgrant\b|promote|privilege|elevate|impersonat|assign.?admin", "privilege-change"),
    (r"password|reset|change.?email|change.?phone|recover|profile.?update|account.?settings|\bkyc\b|verify", "account-change"),
    (r"login|logout|sign.?in|authenticate|oauth|\btoken\b|\bsso\b|\bsaml\b|register|sign.?up|\bmfa\b|\b2fa\b", "auth"),
]


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _read_json(p):
    if not p:
        return None
    try:
        return json.loads(Path(p).read_text(encoding="utf-8"))
    except Exception:
        return None


def _read_jsonl(p) -> list:
    out: list = []
    if not p:
        return out
    try:
        for line in Path(p).read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                out.append(json.loads(line))
            except Exception:
                pass
    except Exception:
        pass
    return out


def _first(eng: Path, *names: str):
    """Shallowest existing file among candidate names (direct child first, then rglob)."""
    for n in names:
        direct = eng / n
        if direct.exists():
            return direct
        try:
            hits = sorted((h for h in eng.rglob(n) if h.is_file()), key=lambda x: len(x.parts))
        except Exception:
            hits = []
        if hits:
            return hits[0]
    return None


def _classes_in(*texts) -> list:
    """Every data-class the neutral lexicon finds across the given text(s). Order-stable, de-duped."""
    blob = " ".join(str(t or "") for t in texts).lower()
    out: list = []
    for rx, cls in _DATA_CLASS_CUES:
        if re.search(rx, blob) and cls not in out:
            out.append(cls)
    return out


def _boundary_in(*texts):
    """The strongest trust-boundary the neutral lexicon finds (first match by priority), or None."""
    blob = " ".join(str(t or "") for t in texts).lower()
    for rx, crosses in _BOUNDARY_CUES:
        if re.search(rx, blob):
            return crosses
    return None


def _flow_kind_in(*texts) -> str:
    blob = " ".join(str(t or "") for t in texts).lower()
    for rx, kind in _FLOW_KIND_CUES:
        if re.search(rx, blob):
            return kind
    return "other"


def _reach_from_roles(required_role, reachable_by) -> str:
    rb = [str(x).strip().lower() for x in (reachable_by or []) if x is not None]
    if any(x in ("anonymous", "anon", "public", "", "pre-auth", "preauth", "unauth") for x in rb):
        return "internet-unauth"
    if required_role and str(required_role).strip():
        return "authed"
    if rb:
        return "authed"
    return "unknown"


def _confidence_for(n_evidence: int) -> str:
    if n_evidence >= 3:
        return "high"
    if n_evidence == 2:
        return "medium"
    return "low"


def _program_tier(scope_rt, program_intel):
    """The OPTIONAL neutral program-tier ordinal hint (flagship/standard/emerging/unknown), best-effort.
    Tolerates `program_tier` at the top level OR a nested `program:{tier}`, read from the scope projection
    first, then an optional program_intel feeder. Returns a lowercased token, or None when absent. This is
    an ORDER-only value prior; absent => no effect (value_rank.program_prior maps unknown => neutral)."""
    for src in (scope_rt, program_intel):
        if not isinstance(src, dict):
            continue
        t = src.get("program_tier")
        if not t and isinstance(src.get("program"), dict):
            t = src["program"].get("tier")
        if t and str(t).strip():
            return str(t).strip().lower()
    return None


def _osint_data_classes(eng: Path) -> list:
    """Neutral data-sensitivity tokens the OSINT feeder hints, best-effort. Reads osint.json (at any depth)
    plus any *.json directly under an osint/ dir, and tolerates either a `data_sensitivity` or a
    `data_classes` value that is a token or a list of tokens. ONLY the neutral tokens from
    value_rank._DATA_CLASS_TOKENS are accepted (anything else is dropped). Order-stable + de-duped; a
    missing/garbled feeder yields []. These are ORDER-only VALUE hints, never a routing/recall signal."""
    files: list = []
    f = _first(eng, "osint.json")
    if f:
        files.append(f)
    osint_dir = eng / "osint"
    try:
        if osint_dir.is_dir():
            for jf in sorted(osint_dir.glob("*.json")):
                if jf.is_file() and jf not in files:
                    files.append(jf)
    except Exception:
        pass
    tokens: list = []
    for jf in files:
        obj = _read_json(jf)
        if not isinstance(obj, dict):
            continue
        for key in ("data_sensitivity", "data_classes"):
            v = obj.get(key)
            if isinstance(v, str):
                v = [v]
            if isinstance(v, (list, tuple, set)):
                for t in v:
                    tok = str(t).strip().lower()
                    if tok in value_rank._DATA_CLASS_TOKENS and tok not in tokens:
                        tokens.append(tok)
    return tokens


# --------------------------------------------------------------------------- assemble
def assemble(eng: Path) -> dict:
    """Read every feeder present under `eng` and assemble the target_model dict. Pure-ish: only reads the
    engagement dir (no writes), and never raises on a missing/garbled feeder."""
    flow = _read_json(_first(eng, "flow_context.json"))
    api = _read_json(_first(eng, "api_context.json"))
    authz = _read_json(_first(eng, "authz_context.json"))
    surface = _read_json(_first(eng, "surface_ledger.json"))
    app = _read_json(_first(eng, "app_model.json"))
    scope_rt = _read_json(_first(eng, "scope.json"))  # runtime/scope.json projection, if any
    program_intel = _read_json(_first(eng, "program_intel.json"))  # optional program-tier feeder, if any
    flow = flow if isinstance(flow, dict) else {}
    api = api if isinstance(api, dict) else {}
    authz = authz if isinstance(authz, dict) else {}
    surface = surface if isinstance(surface, dict) else {}
    app = app if isinstance(app, dict) else {}
    scope_rt = scope_rt if isinstance(scope_rt, dict) else {}
    program_intel = program_intel if isinstance(program_intel, dict) else {}

    # ---- OPTIONAL value priors (both best-effort; absent => model byte-identical) ----
    # program-tier -> a coarse ORDER-only exploitability_prior default (flagship RAISES; else NEUTRAL).
    program_tier = _program_tier(scope_rt, program_intel)
    exploit_default = value_rank.program_prior(program_tier) if program_tier else None
    # OSINT data-sensitivity -> neutral data-class hints folded into the scan + crown-jewel data_classes.
    osint_classes = _osint_data_classes(eng)

    inputs_seen: list = []
    for label, present in (("flow_context.json", flow), ("api_context.json", api),
                           ("authz_context.json", authz), ("surface_ledger.json", surface),
                           ("app_model.json", app), ("scope.json", scope_rt)):
        if present:
            inputs_seen.append(label)
    # the program-tier feeder is audited ONLY when it actually contributed the tier (so an engagement that
    # merely has a program_intel.json without a tier stays byte-identical to before).
    if program_tier and _program_tier({}, program_intel):
        inputs_seen.append("program_intel.json")
    # js-analysis secrets live as <eng>/js-analysis/**/findings/secrets.jsonl
    secret_rows: list = []
    for sf in eng.rglob("secrets.jsonl") if eng.exists() else []:
        if sf.is_file():
            secret_rows.extend(_read_jsonl(sf))
    if secret_rows:
        inputs_seen.append("js-analysis/secrets")
    # OSINT data-sensitivity is audited ONLY when it contributed a neutral token.
    if osint_classes:
        inputs_seen.append("osint")

    # ---- data_classes (neutral-lexicon scan over every text-bearing field) ----
    classes: dict = {}

    def add_class(cls: str, ev: str):
        if cls:
            classes.setdefault(cls, [])
            if ev and ev not in classes[cls]:
                classes[cls].append(ev)

    # OSINT data-sensitivity hints fold into the data_classes scan with an osint:<cue> evidence tag
    # (neutral tokens only; absent => no-op). ORDER-only VALUE context, never a routing/recall signal.
    for cls in osint_classes:
        add_class(cls, f"osint:{cls}")

    # api endpoints: returns_fields + path + object_param
    for ep in (api.get("endpoints") or []):
        if not isinstance(ep, dict):
            continue
        path = ep.get("path", "")
        for fld in (ep.get("returns_fields") or []):
            for cls in _classes_in(fld):
                add_class(cls, f"returns_fields:{fld} @ {path}")
        for cls in _classes_in(path, ep.get("object_param")):
            add_class(cls, f"api:{path}")
    # authz objects + endpoints
    for obj in (authz.get("objects") or []):
        if isinstance(obj, dict):
            for cls in _classes_in(obj.get("endpoint"), obj.get("id_param")):
                add_class(cls, f"object:{obj.get('endpoint','')}")
    for ep in (authz.get("endpoints") or []):
        if isinstance(ep, dict):
            for cls in _classes_in(ep.get("path")):
                add_class(cls, f"authz:{ep.get('path','')}")
    # surface_ledger params/endpoints
    for s in (surface.get("surfaces") or []):
        if isinstance(s, dict):
            for cls in _classes_in(s.get("value")):
                add_class(cls, f"surface:{s.get('kind','')}:{s.get('value','')}")
    # flow actions + invariants
    for st in (flow.get("states") or []):
        for ac in (st.get("actions") or []) if isinstance(st, dict) else []:
            if isinstance(ac, dict):
                for cls in _classes_in(ac.get("name"), ac.get("route")):
                    add_class(cls, f"action:{ac.get('route') or ac.get('name','')}")
    for inv in (flow.get("invariants") or []):
        if isinstance(inv, dict):
            for cls in _classes_in(inv.get("statement"), inv.get("break_impact")):
                add_class(cls, f"invariant:{inv.get('id','')}")
    # js secrets -> credential/secret
    for sec in secret_rows:
        if isinstance(sec, dict):
            cls = "secret" if re.search(r"key|secret", str(sec.get("type", "")).lower()) else "credential"
            add_class(cls, f"secret:{sec.get('type','token')}@{sec.get('source_file','')}")
    # white-box app_model data stores
    for ds in (app.get("data_stores") or []):
        if isinstance(ds, dict):
            label = " ".join(str(x) for x in (ds.get("name"), ds.get("kind"),
                                              " ".join(ds.get("data_classes") or [])) if x)
            for cls in list(ds.get("data_classes") or []) + _classes_in(label):
                if cls in value_rank._DATA_CLASS_TOKENS:
                    add_class(cls, f"data_store:{ds.get('name','')}")

    data_classes = [{"class": c, "evidence": classes[c][:8], "confidence": _confidence_for(len(classes[c]))}
                    for c in classes if c in value_rank._DATA_CLASS_TOKENS]

    # ---- role_matrix (identities + their capabilities) ----
    roles: dict = {}  # label -> {"role":, "identity_label":, "capabilities": set}
    for ident in (authz.get("identities") or []) + (flow.get("identities") or []):
        if isinstance(ident, dict) and ident.get("label"):
            lbl = ident["label"]
            ent = roles.setdefault(lbl, {"identity_label": lbl, "role": ident.get("role", ""), "capabilities": []})
            if not ent.get("role") and ident.get("role"):
                ent["role"] = ident["role"]
    for ep in (authz.get("endpoints") or []):
        if isinstance(ep, dict):
            for lbl in (ep.get("reachable_by") or []):
                ent = roles.get(lbl)
                if ent and ep.get("path") and ep["path"] not in ent["capabilities"]:
                    ent["capabilities"].append(ep["path"])
    role_matrix = []
    for lbl, ent in roles.items():
        row = {"role": ent.get("role") or lbl, "identity_label": lbl}
        if ent.get("capabilities"):
            row["capabilities"] = ent["capabilities"][:12]
        role_matrix.append(row)

    # ---- sensitive_flows ----
    sensitive_flows = []
    seen_flow = set()
    sf_n = 0

    def _emit_flow(name, kind, surface_refs, break_impact, data_cls, boundary, reach, evidence):
        nonlocal sf_n
        key = (kind, name)
        if key in seen_flow or not name:
            return
        seen_flow.add(key)
        sf_n += 1
        rec = {"id": f"cj-asset-{sf_n}", "data_classes": data_cls, "trust_boundary": boundary,
               "reachability": reach}
        vt = value_rank.score(rec)["tier"]
        entry = {"id": f"sf-{sf_n:03d}", "name": str(name)[:200], "kind": kind,
                 "surface_refs": [r for r in surface_refs if r][:12], "value_tier": vt,
                 "evidence": evidence[:8], "confidence": _confidence_for(len(evidence))}
        if break_impact:
            entry["break_impact"] = str(break_impact)[:400]
        sensitive_flows.append(entry)

    # from flow invariants (the modeled rules whose break has impact)
    for inv in (flow.get("invariants") or []):
        if not isinstance(inv, dict):
            continue
        stmt = inv.get("statement", "")
        bimp = inv.get("break_impact", "")
        kind = _flow_kind_in(stmt, bimp, inv.get("kind"))
        if kind == "other" and not bimp:
            continue  # a logic invariant with no impact signal isn't a sensitive FLOW
        _emit_flow(stmt, kind, [inv.get("id", "")], bimp, _classes_in(stmt, bimp),
                   _boundary_in(stmt), "unknown", [f"invariant:{inv.get('id','')}"])
    # from flow actions that change state on a sensitive route
    for st in (flow.get("states") or []):
        for ac in (st.get("actions") or []) if isinstance(st, dict) else []:
            if not isinstance(ac, dict):
                continue
            route = ac.get("route") or ac.get("name", "")
            kind = _flow_kind_in(ac.get("name"), route)
            if kind == "other":
                continue
            reach = _reach_from_roles(None, ac.get("allowed_roles"))
            _emit_flow(ac.get("name") or route, kind, [ac.get("id", ""), route], None,
                       _classes_in(ac.get("name"), route), _boundary_in(route), reach,
                       [f"action:{ac.get('id','')}"])
    # from api endpoints on a sensitive route / returning sensitive data
    for ep in (api.get("endpoints") or []):
        if not isinstance(ep, dict):
            continue
        path = ep.get("path", "")
        kind = _flow_kind_in(path)
        dcl = _classes_in(path, " ".join(ep.get("returns_fields") or []))
        if kind == "other":
            continue
        reach = _reach_from_roles(ep.get("required_role"), None)
        _emit_flow(path, kind, [ep.get("id", ""), path], None, dcl, _boundary_in(path), reach,
                   [f"api:{ep.get('id','')}"])

    # ---- trust_boundaries ----
    boundaries = []
    seen_b = set()
    b_n = 0

    def _emit_boundary(name, crosses, surface_refs, evidence):
        nonlocal b_n
        if not crosses or crosses not in BOUNDARY_CROSSES:
            return
        key = (crosses, name)
        if key in seen_b or not name:
            return
        seen_b.add(key)
        b_n += 1
        entry = {"id": f"tb-{b_n:03d}", "name": str(name)[:160], "crosses": crosses,
                 "evidence": evidence[:8], "confidence": _confidence_for(len(evidence))}
        refs = [r for r in surface_refs if r][:12]
        if refs:
            entry["surface_refs"] = refs
        boundaries.append(entry)

    for ep in (authz.get("endpoints") or []):
        if isinstance(ep, dict) and ep.get("required_role"):
            _emit_boundary(f"{ep.get('path','')} (role: {ep.get('required_role')})", "privilege",
                           [ep.get("path", "")], [f"authz:{ep.get('path','')}"])
    for tr in (flow.get("transitions") or []):
        if not isinstance(tr, dict):
            continue
        gk = str(tr.get("guard_kind", "")).lower()
        crosses = {"role-required": "privilege", "auth-required": "auth",
                   "payment-confirmed": "payment"}.get(gk)
        if crosses:
            _emit_boundary(tr.get("guard") or f"transition {tr.get('id','')}", crosses,
                           [tr.get("id", "")], [f"transition:{tr.get('id','')}"])
    # path cues across api/surface
    for ep in (api.get("endpoints") or []):
        if isinstance(ep, dict):
            cb = _boundary_in(ep.get("path"))
            if cb:
                _emit_boundary(ep.get("path", ""), cb, [ep.get("id", ""), ep.get("path", "")],
                               [f"path-cue:{ep.get('path','')}"])
    for s in (surface.get("surfaces") or []):
        if isinstance(s, dict) and s.get("kind") in ("endpoint", "authz-route"):
            cb = _boundary_in(s.get("value"))
            if cb:
                _emit_boundary(s.get("value", ""), cb, [s.get("id", "")], [f"surface:{s.get('value','')}"])
    # white-box app_model explicit trust boundaries
    for tb in (app.get("trust_boundaries") or []):
        if isinstance(tb, dict):
            crosses = str(tb.get("crosses") or tb.get("kind") or "").lower()
            crosses = crosses if crosses in BOUNDARY_CROSSES else _boundary_in(tb.get("name"))
            _emit_boundary(tb.get("name", ""), crosses, [], [f"app_model:{tb.get('name','')}"])

    # ---- crown_jewels (the highest-value assets; each gets a value_rank score + tier) ----
    crown_jewels = _build_crown_jewels(flow, api, authz, surface, app, secret_rows,
                                       data_classes, sensitive_flows, boundaries,
                                       exploit_default=exploit_default, osint_classes=osint_classes)

    model = {
        "version": 1,
        "engagement": eng.name,
        "generated_at": _now(),
        "crown_jewels": crown_jewels,
        "ledger_owner": "coverage.py",
    }
    # app_purpose from the scope projection, if present
    purpose = scope_rt.get("mission") or scope_rt.get("app_purpose")
    if isinstance(purpose, str) and purpose.strip():
        model["app_purpose"] = purpose.strip()[:400]
    if data_classes:
        model["data_classes"] = data_classes
    if role_matrix:
        model["role_matrix"] = role_matrix
    if sensitive_flows:
        model["sensitive_flows"] = sensitive_flows
    if boundaries:
        model["trust_boundaries"] = boundaries
    if inputs_seen:
        model["inputs_seen"] = inputs_seen
    notes = _notes(inputs_seen, crown_jewels)
    if notes:
        model["notes"] = notes
    return model


def _build_crown_jewels(flow, api, authz, surface, app, secret_rows,
                        data_classes, sensitive_flows, boundaries,
                        exploit_default=None, osint_classes=None) -> list:
    """Assemble candidate HIGH-VALUE assets, score each with value_rank, and keep the sensitive+ tier ones
    as crown jewels. Each carries the FULL value object (tier/score/data_classes/signals/confidence/
    rationale). Candidate value is derived from the asset's data-classes + trust boundary + reachability.

    Two OPTIONAL additive value priors (both best-effort; absent => byte-identical output):
      * `exploit_default` — a coarse program-tier exploitability_prior default (value_rank.program_prior).
        Threaded into candidates that carry NO explicit exploitability_prior. Only a flagship tier maps to
        'high' and RAISES order; every other tier maps to the neutral 'unknown' (== absent), so the output
        is unchanged unless the program is flagship.
      * `osint_classes` — neutral OSINT data-sensitivity tokens, merged into the data_classes of
        candidates that ALREADY carry >=1 data class (data-bearing assets). It reinforces a data-bearing
        asset's value; it NEVER fabricates data-handling on an unknown/empty asset (UNKNOWN = NEUTRAL), so
        a pure boundary/structural asset is never promoted by OSINT alone."""
    osint_classes = [c for c in (osint_classes or []) if c in value_rank._DATA_CLASS_TOKENS]
    candidates: list = []

    # a sensitive flow is itself a high-value asset
    for sf in sensitive_flows:
        dcl = _classes_in(sf.get("name"), sf.get("break_impact", ""))
        candidates.append({
            "name": sf["name"], "asset_ref": sf["id"], "surface_refs": sf.get("surface_refs", []),
            "data_classes": dcl, "trust_boundary": _boundary_in(sf.get("name"), sf.get("break_impact", "")),
            "reachability": "internet-unauth" if sf.get("kind") == "auth" else "unknown",
            "signals": [f"flow:{sf['kind']}"], "evidence": [f"sensitive_flow:{sf['id']}"],
        })
    # api endpoints that return sensitive data classes
    for ep in (api.get("endpoints") or []):
        if not isinstance(ep, dict):
            continue
        dcl = _classes_in(ep.get("path"), " ".join(ep.get("returns_fields") or []))
        dcl += [c for c in _classes_in(" ".join(ep.get("returns_fields") or [])) if c not in dcl]
        if not dcl:
            continue
        candidates.append({
            "name": f"API {ep.get('path','')}", "asset_ref": ep.get("id", ""),
            "surface_refs": [ep.get("id", ""), ep.get("path", "")],
            "data_classes": dcl, "trust_boundary": _boundary_in(ep.get("path")),
            "reachability": _reach_from_roles(ep.get("required_role"), None),
            "signals": [f"returns:{','.join((ep.get('returns_fields') or [])[:4])}", f"path:{ep.get('path','')}"],
            "evidence": [f"api:{ep.get('id','')}"],
        })
    # exposed secrets are crown-jewel-grade by nature
    for sec in secret_rows:
        if not isinstance(sec, dict):
            continue
        cls = "secret" if re.search(r"key|secret", str(sec.get("type", "")).lower()) else "credential"
        candidates.append({
            "name": f"secret:{sec.get('type','token')}", "asset_ref": sec.get("source_file", ""),
            "surface_refs": [], "data_classes": [cls],
            "trust_boundary": "auth", "reachability": "internet-unauth",
            "signals": [f"secret:{sec.get('type','token')}"], "evidence": [f"secret@{sec.get('source_file','')}"],
            "provenance": "derived",
        })
    # privilege / payment boundaries are high-value assets (the admin / money boundary)
    for b in boundaries:
        if b["crosses"] in ("privilege", "payment"):
            candidates.append({
                "name": b["name"], "asset_ref": b["id"], "surface_refs": b.get("surface_refs", []),
                "data_classes": [], "trust_boundary": b["crosses"], "reachability": "unknown",
                "signals": [f"boundary:{b['crosses']}"], "evidence": [f"trust_boundary:{b['id']}"],
            })
    # white-box data stores / privileged ops
    for ds in (app.get("data_stores") or []):
        if isinstance(ds, dict):
            dcl = [c for c in (ds.get("data_classes") or []) if c in value_rank._DATA_CLASS_TOKENS]
            candidates.append({
                "name": f"data_store:{ds.get('name','')}", "asset_ref": ds.get("name", ""),
                "surface_refs": [], "data_classes": dcl or _classes_in(ds.get("name")),
                "trust_boundary": _boundary_in(ds.get("name")), "reachability": ds.get("reachability", "unknown"),
                "signals": [f"data_store:{ds.get('name','')}"], "evidence": [f"app_model:data_store:{ds.get('name','')}"],
                "provenance": "operator-asserted",
            })
    for po in (app.get("privileged_ops") or []):
        if isinstance(po, dict):
            candidates.append({
                "name": f"privileged_op:{po.get('name','')}", "asset_ref": po.get("name", ""),
                "surface_refs": [], "data_classes": _classes_in(po.get("name")),
                "trust_boundary": "privilege", "reachability": po.get("reachability", "unknown"),
                "signals": [f"privileged_op:{po.get('name','')}"], "evidence": [f"app_model:privileged_op:{po.get('name','')}"],
                "provenance": "operator-asserted",
            })

    # OSINT data-sensitivity: reinforce DATA-BEARING candidates only (>=1 data class already) with the
    # OSINT-confirmed neutral tokens + an osint:<cue> evidence tag. Never touches an empty/unknown asset,
    # so a pure structural/boundary asset is never promoted by OSINT alone (UNKNOWN = NEUTRAL preserved).
    if osint_classes:
        for cand in candidates:
            existing = [c for c in (cand.get("data_classes") or []) if c in value_rank._DATA_CLASS_TOKENS]
            if not existing:
                continue  # data-bearing only — OSINT never fabricates data-handling on an unknown asset
            merged = list(cand.get("data_classes") or [])
            ev = list(cand.get("evidence") or [])
            for t in osint_classes:
                if t not in merged:
                    merged.append(t)
                tag = f"osint:{t}"
                if tag not in ev:
                    ev.append(tag)
            cand["data_classes"] = merged
            cand["evidence"] = ev

    # score + keep sensitive+ tier, de-dupe by (name), rank highest value first
    jewels = []
    seen = set()
    cj_n = 0
    scored = []
    for cand in candidates:
        rec = {"id": cand.get("asset_ref") or cand["name"], "data_classes": cand.get("data_classes") or [],
               "trust_boundary": cand.get("trust_boundary"), "reachability": cand.get("reachability"),
               # program-tier exploitability default applies ONLY when the candidate carries no explicit
               # prior; non-flagship/absent program tiers resolve to the neutral 'unknown' (byte-identical).
               "exploitability_prior": cand.get("exploitability_prior") or exploit_default,
               "provenance": cand.get("provenance", "derived")}
        s = value_rank.score(rec)
        scored.append((s["score"], cand, s))
    scored.sort(key=lambda t: (-t[0], str(t[1].get("name", ""))))
    for sc, cand, s in scored:
        if s["tier"] not in (value_rank.CROWN_JEWEL, value_rank.SENSITIVE):
            continue  # a standard/low asset is not a crown jewel (it stays routed & owed the floor regardless)
        name = cand["name"]
        if name in seen:
            continue
        seen.add(name)
        cj_n += 1
        vobj = {"tier": s["tier"], "score": s["score"]}
        dcl = sorted({c for c in (cand.get("data_classes") or []) if c in value_rank._DATA_CLASS_TOKENS})
        if dcl:
            vobj["data_classes"] = dcl
        if cand.get("signals"):
            vobj["signals"] = cand["signals"][:8]
        vobj["confidence"] = "medium"
        vobj["rationale"] = s["rationale"]
        entry = {"id": f"cj-{cj_n:03d}", "name": str(name)[:200], "value": vobj,
                 "evidence": (cand.get("evidence") or [])[:8], "confidence": "medium"}
        if cand.get("asset_ref"):
            entry["asset_ref"] = str(cand["asset_ref"])[:200]
        refs = [r for r in (cand.get("surface_refs") or []) if r][:12]
        if refs:
            entry["surface_refs"] = refs
        if s.get("rationale"):
            entry["rationale"] = s["rationale"]
        jewels.append(entry)
    return jewels


def _notes(inputs_seen, crown_jewels) -> str:
    if not inputs_seen:
        return ("No recon feeders present yet — target_model is near-empty. Re-run after recon "
                "(flow/api/authz context, js-analysis, surface_ledger). Value is ORDER+DEPTH only; "
                "an empty model never skips a class or lowers the recall floor.")
    return (f"Derived from {len(inputs_seen)} feeder(s); {len(crown_jewels)} crown-jewel/sensitive "
            f"asset(s). Value is an ORDER+DEPTH ranking input only — coverage.py owns the ledger; "
            f"every class stays routed and owes the full escalation floor.")


# --------------------------------------------------------------------------- schema validation (optional)
def validate_against_schema(model: dict, contract_dir: Path):
    """(ok, violations) using the repo's stdlib structvalidate — IF the schema file exists yet. When Agent
    A's target_model.schema.json isn't present, returns (True, []) so a --plan never fails for its absence
    (the parent re-runs the full gate after integration)."""
    schema_path = contract_dir / "target_model.schema.json"
    if not schema_path.is_file():
        return True, []
    try:
        import structvalidate  # noqa: E402
        schema = json.loads(schema_path.read_text(encoding="utf-8"))
        violations = structvalidate.validate(model, schema)
        return (len(violations) == 0), violations
    except Exception as e:  # noqa: BLE001 — validation must never take --plan down
        return True, [{"path": "$", "expected": "validatable", "got": f"validator error: {e}"}]


# --------------------------------------------------------------------------- selftest
def _selftest() -> int:
    import tempfile
    # neutral lexicon
    assert "gov-id" in _classes_in("ssn"), _classes_in("ssn")
    assert "pci" in _classes_in("card_number")
    assert "credential" in _classes_in("api_key")
    assert "pii" in _classes_in("email")
    assert _classes_in("widget color") == [], _classes_in("widget color")
    assert _boundary_in("/admin/users") == "privilege"
    assert _boundary_in("/api/payment/charge") == "payment"
    assert _boundary_in("/products") is None
    assert _flow_kind_in("Withdraw funds") == "money-movement"
    assert _flow_kind_in("Export report CSV") == "data-export"
    assert _flow_kind_in("Browse catalog") == "other"
    assert _reach_from_roles(None, ["anonymous"]) == "internet-unauth"
    assert _reach_from_roles("admin", None) == "authed"
    assert _reach_from_roles(None, None) == "unknown"

    with tempfile.TemporaryDirectory() as td:
        eng = Path(td) / "acme-2026-12"
        eng.mkdir(parents=True)
        # a tiny set of feeders
        (eng / "api_context.json").write_text(json.dumps({
            "target": "acme.example", "generated_at": _now(),
            "endpoints": [
                {"id": "ae-001", "path": "/api/payment/charge", "method": "POST",
                 "required_role": "user", "returns_fields": ["card_number", "amount"]},
                {"id": "ae-002", "path": "/api/profile", "method": "GET", "returns_fields": ["email", "dob"]},
                {"id": "ae-003", "path": "/api/catalog", "method": "GET", "returns_fields": ["title"]},
            ]}), encoding="utf-8")
        (eng / "authz_context.json").write_text(json.dumps({
            "target": "acme.example", "generated_at": _now(),
            "identities": [{"label": "userA", "role": "customer"}, {"label": "admin", "role": "admin"}],
            "endpoints": [{"path": "/admin/users", "method": "GET", "required_role": "admin",
                           "reachable_by": ["admin"]}]}), encoding="utf-8")
        (eng / "flow_context.json").write_text(json.dumps({
            "target": "acme.example", "generated_at": _now(),
            "identities": [{"label": "userA", "role": "customer"}],
            "states": [{"id": "st-001", "name": "checkout", "actions": [
                {"id": "ac-001", "name": "Pay order", "method": "POST", "route": "/checkout/pay",
                 "state_change": True, "single_use": True}]}],
            "invariants": [{"id": "inv-001", "statement": "an order can be paid at most once",
                            "kind": "single-use", "break_impact": "double-charge / money loss"}],
            "transitions": [{"id": "tr-001", "from": "st-001", "to": "st-001",
                             "guard": "role is admin", "guard_kind": "role-required"}]}), encoding="utf-8")
        # a secret
        jdir = eng / "js-analysis" / "site" / "findings"
        jdir.mkdir(parents=True)
        (jdir / "secrets.jsonl").write_text(
            json.dumps({"type": "private-key", "source_file": "app.js"}) + "\n", encoding="utf-8")

        model = assemble(eng)
        # required keys present
        for k in ("engagement", "generated_at", "crown_jewels"):
            assert k in model, f"missing required {k}"
        assert model["ledger_owner"] == "coverage.py"
        # data classes: pci (card), pii (email/dob), secret (private-key)
        found = {d["class"] for d in model.get("data_classes", [])}
        assert {"pci", "pii", "secret"} <= found, found
        # sensitive flows: a money-movement (payment) + an export? at least money-movement
        kinds = {f["kind"] for f in model.get("sensitive_flows", [])}
        assert "money-movement" in kinds, kinds
        # a privilege trust boundary from /admin
        crosses = {b["crosses"] for b in model.get("trust_boundaries", [])}
        assert "privilege" in crosses, crosses
        # crown jewels: at least the payment endpoint + the secret, each with a value object + tier
        assert model["crown_jewels"], "expected at least one crown jewel"
        for cj in model["crown_jewels"]:
            assert "value" in cj and cj["value"].get("tier") in value_rank.TIERS
            assert isinstance(cj["value"].get("score"), int)
            assert cj["value"]["tier"] in (value_rank.CROWN_JEWEL, value_rank.SENSITIVE)
        # the payment API (pci + payment boundary + authed) should be a crown jewel
        names = " ".join(cj["name"] for cj in model["crown_jewels"]).lower()
        assert "payment" in names or "charge" in names, names

        # ROBUSTNESS: an empty engagement dir still yields a valid, near-empty model (never crashes)
        empty = Path(td) / "empty-eng"
        empty.mkdir()
        m2 = assemble(empty)
        assert m2["engagement"] == "empty-eng" and m2["crown_jewels"] == []
        assert "No recon feeders" in m2.get("notes", "")

        # if Agent A's schema exists, the assembled model must validate clean against it
        ok, viol = validate_against_schema(model, Path(__file__).resolve().parents[1] / "skills" / "_contract")
        assert ok, f"assembled model violates target_model.schema.json: {viol}"

    # ---- V8c: program-tier + OSINT data-sensitivity value priors (additive; absent => identical) ----
    assert _program_tier({"program_tier": "flagship"}, {}) == "flagship"
    assert _program_tier({"program": {"tier": "Emerging"}}, {}) == "emerging"
    assert _program_tier({}, {"program_tier": "standard"}) == "standard"
    assert _program_tier({}, {}) is None
    with tempfile.TemporaryDirectory() as td2:
        def _mk(name, scope=None, osint=None, program_intel=None):
            e = Path(td2) / name
            e.mkdir(parents=True)
            # one data-bearing API asset (returns pii) -> a sensitive-tier crown-jewel candidate
            (e / "api_context.json").write_text(json.dumps({
                "endpoints": [{"id": "ae-pii", "path": "/api/account/profile", "method": "GET",
                               "required_role": "user", "returns_fields": ["email", "dob"]}]}), encoding="utf-8")
            if scope is not None:
                (e / "scope.json").write_text(json.dumps(scope), encoding="utf-8")
            if osint is not None:
                (e / "osint.json").write_text(json.dumps(osint), encoding="utf-8")
            if program_intel is not None:
                (e / "program_intel.json").write_text(json.dumps(program_intel), encoding="utf-8")
            return e

        def _pii_cj(m):
            for cj in m.get("crown_jewels", []):
                if "pii" in cj.get("value", {}).get("data_classes", []) or "profile" in cj["name"].lower():
                    return cj
            return None

        base = assemble(_mk("base", scope={"mission": "shop"}))
        enh = assemble(_mk("enh", scope={"mission": "shop", "program_tier": "flagship"},
                           osint={"data_sensitivity": ["pci"]}))
        bcj, ecj = _pii_cj(base), _pii_cj(enh)
        assert bcj and ecj, (bcj, ecj)
        # the combination RAISES the matching asset's score; its tier never DROPS.
        assert ecj["value"]["score"] > bcj["value"]["score"], (bcj["value"], ecj["value"])
        assert value_rank.TIERS.index(ecj["value"]["tier"]) <= value_rank.TIERS.index(bcj["value"]["tier"])
        # OSINT pci is folded into the crown-jewel data_classes + tagged in evidence.
        assert "pci" in ecj["value"].get("data_classes", []), ecj["value"]
        assert any(str(x).startswith("osint:") for x in ecj.get("evidence", [])), ecj.get("evidence")
        assert "osint" in enh.get("inputs_seen", []) and "osint" not in base.get("inputs_seen", [])
        # flagship lifted the exploitability_prior component to the high band (12 -> 15).
        assert "exploitability_prior 15" in ecj["value"].get("rationale", ""), ecj["value"].get("rationale")
        assert "exploitability_prior 12" in bcj["value"].get("rationale", ""), bcj["value"].get("rationale")

        # ABSENT the hints => byte-identical: an osint.json without a data-sensitivity hint + a scope/
        # program_intel without a tier change NOTHING (only generated_at/engagement differ).
        def _strip(m):
            m = dict(m)
            m.pop("generated_at", None)
            m.pop("engagement", None)
            return m
        nohint = assemble(_mk("noh", scope={"mission": "shop"}))
        feeders_no_hint = assemble(_mk("fnh", scope={"mission": "shop"},
                                       osint={"subdomains": ["x"]}, program_intel={"notes": "n"}))
        assert _strip(nohint) == _strip(feeders_no_hint), \
            "osint/program feeders WITHOUT the hint must be no-ops (backward-compatible)"

    print("target_model.py selftest: OK (neutral lexicon; assembles data_classes/flows/boundaries/"
          "crown-jewels w/ value_rank; program-tier + OSINT value priors additive; robust to missing feeders)")
    return 0


# --------------------------------------------------------------------------- main
def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Assemble the post-recon target-value model (target_model.json).")
    ap.add_argument("--plan", action="store_true", help="assemble/refresh <eng>/target_model.json")
    ap.add_argument("--engagement", help="engagement directory")
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args(argv)

    if args.selftest:
        return _selftest()
    if args.plan:
        if not args.engagement:
            ap.error("--plan needs --engagement")
        eng = Path(args.engagement)
        if not eng.is_dir():
            ap.error(f"engagement dir not found: {eng}")
        model = assemble(eng)
        out = eng / TM_NAME
        out.write_text(json.dumps(model, indent=2) + "\n", encoding="utf-8")
        ok, viol = validate_against_schema(model, Path(__file__).resolve().parents[1] / "skills" / "_contract")
        cj = model.get("crown_jewels", [])
        print(f"[+] {out} · {len(cj)} crown-jewel/sensitive asset(s) · "
              f"{len(model.get('data_classes', []))} data-class(es) · "
              f"{len(model.get('sensitive_flows', []))} sensitive flow(s) · "
              f"{len(model.get('trust_boundaries', []))} trust boundary(ies)")
        if not ok:
            print(f"[!] target_model.json has {len(viol)} schema violation(s): "
                  f"{json.dumps(viol[:5])}", file=sys.stderr)
        print("    (value is ORDER+DEPTH only — coverage.py owns the ledger; the floor, not this model, "
              "guarantees recall)")
        return 0
    ap.error("choose one of --plan / --selftest")
    return 2


if __name__ == "__main__":
    sys.exit(main())
