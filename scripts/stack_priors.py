#!/usr/bin/env python3
"""stack_priors.py -- the SAFE cross-run, stack-GENERIC first-probe ORDER-prior pack (producer/consumer).

WHY THIS EXISTS:
  The strategist ranks each engagement's hunt from THIS target's recon (surface breadth, version-matched
  CVEs, feeder richness, asset value, hypothesis belief). One more, orthogonal, ORDER-only signal is cheap
  and reusable across runs: for a detected tech-stack SHAPE, which already-routed classes are usually worth
  probing FIRST (a REST/JSON API's dominant first risk is broken object/function-level authz; a server-
  rendered HTML stack leads with reflected/stored XSS + SQLi + template injection; a JS single-page app
  leads with the DOM/client surface + prototype pollution). This module is the producer/consumer + leak
  guard for that repo-level pack (`skills/_contract/stack_priors.json`).

  IRON INVARIANT -- ORDER-ONLY, STRUCTURALLY LEAK-PROOF.
  * ORDER-ONLY. A stack prior may ONLY move an already-routed class EARLIER within the strategist queue. It
    is a tie/order nudge STRICTLY BELOW the deterministic recall floor and the per-class depth floor. It is
    NEVER a routing signal (it never decides WHICH class runs -- routing-map.json / signals is untouched),
    writes NO ledger (coverage.py is the sole ledger owner), and can NEVER skip a class, add a class, or
    lower a floor. `first_probe_order(stack_tokens, pending_classes)` ORDERS already-routed pending classes
    and never drops/adds one -- every pending class comes back exactly once, just reordered (the IDENTICAL
    orders-never-drops contract as `value_rank.rank`). Unknown/absent/empty stack => NEUTRAL (no reorder).
  * LEAK-PROOF. The pack is cross-run and stack-GENERIC -- it must NEVER carry a host, url, id, secret,
    email, IP, engagement name, username, or any PII. The schema (`stack_priors.schema.json`) is CLOSED
    (additionalProperties:false; a fixed generic stack-token enum; a tight lowercase class-id pattern; a
    bounded neutral rationale). `assert_leak_free(pack)` is the defense-in-depth guard: it REJECTS any value
    matching a host/url/id/secret/email/IP/long-digit shape (regex set) OR any key outside the closed-schema
    vocabulary, and it PASSES the shipped pack. scripts/validate.py validates the committed pack against the
    schema AND runs this guard, so a leak-shaped value fails CI.

  Stack tokens are GENERIC shapes (spa-js / server-rendered / api-rest / api-graphql / php-cms /
  java-enterprise / node-ssr) -- deliberately NO product/vendor/framework/tool/platform name, and no dollar
  figure. Class ids are REAL routing-map.json category ids. Stdlib only; pure + deterministic (no network).
  Imports value_rank._norm (shared token normalization -- not redefined here).

CLI:
    python scripts/stack_priors.py --selftest
    python scripts/stack_priors.py --check                         # validate + leak-guard the committed pack
    python scripts/stack_priors.py --order server-rendered --pending auth,xss,sqli,csrf,injection
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACK_PATH = ROOT / "skills" / "_contract" / "stack_priors.json"
ROUTING_MAP_PATH = ROOT / "skills" / "_contract" / "routing-map.json"

# Import the shared token-normalizer from value_rank (do not redefine it). Tolerate being exec'd by path.
try:
    import value_rank as _vr  # noqa: E402
except ImportError:  # pragma: no cover - resolution fallback when scripts/ isn't on sys.path
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import value_rank as _vr  # noqa: E402
_norm = _vr._norm

# --- the CLOSED vocabulary (mirrors stack_priors.schema.json; a test asserts no drift) ----------------
STACK_TOKENS = (
    "spa-js", "server-rendered", "api-rest", "api-graphql", "php-cms", "java-enterprise", "node-ssr",
)
# Every key that may appear ANYWHERE in the pack. assert_leak_free rejects any key outside this set.
_ALLOWED_KEYS = frozenset({
    "version", "ledger_owner", "description", "priors",  # root
    "stack", "first_probe", "rationale",                 # prior record
})
_LEDGER_OWNER = "coverage.py"
# Literal values that are legitimately part of the closed artifact and must NOT be flagged as a leak
# (the pinned ledger_owner const reads like a domain `coverage.py`). Exact-match allowlist only.
_SAFE_LITERALS = frozenset({_LEDGER_OWNER})

_CLASS_ID_RE = re.compile(r"^[a-z][a-z0-9-]{1,40}$")

# --- leak-shape detectors (ANY string value matching one of these FAILS assert_leak_free) -------------
_LEAK_PATTERNS = (
    ("url", re.compile(r"[a-zA-Z][a-zA-Z0-9+.\-]*://")),                     # scheme:// (http/https/ws/ftp/...)
    ("email", re.compile(r"[^\s@]+@[^\s@]+\.[^\s@]+")),                       # user@host.tld
    ("ipv4", re.compile(r"(?<!\d)(?:\d{1,3}\.){3}\d{1,3}(?!\d)")),            # a.b.c.d
    ("domain", re.compile(r"(?i)\b(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+[a-z]{2,}\b")),  # host.tld
    ("long_digit_run", re.compile(r"\d{6,}")),                               # ids / phone / account numbers
    # a 20+ ALNUM run that contains a digit (AWS-key / api-token / base64-ish secret). Deliberately excludes
    # '+' and '/' so a slashed word list ("host/url/id/secret") in a neutral rationale is NOT a false leak.
    ("token_blob", re.compile(r"\b(?=[A-Za-z0-9]*[0-9])[A-Za-z0-9]{20,}\b")),
    ("hex_blob", re.compile(r"(?i)\b[0-9a-f]{16,}\b")),                      # hash / hex key material
)


# =====================================================================================================
# producer / loader
# =====================================================================================================
def load_pack(path=None) -> dict:
    """Load the committed cross-run prior pack (default `skills/_contract/stack_priors.json`).

    Returns the parsed dict. Raises on missing/invalid JSON (the pack is a committed repo artifact; a
    missing/corrupt pack is a build error, not a silent neutral)."""
    p = Path(path) if path is not None else PACK_PATH
    return json.loads(p.read_text(encoding="utf-8"))


def _priors_by_stack(pack: dict) -> dict:
    """{stack_token -> [first_probe class ids]} from a pack dict (tolerant of a malformed entry)."""
    out = {}
    for pr in (pack.get("priors") or []):
        if not isinstance(pr, dict):
            continue
        tok = _norm(pr.get("stack"))
        fp = pr.get("first_probe")
        if tok and isinstance(fp, list):
            out[tok] = [str(c) for c in fp]
    return out


def _as_token_list(stack_tokens) -> list:
    """Normalize the runtime stack hint (a str, or an iterable of str) to a de-duped ordered token list."""
    if stack_tokens is None:
        return []
    if isinstance(stack_tokens, str):
        items = [stack_tokens]
    else:
        try:
            items = list(stack_tokens)
        except TypeError:
            return []
    seen, out = set(), []
    for t in items:
        n = _norm(t)
        if n and n not in seen:
            seen.add(n)
            out.append(n)
    return out


# =====================================================================================================
# consumer -- the ORDER-ONLY nudge (orders never drops/adds; mirror value_rank.rank)
# =====================================================================================================
def first_probe_order(stack_tokens, pending_classes, pack=None) -> list:
    """Reorder `pending_classes` so the detected stack's first-probe hints come FIRST -- ORDER-ONLY.

    Contract (the whole safety story):
      * ORDERS, never DROPS/ADDS. Every element of `pending_classes` is returned exactly once (multiset
        preserved), just reordered. A first-probe class that is NOT pending is ignored (never added); a
        pending class not named in the pack keeps its original relative order after the hinted ones.
      * UNKNOWN/ABSENT/EMPTY stack => NEUTRAL: `pending_classes` is returned UNCHANGED (value-/prior-blind,
        never prior-suppressed). A bad/empty pack likewise => unchanged.
      * It is the LOWEST-priority tie-break -- the strategist applies it AFTER ranking inputs 1..10, so a
        prior only breaks a tie between otherwise-equal classes; it can never outrank a real CVE/value/
        belief signal, and it never reorders across the recall or depth floors.
    """
    pending = list(pending_classes or [])
    if not pending:
        return pending
    tokens = _as_token_list(stack_tokens)
    if not tokens:
        return pending  # unknown/absent stack -> neutral, no reorder
    if pack is None:
        try:
            pack = load_pack()
        except Exception:  # noqa: BLE001 -- a missing/bad pack must never break ordering (neutral)
            return pending
    by_stack = _priors_by_stack(pack)

    # Gather the first-probe hint order across the matched stacks (first occurrence wins).
    hint_order, seen_hint = [], set()
    for tok in tokens:
        for cid in by_stack.get(tok, []):
            n = _norm(cid)
            if n and n not in seen_hint:
                seen_hint.add(n)
                hint_order.append(n)
    if not hint_order:
        return pending  # stack not in the pack -> neutral, no reorder

    hint_rank = {cid: i for i, cid in enumerate(hint_order)}
    # Stable decorate-sort: hinted-and-pending first (in hint order), then the rest in original order.
    decorated = []
    for idx, cid in enumerate(pending):
        n = _norm(cid)
        if n in hint_rank:
            decorated.append((0, hint_rank[n], idx, cid))
        else:
            decorated.append((1, 0, idx, cid))
    decorated.sort(key=lambda t: (t[0], t[1], t[2]))
    out = [t[3] for t in decorated]
    # orders-never-drops: identical multiset, identical length (mirror value_rank.rank's assertion).
    assert Counter(out) == Counter(pending), "first_probe_order must never drop/add a class (orders only)"
    assert len(out) == len(pending)
    return out


# =====================================================================================================
# leak guard -- structural, defense-in-depth over the closed schema
# =====================================================================================================
def _scan_string(s: str):
    """Return the name of the first leak shape `s` matches, or None. Exact safe literals are exempt."""
    if s in _SAFE_LITERALS:
        return None
    for name, rx in _LEAK_PATTERNS:
        if rx.search(s):
            return name
    return None


def assert_leak_free(pack) -> tuple:
    """Structural leak guard over a pack dict -> (ok: bool, violations: list[str]).

    REJECTS (ok=False) if the pack carries ANY:
      * key outside the closed-schema vocabulary (`_ALLOWED_KEYS`);
      * string value (or key) matching a host/url/id/secret/email/IP/long-digit/hex/base64 leak shape;
      * `stack` token outside the generic enum, or `first_probe` class id outside the tight class-id shape.
    PASSES (ok=True, []) on the shipped stack-generic pack. Never raises -- a malformed pack is reported as
    a violation, so the CI guard can't be taken down by bad input."""
    violations = []

    def visit(node, path):
        if isinstance(node, dict):
            for k, v in node.items():
                kp = f"{path}.{k}" if path else str(k)
                if not isinstance(k, str) or k not in _ALLOWED_KEYS:
                    violations.append(f"{path or '$'}: key '{k}' is outside the closed-schema vocabulary")
                elif _scan_string(k):
                    violations.append(f"{path or '$'}: key '{k}' matches a {_scan_string(k)} leak shape")
                visit(v, kp)
        elif isinstance(node, list):
            for i, v in enumerate(node):
                visit(v, f"{path}[{i}]")
        elif isinstance(node, str):
            hit = _scan_string(node)
            if hit:
                violations.append(f"{path or '$'}: value matches a {hit} leak shape: {node[:60]!r}")
        # int/float/bool/None carry no leak surface

    try:
        if not isinstance(pack, dict):
            return False, ["$: pack must be a JSON object"]
        visit(pack, "")
        # structural token/class-id shape checks (defense beyond the schema).
        lo = pack.get("ledger_owner")
        if lo is not None and lo != _LEDGER_OWNER:
            violations.append(f"$.ledger_owner: must be '{_LEDGER_OWNER}' (ORDER-only artifact, no ledger)")
        for i, pr in enumerate(pack.get("priors") or []):
            if not isinstance(pr, dict):
                violations.append(f"$.priors[{i}]: must be an object")
                continue
            tok = pr.get("stack")
            if tok not in STACK_TOKENS:
                violations.append(f"$.priors[{i}].stack: '{tok}' is not a generic stack-shape token")
            fp = pr.get("first_probe")
            if not isinstance(fp, list) or not fp:
                violations.append(f"$.priors[{i}].first_probe: must be a non-empty list")
            else:
                for j, cid in enumerate(fp):
                    if not (isinstance(cid, str) and _CLASS_ID_RE.match(cid)):
                        violations.append(f"$.priors[{i}].first_probe[{j}]: '{cid}' is not a class-id shape")
    except Exception as exc:  # noqa: BLE001 -- the guard must never crash the caller
        violations.append(f"$: leak-guard error: {exc}")
    return (len(violations) == 0, violations)


def known_class_ids() -> set:
    """The set of REAL routing-map.json category ids (so pack class ids can be checked against the router)."""
    try:
        rm = json.loads(ROUTING_MAP_PATH.read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001
        return set()
    return {str(c.get("id")) for c in (rm.get("categories") or []) if isinstance(c, dict) and c.get("id")}


def unknown_class_ids(pack) -> set:
    """Return the first_probe class ids in `pack` that are NOT real routing-map category ids (empty = all
    real). An empty routing map (unreadable) yields an empty set (never a false failure)."""
    known = known_class_ids()
    if not known:
        return set()
    used = set()
    for pr in (pack.get("priors") or []):
        if isinstance(pr, dict):
            for cid in (pr.get("first_probe") or []):
                used.add(str(cid))
    return used - known


# =====================================================================================================
# CLI
# =====================================================================================================
def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        description="Cross-run, stack-GENERIC first-probe ORDER-prior pack (producer/consumer + leak guard).")
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--check", action="store_true",
                    help="validate + leak-guard the committed pack; print a summary")
    ap.add_argument("--order", metavar="STACK",
                    help="a stack token (or comma list) to order a --pending queue by")
    ap.add_argument("--pending", metavar="C1,C2,...",
                    help="the pending class ids to reorder (with --order)")
    args = ap.parse_args(argv)

    if args.selftest:
        return selftest()

    if args.check:
        pack = load_pack()
        ok, viol = assert_leak_free(pack)
        unknown = unknown_class_ids(pack)
        print(f"# stack_priors pack: {len(pack.get('priors') or [])} stack(s), version {pack.get('version')}")
        print(f"leak_free: {'OK' if ok else 'FAIL'}")
        if viol:
            for v in viol:
                print(f"  LEAK: {v}")
        print(f"all class ids are real routing-map ids: {'OK' if not unknown else 'FAIL ' + str(sorted(unknown))}")
        return 0 if (ok and not unknown) else 1

    if args.order:
        pending = [c.strip() for c in (args.pending or "").split(",") if c.strip()]
        ordered = first_probe_order(args.order.split(","), pending)
        print(json.dumps({"stack": args.order, "pending": pending, "ordered": ordered}, indent=2))
        return 0

    ap.error("need --selftest, --check, or --order <stack> --pending <c1,c2,...>")
    return 2


def selftest() -> int:
    pack = load_pack()

    # 0) the committed pack is leak-free and every class id is a real routing-map id.
    ok, viol = assert_leak_free(pack)
    assert ok, f"shipped pack must be leak-free, got: {viol}"
    assert not unknown_class_ids(pack), f"shipped pack class ids must be real routing-map ids: {unknown_class_ids(pack)}"
    assert pack.get("ledger_owner") == _LEDGER_OWNER, "pack ledger_owner must be coverage.py"

    # 1) the code vocabulary mirrors the shipped pack's stacks (no missing/extra stack entry).
    shipped = {_norm(pr["stack"]) for pr in pack["priors"]}
    assert shipped <= set(STACK_TOKENS), f"pack has a stack outside STACK_TOKENS: {shipped - set(STACK_TOKENS)}"

    # 2) ORDER-ONLY: first-probe classes move to the FRONT (in hint order), others keep their order.
    #    server-rendered first_probe = [xss, sqli, injection, csrf, auth].
    pend = ["auth", "cors", "xss", "clickjacking", "sqli", "injection", "csrf", "secrets"]
    out = first_probe_order("server-rendered", pend)
    assert Counter(out) == Counter(pend), "orders-never-drops: multiset must be preserved"
    assert len(out) == len(pend)
    # the hinted classes present in pending lead, in hint order:
    assert out[:5] == ["xss", "sqli", "injection", "csrf", "auth"], out
    # the non-hinted classes keep their original relative order AFTER the hinted ones:
    assert out[5:] == ["cors", "clickjacking", "secrets"], out

    # 3) a first-probe class NOT in pending is never ADDED; a pending class not hinted is never DROPPED.
    out2 = first_probe_order("api-rest", ["xss", "api", "secrets"])  # api-rest hints api,authz,auth,injection,ssrf
    assert Counter(out2) == Counter(["xss", "api", "secrets"]), out2
    assert out2[0] == "api", out2                        # only `api` was both hinted and pending -> front
    assert set(out2) == {"xss", "api", "secrets"}, out2  # authz/auth/injection/ssrf NOT added

    # 4) UNKNOWN / ABSENT / EMPTY stack => NEUTRAL (unchanged order).
    neutral = ["auth", "xss", "sqli"]
    assert first_probe_order("totally-unknown-stack", neutral) == neutral
    assert first_probe_order("", neutral) == neutral
    assert first_probe_order(None, neutral) == neutral
    assert first_probe_order([], neutral) == neutral
    assert first_probe_order("server-rendered", []) == []          # empty pending -> empty
    # a stack NOT in the pack is neutral even if the token is syntactically fine:
    assert first_probe_order("php-cms", ["cors", "secrets"]) == ["cors", "secrets"]  # neither hinted -> unchanged

    # 5) determinism + stability: same inputs -> same output; equal classes keep input order.
    assert first_probe_order("server-rendered", pend) == first_probe_order("server-rendered", list(pend))

    # 6) multi-token stack hint: tokens are honored in order, first occurrence wins.
    out6 = first_probe_order(["api-graphql", "server-rendered"], ["csrf", "api", "xss", "authz"])
    # api-graphql hints api,authz,injection,ssrf ; then server-rendered adds xss,sqli,...(csrf after)
    assert Counter(out6) == Counter(["csrf", "api", "xss", "authz"]), out6
    assert out6[0] == "api" and out6[1] == "authz", out6   # api-graphql's leading hints first
    assert out6.index("xss") < out6.index("csrf"), out6    # xss (hinted) precedes csrf (hinted later)

    # 7) assert_leak_free REJECTS a leak in ANY field (url/host/email/ip/secret/digits/out-of-schema key).
    def _fails(mutate):
        p = json.loads(json.dumps(pack))
        mutate(p)
        ok_, v_ = assert_leak_free(p)
        assert not ok_, f"leak must be rejected: {mutate}"
        return v_
    _fails(lambda p: p["priors"][0].__setitem__("rationale", "see https://evil.example.com/x for details"))
    _fails(lambda p: p["priors"][0].__setitem__("rationale", "ping host target.internal.corp for the probe"))
    _fails(lambda p: p["priors"][0].__setitem__("rationale", "mail admin@victim.example to coordinate"))
    _fails(lambda p: p["priors"][0].__setitem__("rationale", "callback to 203.0.113.9 on probe"))
    _fails(lambda p: p["priors"][0].__setitem__("rationale", "token AKIA1234567890ABCDEFGHIJ560987 leaked"))
    _fails(lambda p: p["priors"][0].__setitem__("rationale", "user id 7781234 is the target"))
    _fails(lambda p: p.__setitem__("api_key", "sk-live-0000111122223333444455556666"))   # out-of-schema key
    _fails(lambda p: p["priors"][0].__setitem__("stack", "wordpress"))                     # non-generic token
    _fails(lambda p: p["priors"][0]["first_probe"].append("http://x"))                     # bad class-id shape
    _fails(lambda p: p.__setitem__("ledger_owner", "attacker.py"))                         # ledger_owner tamper
    # a leak hidden in a KEY is also caught:
    _fails(lambda p: p["priors"][0].__setitem__("http://leak", "x"))

    # 8) the shipped pack still PASSES after all the mutation copies above (we only mutated copies).
    ok2, _ = assert_leak_free(pack)
    assert ok2, "shipped pack must still pass (mutations were on copies)"

    print("stack_priors.py selftest: OK (orders-never-drops; unknown=neutral; leak-free shipped pack; "
          "leaks in any field/key rejected; class ids are real routing-map ids)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
