#!/usr/bin/env python3
"""oidc_discover.py -- parse an OAuth/OIDC discovery document into an attack-surface map.

Generic auth-stack reconnaissance: given the JSON of a `.well-known/openid-configuration` (OpenID Connect
Discovery) or `.well-known/oauth-authorization-server` (RFC 8414) document, it enumerates the advertised
endpoints, grant types, response types, PKCE methods and client-auth methods, and flags the security-
relevant ones as probe candidates. It is engagement-generic -- Ory, Entra, Okta, Auth0, Keycloak, Cognito
and a hand-rolled server all expose the same discovery shape, so one parser covers them all (no vendor
module).

It is a PURE PARSER: it reads a discovery doc the operator already fetched (a file, or stdin from
`rs_http ... | oidc_discover.py -`) and never sends a request. It produces the STATIC map; the dynamic
oracles -- is the client actually public, is PKCE actually enforced -- are confirmed by the `oauth` skill
against the live token endpoint. Each observation names the oauth-skill oracle that confirms it, so the
two compose: discover the surface here, prove enforcement there.

Stdlib only. `python scripts/oidc_discover.py --selftest` runs the no-network self-test.
"""
from __future__ import annotations

import argparse
import json
import sys

# Discovery endpoint keys worth surfacing (OIDC Discovery + RFC 8414), in report order.
_ENDPOINT_KEYS = [
    ("authorization_endpoint", "authorize"),
    ("token_endpoint", "token"),
    ("userinfo_endpoint", "userinfo"),
    ("jwks_uri", "jwks"),
    ("registration_endpoint", "dynamic client registration"),
    ("introspection_endpoint", "introspection"),
    ("revocation_endpoint", "revocation"),
    ("device_authorization_endpoint", "device authorization"),
    ("pushed_authorization_request_endpoint", "PAR"),
    ("end_session_endpoint", "RP-initiated logout"),
]
_DEVICE_GRANT = "urn:ietf:params:oauth:grant-type:device_code"
# Keys that, in a login-flow / app-config JSON, tend to list the configured IdP/social providers.
_PROVIDER_KEYS = ("identity_providers", "providers", "idps", "idp", "oidc_providers",
                  "social_login", "social_providers", "connections", "federation")


def _as_list(v):
    if v is None:
        return []
    if isinstance(v, (list, tuple)):
        return [str(x) for x in v]
    return [str(v)]


def extract_providers(obj) -> list:
    """Walk a JSON object for keys that list IdP/social providers and return the names found (deduped,
    sorted). Works on a discovery doc OR a separate login-flow/app-config JSON. PURE."""
    found = set()

    def walk(node):
        if isinstance(node, dict):
            for k, v in node.items():
                if k.lower() in _PROVIDER_KEYS:
                    if isinstance(v, list):
                        for it in v:
                            if isinstance(it, str):
                                found.add(it)
                            elif isinstance(it, dict):
                                name = it.get("id") or it.get("name") or it.get("provider") or it.get("type")
                                if name:
                                    found.add(str(name))
                    elif isinstance(v, dict):
                        found.update(str(x) for x in v.keys())
                    elif isinstance(v, str):
                        found.add(v)
                walk(v)
        elif isinstance(node, list):
            for it in node:
                walk(it)

    walk(obj)
    return sorted(found)


def analyze(doc: dict) -> dict:
    """Turn a discovery doc into {issuer, endpoints, grant_types, response_types, pkce, client_auth,
    scopes, providers, observations[]}. Each observation = {flag, severity, detail, confirm}. PURE."""
    if not isinstance(doc, dict):
        raise ValueError("discovery document must be a JSON object")
    grants = [g.lower() for g in _as_list(doc.get("grant_types_supported"))]
    resp_types = [r.lower() for r in _as_list(doc.get("response_types_supported"))]
    ccm = _as_list(doc.get("code_challenge_methods_supported"))
    ccm_low = [m.lower() for m in ccm]
    auth_methods = [m.lower() for m in _as_list(doc.get("token_endpoint_auth_methods_supported"))]
    id_algs = [a.lower() for a in _as_list(doc.get("id_token_signing_alg_values_supported"))]

    endpoints = {}
    for key, _label in _ENDPOINT_KEYS:
        if doc.get(key):
            endpoints[key] = doc[key]

    implicit = any("token" in rt.split() for rt in resp_types) or "implicit" in grants
    hybrid = any(rt in ("code token", "code id_token", "code id_token token") for rt in resp_types)
    device = _DEVICE_GRANT in grants or "device_authorization_endpoint" in endpoints
    client_credentials = "client_credentials" in grants
    refresh = "refresh_token" in grants
    pkce_supported = bool(ccm_low)
    pkce_s256 = "s256" in ccm_low
    pkce_plain = "plain" in ccm_low
    public_client = "none" in auth_methods

    obs = []

    def add(flag, severity, detail, confirm):
        obs.append({"flag": flag, "severity": severity, "detail": detail, "confirm": confirm})

    if public_client:
        add("public_client_allowed", "high",
            "token_endpoint_auth_methods_supported advertises 'none' — a public client (no secret) is "
            "allowed, so a stolen authorization code may redeem directly to a token.",
            "oauth skill §1 (public-client oracle): redeem a fake code with no secret; `invalid_grant` "
            "(not `invalid_client`) confirms a public client.")
    if not pkce_supported:
        add("pkce_unsupported", "high",
            "no code_challenge_methods_supported advertised — PKCE is likely unsupported/unenforced at "
            "the token endpoint.",
            "oauth skill §2 (PKCE oracle): redeem a code with no verifier; a code-rejection that never "
            "mentions the verifier confirms PKCE is NOT enforced.")
    elif not pkce_s256:
        add("pkce_no_s256", "medium",
            f"PKCE methods are {ccm} — S256 is not offered; a plain/weak challenge is downgradeable.",
            "oauth skill §2 + PKCE-downgrade proof.")
    if pkce_plain:
        add("pkce_plain_offered", "medium",
            "PKCE 'plain' is offered — a MITM/leak of the challenge equals the verifier (no hashing).",
            "oauth skill PKCE-downgrade path (TEST account only).")
    if implicit:
        add("implicit_enabled", "medium",
            f"implicit/token response types enabled ({resp_types}) — access tokens are returned in the "
            "URL fragment, a token-leakage surface (history, Referer, logs).",
            "oauth skill: request the token via the implicit/hybrid flow and check fragment exposure.")
    if hybrid:
        add("hybrid_flow_enabled", "low",
            f"hybrid response types enabled ({resp_types}) — extra token-in-front-channel surface.",
            "oauth skill: exercise the hybrid flow for front-channel token exposure.")
    if device:
        add("device_flow_enabled", "low",
            "the device authorization grant is enabled — a candidate for device-code phishing / "
            "authorization-pending abuse against a TEST identity.",
            "oauth skill: drive the device flow with a test identity.")
    if client_credentials:
        add("client_credentials_enabled", "info",
            "client_credentials grant enabled — if a client secret leaks, machine-to-machine tokens are "
            "directly obtainable; pair with the secrets skill.",
            "oauth skill: with a recovered client_id/secret, request a client_credentials token.")
    if "none" in id_algs:
        add("id_token_alg_none", "high",
            "id_token_signing_alg_values_supported includes 'none' — unsigned ID tokens are accepted, an "
            "ID-token forgery surface.",
            "jwt skill: forge an alg:none ID token and check acceptance.")

    return {
        "issuer": doc.get("issuer", ""),
        "endpoints": endpoints,
        "grant_types": grants,
        "response_types": resp_types,
        "pkce": {"supported": pkce_supported, "methods": ccm, "s256": pkce_s256, "plain": pkce_plain},
        "client_auth_methods": auth_methods,
        "public_client_allowed": public_client,
        "flows": {"implicit": implicit, "hybrid": hybrid, "device": device,
                  "client_credentials": client_credentials, "refresh": refresh},
        "scopes": _as_list(doc.get("scopes_supported")),
        "id_token_algs": id_algs,
        "providers": extract_providers(doc),
        "observations": obs,
    }


# --------------------------------------------------------------------------- CLI
_SEV_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        prog="oidc_discover.py",
        description="Parse an OAuth/OIDC discovery doc (.well-known/openid-configuration or "
                    "oauth-authorization-server) into an attack-surface map (endpoints, grants, PKCE, "
                    "client-auth) with probe candidates. Reads a file or stdin; never sends a request.")
    ap.add_argument("doc", nargs="?", help="discovery JSON file; '-' or omitted reads stdin")
    ap.add_argument("--providers-from", dest="providers_from", metavar="FILE",
                    help="also scan this login-flow/app-config JSON for configured IdP/social providers")
    ap.add_argument("--json", action="store_true", dest="as_json", help="JSON output")
    ap.add_argument("--selftest", action="store_true", help="run the no-network self-test (CI)")
    args = ap.parse_args(argv)
    if args.selftest:
        return selftest()

    if args.doc in (None, "-"):
        text = sys.stdin.read()
    else:
        try:
            with open(args.doc, encoding="utf-8", errors="replace") as fh:
                text = fh.read()
        except OSError as e:
            print(f"[!] cannot read {args.doc}: {e}", file=sys.stderr)
            return 2
    try:
        doc = json.loads(text)
    except json.JSONDecodeError as e:
        print(f"[!] not valid JSON (expected a discovery document): {e}", file=sys.stderr)
        return 2
    try:
        res = analyze(doc)
    except ValueError as e:
        print(f"[!] {e}", file=sys.stderr)
        return 2

    if args.providers_from:
        try:
            with open(args.providers_from, encoding="utf-8", errors="replace") as fh:
                extra = extract_providers(json.loads(fh.read()))
            res["providers"] = sorted(set(res["providers"]) | set(extra))
        except (OSError, json.JSONDecodeError) as e:
            print(f"[i] --providers-from skipped: {e}", file=sys.stderr)

    if args.as_json:
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0

    print(f"issuer: {res['issuer'] or '(none)'}")
    print(f"endpoints: {len(res['endpoints'])}")
    for key, _label in _ENDPOINT_KEYS:
        if key in res["endpoints"]:
            print(f"  {key} = {res['endpoints'][key]}")
    print(f"grant_types: {', '.join(res['grant_types']) or '(unspecified)'}")
    print(f"PKCE: supported={res['pkce']['supported']} methods={res['pkce']['methods'] or '-'}")
    print(f"client_auth_methods: {', '.join(res['client_auth_methods']) or '(unspecified)'}")
    if res["providers"]:
        print(f"providers: {', '.join(res['providers'])}")
    if res["observations"]:
        print("observations (probe candidates):")
        for o in sorted(res["observations"], key=lambda x: _SEV_ORDER.get(x["severity"], 9)):
            print(f"  [{o['severity'].upper():6}] {o['flag']}: {o['detail']}")
            print(f"           confirm: {o['confirm']}")
    else:
        print("observations: none flagged")
    return 0


# --------------------------------------------------------------------------- selftest (no network)
def selftest() -> int:
    # a hardened server: confidential clients, PKCE S256, auth-code only
    safe = {
        "issuer": "https://safe.example.com",
        "authorization_endpoint": "https://safe.example.com/authorize",
        "token_endpoint": "https://safe.example.com/token",
        "jwks_uri": "https://safe.example.com/jwks",
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "response_types_supported": ["code"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["client_secret_basic"],
        "id_token_signing_alg_values_supported": ["RS256"],
    }
    r = analyze(safe)
    flags = {o["flag"] for o in r["observations"]}
    assert flags == set(), f"a hardened server should flag nothing, got {flags}"
    assert r["pkce"]["supported"] and r["pkce"]["s256"]
    assert r["flows"]["refresh"] and not r["flows"]["implicit"]
    assert set(r["endpoints"]) == {"authorization_endpoint", "token_endpoint", "jwks_uri"}

    # a loose server: public client, no PKCE, implicit + device, alg none
    loose = {
        "issuer": "https://loose.example.com",
        "authorization_endpoint": "https://loose.example.com/authorize",
        "token_endpoint": "https://loose.example.com/token",
        "device_authorization_endpoint": "https://loose.example.com/device",
        "grant_types_supported": ["authorization_code", "implicit", "client_credentials",
                                  _DEVICE_GRANT, "refresh_token"],
        "response_types_supported": ["code", "token", "id_token token"],
        "token_endpoint_auth_methods_supported": ["none", "client_secret_post"],
        "id_token_signing_alg_values_supported": ["RS256", "none"],
        # no code_challenge_methods_supported -> PKCE unsupported
    }
    r2 = analyze(loose)
    flags2 = {o["flag"] for o in r2["observations"]}
    for expect in ("public_client_allowed", "pkce_unsupported", "implicit_enabled",
                   "device_flow_enabled", "client_credentials_enabled", "id_token_alg_none"):
        assert expect in flags2, f"expected {expect} in {flags2}"
    assert r2["public_client_allowed"] is True
    assert r2["flows"]["implicit"] and r2["flows"]["device"] and r2["flows"]["client_credentials"]
    # severities present
    sevs = {o["severity"] for o in r2["observations"]}
    assert "high" in sevs

    # plain PKCE offered -> downgrade flag; S256 present so not "no_s256"
    plain = dict(safe, code_challenge_methods_supported=["S256", "plain"])
    fp = {o["flag"] for o in analyze(plain)["observations"]}
    assert "pkce_plain_offered" in fp and "pkce_no_s256" not in fp

    # PKCE only plain (no S256) -> both no_s256 and plain
    onlyplain = dict(safe, code_challenge_methods_supported=["plain"])
    fop = {o["flag"] for o in analyze(onlyplain)["observations"]}
    assert "pkce_no_s256" in fop and "pkce_plain_offered" in fop

    # provider extraction from a login-flow JSON
    flow = {"identity_providers": [{"id": "google"}, {"id": "okta-corp"}], "other": {"providers": ["github"]}}
    provs = extract_providers(flow)
    assert provs == ["github", "google", "okta-corp"], provs

    # analyze rejects a non-object
    try:
        analyze([1, 2, 3])
        raise AssertionError("analyze must reject a non-object document")
    except ValueError:
        pass

    print("oidc_discover.py selftest: OK (endpoint map, grant/PKCE/flow flags, public-client, alg:none, "
          "plain-PKCE, provider extraction)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
