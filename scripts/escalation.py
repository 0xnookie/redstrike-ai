#!/usr/bin/env python3
"""
escalation.py -- the empty-class escalation ladder (recall fix #3).

WHY THIS EXISTS:
  "empty == clear" is the quiet recall killer. When an executor returns 0 findings on a surface
  the recon signals say is a real candidate (a high-prior surface), a bare "attempted, nothing
  found" is indistinguishable from an EXHAUSTIVE clear -- but usually it just means the first
  payload shape didn't land. counterevidence.md states the principle ("missing information is not
  proof of safety"); this module makes it OPERATIONAL and deterministic: before a high-prior
  surface may be called clean, the class's escalation LADDER must be exhausted (or a blocker
  recorded as an open-proof-gap).

  The ladders are grounded in escalations that actually unblocked findings in the juice-shop
  recall run:
    - SQLi: DERIVE the UNION column count (scripts/sqli_union.py), don't assume 9 -> it was 10.
    - XSS:  render in a REAL browser (client-side detection) -> DOM/Reflected only tripped there.
    - JWT:  send the forged token in the `token` COOKIE, not only the Authorization header.

This is PURE LOGIC + data (no network); the executor injects what it observed (findings count,
the surface's prior, blockers seen, techniques already tried) and gets a deterministic verdict +
the ordered techniques still to try. Stdlib only. `python scripts/escalation.py --selftest`.
"""
from __future__ import annotations

from typing import Iterable

# Ordered escalation techniques per class FAMILY. Try top-to-bottom before declaring a high-prior
# surface clean. Technique ids are stable tokens an executor records as it tries them.
_LADDERS = {
    "sqli": [
        "derive-not-assume",        # UNION column count via sqli_union (never hard-code) — the 10-col lesson
        "encoding-ladder",          # url / double-url / unicode / hex
        "waf-bypass",               # case toggle, inline comments, whitespace alts
        "alt-content-type",         # json / xml / form-encoded body variants
        "header-injection",         # UA / Referer / X-Forwarded-* / Cookie sinks
        "second-order",             # store benign, trigger on a later read
        "oob-channel",              # collaborator canary (if one is in scope)
    ],
    "xss": [
        "browser-render",           # execute in a REAL browser — client-side detection (DOM/reflected lesson)
        "api-inject-bypass-client", # post via API to dodge the client-side sanitizer
        "context-variants",         # attribute / js-string / url / template contexts
        "header-xss",               # stored header reflected unsanitized
        "stored-cross-user",        # store as A, render as B
        "csp-aware-payload",        # payload that survives/uses the page's CSP
    ],
    "authz": [
        "second-identity",          # >=2 accounts (A accesses B's object)
        "sibling-ids",              # enumerate adjacent object ids
        "verb-swap",                # GET vs POST vs PUT vs DELETE on the same route
        "mass-assignment",          # extra privileged fields in the body
        "nested-ref",               # nested / aliased object refs (GraphQL node ids)
    ],
    "auth": [
        "token-cookie-and-header",  # forged token in BOTH the cookie AND Authorization (the JWT lesson)
        "alg-confusion",            # alg:none / RS256->HS256 key confusion
        "reset-and-recovery",       # security-question / weak reset / change-without-current
        "policy-safe-spray",        # known defaults, lockout-safe
        "token-tamper-replay",      # claim tamper + replay
        "mfa-logic-swap",           # 2FA code not bound to the account: verify own code, swap victim id
        "brute-force-protection-bypass",  # detection-only: creds-array-in-one-request / IP-counter reset
        "remember-me-crack",        # decode the persistent cookie -> offline-crack the hash / forge it
    ],
    "exposure": [
        "custom-wordlist",          # target-specific content-discovery wordlist
        "filter-bypass",            # null-byte / double-encode / case on the path filter
        "backup-vcs-temp",          # .bak / ~ / .git / .swp / .DS_Store extensions
        "auth-vs-unauth-diff",      # diff authenticated vs anonymous surface
    ],
    "ssrf": [
        "protocol-smuggling",       # gopher:// dict:// file:// ftp:// reach non-HTTP internal services
        "ip-encoding",              # decimal / octal / hex / IPv6-mapped / 0-prefixed to dodge the filter
        "redirect-to-internal",     # attacker 30x that lands on an internal/again-filtered host
        "dns-rebinding",            # TOCTOU DNS: public on check, internal on fetch
        "cloud-metadata",           # 169.254.169.254 / IMDSv2 token dance / GCP/Azure metadata
        "alt-scheme-wrapper",       # scheme/case/whitespace tricks on the URL parser
        "oob-dns-canary",           # collaborator hostname proves a blind server-side fetch
    ],
    "command": [
        "command-separators",       # ; | & && || newline $() backtick chaining
        "ifs-whitespace-bypass",    # ${IFS} / $IFS$9 / brace-expansion when spaces are filtered
        "time-based-blind",         # sleep/ping delay proves execution with no output channel
        "oob-dns-canary",           # attributable DNS/HTTP callback from the target
        "arg-injection",            # leading - / -- option injection into the invoked binary
        "encoding-ladder",          # base64|sh, hex, dollar-quote to smuggle past a filter
        "output-redirection",       # cmd > <webroot>/<rand>.txt then GET it (no output channel, no egress)
    ],
    "ssti": [
        "engine-fingerprint",       # polyglot {{7*7}} ${7*7} <%= 7*7 %> #{7*7} to ID the engine
        "context-break",            # close the surrounding expression/tag before injecting
        "sandbox-escape",           # engine-specific escape (py mro / java Runtime / freemarker)
        "filter-bypass",            # attribute access / string concat / unicode to dodge a denylist
        "blind-oob",                # OOB callback when the render is not reflected
    ],
    "deser": [
        "format-fingerprint",       # magic bytes: java AC ED / php O: / pickle / .NET / ruby marshal
        "benign-gadget-probe",      # URLDNS/DNS-only gadget: attributable OOB, no code exec
        "property-oriented-chain",  # map a gadget chain available in the app's own libs
        "alt-encoding",             # base64 / gzip / content-type variants of the blob
        "oob-channel",              # collaborator canary proves the blob was deserialized
    ],
    "xxe": [
        "parameter-entities",       # %-parameter entities when general entities are blocked
        "oob-external-dtd",         # attacker-hosted external DTD (blind exfil/callback)
        "php-filter-b64",           # php://filter base64 to read source without breaking the XML
        "error-based-exfil",        # provoke a parse error that leaks file content
        "carrier-variants",         # SVG / DOCX / XLSX / SOAP / SAML carriers of the same payload
        "xinclude",                 # XInclude when the DOCTYPE can't be controlled (no external DTD needed)
        "local-dtd-reuse",          # repurpose an on-disk DTD to exfil when external fetch is blocked
    ],
    "lfi": [
        "traversal-encoding",       # ../ depth, double-url, overlong-UTF8, null-byte, dot-truncation
        "wrapper-chains",           # php://filter, data://, expect://, zip:// wrappers
        "absolute-and-depth",       # absolute paths + deep ../ beyond the web root
        "log-poison-to-rce",        # poison a readable log then include it (benign marker)
        "alt-parameter-source",     # same sink via header/cookie/body, not only the GET param
    ],
    "race": [
        "parallel-burst",           # N concurrent requests (single-packet / last-byte sync)
        "toctou-window",            # widen the check-to-use gap (slow upload, large body)
        "duplicate-submit",         # replay the same single-use token/action concurrently
        "nested-resource-race",     # race two endpoints that mutate the same shared state
        "partial-construction",     # hit the object in a half-initialized state (empty/null field)
        "session-token-per-request",# fresh session per request to defeat PHP/per-session request locking
        "connection-warming",       # prime the connection so the race requests land in one window
    ],
    "smuggling": [
        "clte-tecl-variants",       # CL.TE / TE.CL / TE.TE framing permutations
        "header-obfuscation",       # obs-fold, duplicate CL, space-before-colon on Transfer-Encoding
        "timing-self-canary",       # safe timing probe + self-canary (never a victim capture)
        "http2-downgrade",          # h2-to-h1 rewrite desync at the front-end
        "cl0-0cl",                  # CL.0 / 0.CL front-end-ignores-body desync (+ double-desync chain)
        "discrepancy-first",        # probe a header V-H/H-V parser discrepancy before committing a vector
    ],
    "cache": [
        "unkeyed-header",           # X-Forwarded-Host/-Scheme/-Port reflected into a cached response
        "cache-key-injection",      # collide the key so attacker content serves to others
        "fat-get",                  # body/params on a GET the cache ignores but the app honors
        "cache-deception",          # path-confusion (/account/foo.css) caches a private page
        "buster-scoped-probe",      # always a cache-buster param: never poison a shared key for real
        "unkeyed-cookie",           # a request cookie reflected into a cached response but not in the key
        "parameter-cloaking",       # duplicate/encoded param the cache and origin key differently
    ],
    "redirect": [
        "scheme-variants",          # // and backslash and https:-prefix / control chars before host
        "userinfo-and-at",          # https://trusted@evil.com authority confusion
        "encoded-host",             # url-encoded / unicode / CRLF in the redirect target
        "whitelist-bypass",         # evil.trusted.com, trusted.com.evil.com, substring-match gaps
    ],
    "proto": [
        "pollution-vectors",        # __proto__ / constructor.prototype / nested keys
        "parser-variants",          # JSON body vs query-string vs form parser differences
        "fresh-object-proof",       # prove on a NEW {} that the prototype carries the key
        "gadget-hunt",              # find a sink that reads the polluted prop (XSS/RCE/DoS)
        "browser-api-gadget",       # client-side: Object.defineProperty / fetch() request-init PP gadgets
        "constructor-bypass",       # constructor.prototype path when __proto__ is filtered
        "sspp-detection-oracle",    # server-side blind PP: JSON-spaces / charset / status-code override
    ],
    "nosql": [
        "operator-injection",       # $ne / $gt / $regex / $where operator smuggling
        "json-body-operators",      # switch the param to a JSON object to inject operators
        "authn-bypass-operators",   # {"$ne":null}-style login bypass
        "blind-boolean",            # condition-controlled true/false differential
        "oob-channel",              # $where / server-side JS OOB where supported
        "syntax-injection",         # special-char sweep: which of ' " ) } ; are processed vs operators
        "time-based-blind",         # $where sleep(5000) / JS loop when there is no boolean oracle
        "field-name-enum",          # $where + Object.keys(this) char-walk to recover unknown field NAMES
    ],
    "ldap": [
        "filter-metachars",         # * ( ) | & to manipulate the LDAP search filter
        "authn-bypass-filter",      # *)(uid=* style bind/search bypass
        "attribute-enum",           # over-broad (bounded) filter to enumerate attributes
        "blind-boolean",            # response differential on injected filter conditions
    ],
    "crlf": [
        "header-injection",         # CR/LF to inject a new response header (Set-Cookie, Location)
        "encoded-newline-ladder",   # %0d%0a / %0a / overlong %E5%98%8A / double-encode / null-byte
        "response-split",           # full CRLFCRLF to start a second response body
        "header-landing-proof",     # prove the marker lands in the RESPONSE HEADER block, not the body
    ],
    "esi": [
        "esi-vars-probe",           # <esi:vars> resolves a surrogate value (proves ESI parsing)
        "tag-strip-differential",   # an esi:comment / inert tag stripped vs a control tag left intact
        "esi-include-oob",          # <esi:include src=//collab> attributable surrogate callback
        "esi-xslt-dtd-pivot",       # esi:include an XSLT/DTD to pivot (route to xxe / ssrf)
    ],
    "host-header": [
        "override-header-sweep",    # Host / X-Forwarded-Host / X-Host / Forwarded / absolute-URI line
        "reset-poisoning",          # poison a password-reset / email link via the spoofed host
        "routing-ssrf-internal",    # Host: internal-vhost / localhost to reach restricted routing
        "connection-state-attack",  # first-request routing trusted on a reused keep-alive connection
        "trusted-host-auth-bypass", # app trusts Host: localhost to grant privileged access
    ],
    "hpp": [
        "parser-precedence",        # first / last / array-merge wins differs front-end vs back-end
        "placement-sweep",          # same param in query / body / path / JSON / XML carriers
        "parameter-cloaking",       # duplicate/encoded param the gateway and app split differently
        "sspp-injection",           # server-side PP: %26/%23 in a query, or %2f.. in a REST path
    ],
    "generic": [
        "retrigger-different-path", # re-observe via an independent request/command
        "match-blocker",            # escalate to the technique matching the observed blocker
        "widen-input-space",        # once: broaden encoding / payload shape
    ],
}

# class id -> family (explicit where a keyword would be ambiguous; else keyword-matched below).
_CLASS_FAMILY = {
    # SQL injection proper stays on the SQL ladder; the OTHER injection classes route to their own
    # (previously they were ALL mis-mapped to "sqli" and got SQL-UNION/WAF-toggle advice).
    "sqli": "sqli", "sqli-inband": "sqli", "sqli-blind": "sqli", "injection": "sqli",
    "nosql-injection": "nosql",
    "ldap-injection": "ldap",
    "command-injection": "command",
    "ssti": "ssti",
    "deserialization": "deser",
    "xxe": "xxe", "xxe-inband": "xxe", "xxe-blind": "xxe",
    "prototype-pollution": "proto",
    "path-traversal-lfi": "lfi",
    # Classes that previously fell through to the vacuous 3-step "generic" ladder:
    "ssrf": "ssrf", "ssrf-inband": "ssrf", "ssrf-blind": "ssrf", "ssrf-cloud": "ssrf",
    "request-smuggling": "smuggling",
    "cache-poisoning": "cache",
    "open-redirect": "redirect",
    "race-condition": "race",
    # Classes that were mis-routed because their name contains a substring of another key
    # ("injection" -> sqli) or matched nothing (-> vacuous generic) / the wrong explicit family.
    # Explicit keys below make family_for() resolve each to its OWN ladder (exact match wins).
    "crlf-injection": "crlf",
    "esi-injection": "esi",
    "host-header": "host-header",
    "parameter-pollution": "hpp",
    "xss": "xss", "xss-reflected": "xss", "xss-stored": "xss", "xss-dom": "xss", "xss-blind": "xss",
    "authz": "authz", "idor": "authz", "privesc": "authz", "api": "authz", "bola-bfla": "authz",
    "graphql": "authz",
    "auth": "auth", "jwt": "auth", "oauth": "auth", "crypto-attacks": "auth",
    "exposed-surface": "exposure", "secrets": "exposure", "file": "exposure",
    "upload-rce": "exposure",
}

# observed-blocker -> the technique id it should promote to the FRONT of the ladder.
_BLOCKER_PROMOTES = {
    "waf": "waf-bypass", "403": "waf-bypass", "406": "waf-bypass",
    "client-sanitizer": "api-inject-bypass-client",
    "no-js-execution": "browser-render",
    "single-identity": "second-identity",
    "header-only-token": "token-cookie-and-header",
    "assumed-column-count": "derive-not-assume",
    "path-filter": "filter-bypass",
    # new-family blocker promotions (each only fires when its technique is in the resolved family):
    "ip-filter": "ip-encoding",               # ssrf
    "space-filtered": "ifs-whitespace-bypass",  # command
    "no-output": "time-based-blind",          # command (blind)
    "entity-blocked": "parameter-entities",   # xxe
    "engine-unknown": "engine-fingerprint",   # ssti
    "doctype-blocked": "xinclude",            # xxe (can't control the DOCTYPE)
    "external-fetch-blocked": "local-dtd-reuse",  # xxe (no outbound to fetch an external DTD)
    "no-egress": "output-redirection",        # command (no outbound channel, writable web dir)
    "session-lock": "session-token-per-request",  # race (per-session request serialization)
    "proto-key-filtered": "constructor-bypass",   # proto (__proto__ filtered)
    "rate-limited": "brute-force-protection-bypass",  # auth (throttled login -> probe the bypass)
}


def family_for(class_id: str) -> str:
    cid = (class_id or "").lower()
    if cid in _CLASS_FAMILY:
        return _CLASS_FAMILY[cid]
    for key, fam in _CLASS_FAMILY.items():
        if key in cid:
            return fam
    for fam in ("sqli", "xss", "authz", "auth", "exposure"):
        if fam in cid:
            return fam
    return "generic"


def ladder_for(class_id: str, blockers: Iterable[str] = ()) -> list:
    """The ordered escalation ladder for a class, with any technique matching an observed
    blocker promoted to the front (fix the specific block first, don't burn the whole ladder)."""
    fam = family_for(class_id)
    base = list(_LADDERS[fam])
    promoted = []
    for b in blockers or ():
        t = _BLOCKER_PROMOTES.get(str(b).lower())
        if t and t in base and t not in promoted:
            promoted.append(t)
    rest = [t for t in base if t not in promoted]
    return promoted + rest


def assess(class_id: str, findings_count: int, prior: str = "unknown",
           escalations_done: Iterable[str] = (), blockers: Iterable[str] = ()) -> dict:
    """Decide whether a result may be called clean, or must escalate first.

    prior: "high" (recon flagged this surface a real candidate), "low" (no signal), or "unknown".
    Returns {verdict, remaining, ladder}. Verdicts:
      - "found"                 findings_count > 0 — nothing to escalate.
      - "clear-ok"              low-prior empty — an acceptable clear.
      - "clear-after-escalation" high/unknown-prior empty AND the ladder is exhausted — honest clear.
      - "escalate"              high/unknown-prior empty with ladder steps left — a SHALLOW clear,
                                NOT trustworthy; `remaining` lists what to try next.
    unknown prior is treated conservatively like high (recall-safe default — matches the coverage
    'attempt all with no signals' policy): an untested-prior empty must try the ladder once."""
    ladder = ladder_for(class_id, blockers)
    if findings_count and findings_count > 0:
        return {"verdict": "found", "remaining": [], "ladder": ladder}
    if prior == "low":
        return {"verdict": "clear-ok", "remaining": [], "ladder": ladder}
    done = set(escalations_done or ())
    remaining = [t for t in ladder if t not in done]
    if not remaining:
        return {"verdict": "clear-after-escalation", "remaining": [], "ladder": ladder}
    return {"verdict": "escalate", "remaining": remaining, "ladder": ladder}


def needs_escalation(class_id: str, findings_count: int, prior: str = "unknown",
                     escalations_done: Iterable[str] = (), blockers: Iterable[str] = ()) -> bool:
    return assess(class_id, findings_count, prior, escalations_done, blockers)["verdict"] == "escalate"


# ============================================================================
# STANDING RoE-BOUNDED PRE-AUTHORIZATION of BENIGN exploit classes
# ============================================================================
# WHY THIS EXISTS (the autonomous-fleet companion to the escalation ladder):
#   An autonomous run DEFERS/DENIES every mutating confirmation that lacks a covering approval grant (the
#   scope gate's write-gate, RoE §2). That is correct for destructive work, but it means even a BENIGN,
#   reversible PoC — a CSRF test-submit, a host-header reset probe — stalls the loop at the gate. When one
#   operator is running K engagements fire-and-forget, stalling at every benign confirmation defeats the
#   point. This lets the operator PRE-AUTHORIZE a BENIGN, RoE-bounded exploit CLASS up front: it emits a
#   well-formed STANDING grant (consumed UNCHANGED by scope_gate.grant_covers / grant_reversibility_ok) that
#   lets ONLY benign, reversible mutations (POST/PUT/PATCH) to in-scope hosts under the named path prefixes
#   through — nothing else.
#
# THE HARD LINE (the trust brand — never widened):
#   DESTRUCTIVE / irreversible exploitation stays HARD-gated. A pre-auth can NEVER be issued for a
#   destructive class (RCE, injection, deserialization, data-loss, persistence, lateral movement, cloud
#   cred theft, cross-account access, stored/OOB persistence): `preauth_grant` REFUSES them. And even for a
#   benign class the standing grant covers only POST/PUT/PATCH — never DELETE — so an irreversible delete is
#   still operator-gated, and the scope gate's active-exploit `always_defer` tokens (sqlmap/…) still defer
#   regardless of any grant. A class in NEITHER list is treated as NOT pre-authorizable (fail-safe: unknown
#   ⇒ operator approval required, never a standing grant). This module ONLY builds the grant object; it
#   never relaxes the gate and never touches coverage.
import datetime as _dt_preauth

# Exploit classes whose confirmation is a BENIGN, reversible, RoE-bounded PoC (a reflected/echoed marker, a
# cross-origin read, a benign self-scoped state-change) — safe to cover with a standing grant so the fleet
# loop doesn't stall at each one. Deliberately CONSERVATIVE.
BENIGN_PREAUTH_CLASSES = frozenset({
    "csrf", "cors", "open-redirect", "host-header", "clickjacking", "crlf-injection",
    "parameter-pollution", "security-headers", "forbidden-bypass", "xss-reflected", "xss-dom",
})

# Exploit classes that are DESTRUCTIVE / IRREVERSIBLE, run active-exploit tooling, move laterally, steal
# credentials, or persist/expose cross-account/shared state. A pre-auth MUST NEVER cover these — their
# confirmation stays HARD-gated behind operator approval. Consulted as a DENY-list IN ADDITION to the
# allow-list above.
DESTRUCTIVE_CLASSES = frozenset({
    "upload-rce", "command-injection", "deserialization", "ssti", "sqli-inband", "sqli-blind",
    "path-traversal-lfi", "xxe-inband", "xxe-blind", "exploit-dev", "exploit-generator",
    "race-condition", "privesc", "linux-privesc", "windows-privesc", "container-escape",
    "k8s-attacks", "persistence", "credential-access", "cloud", "ssrf-cloud", "ssrf-blind",
    "ssrf-inband", "ad-acl-abuse", "ad-adcs", "ad-kerberos", "ad-initial-access",
    "ad-lateral-movement", "sccm-exploitation", "sharepoint", "subdomain-takeover",
    "agent-tool-abuse", "agent-goal-hijack", "agent-memory-poisoning", "a2a-exploitation",
    "jwt", "idor", "bola-bfla", "xss-stored", "xss-blind", "cache-poisoning", "nosql-injection",
})

# The ONLY methods a standing benign pre-auth ever covers: mutating-but-reversible verbs. DELETE is
# excluded on purpose (it is destructive/irreversible), so an auto-advancing loop can never issue a DELETE
# off a standing grant — that still needs the operator.
_BENIGN_PREAUTH_METHODS = ("post", "put", "patch")


def is_preauthorizable(class_id: str) -> bool:
    """True iff a BENIGN standing pre-authorization may be issued for this class. Fail-safe: a class in the
    destructive deny-list, or in NEITHER list (unknown), returns False — operator approval is then required."""
    cid = (class_id or "").strip().lower()
    if not cid or cid in DESTRUCTIVE_CLASSES:
        return False
    return cid in BENIGN_PREAUTH_CLASSES


def preauth_refusal(class_id: str) -> str | None:
    """A human reason this class CANNOT be pre-authorized, or None when it can. Lets the CLI explain the
    refusal instead of silently dropping a class."""
    cid = (class_id or "").strip().lower()
    if not cid:
        return "empty class id"
    if cid in DESTRUCTIVE_CLASSES:
        return (f"'{cid}' is a DESTRUCTIVE / irreversible class — approval stays HARD-gated; a standing "
                f"pre-authorization is never issued for it")
    if cid not in BENIGN_PREAUTH_CLASSES:
        return (f"'{cid}' is not a recognized benign, RoE-bounded class — fail-safe refuses it (operator "
                f"approval required)")
    return None


def benign_methods(class_id: str) -> list:
    """The benign mutating methods a standing pre-auth for this class may cover (never DELETE)."""
    return list(_BENIGN_PREAUTH_METHODS) if is_preauthorizable(class_id) else []


def preauth_grant(class_id: str, hosts, *, granted_by: str, path_prefixes=(),
                  granted_at: str | None = None) -> dict | None:
    """Build ONE schema-clean standing grant authorizing the BENIGN confirmation of ``class_id`` on the given
    in-scope ``hosts`` under ``path_prefixes`` (default host-root only). Returns None for a non-benign class
    — the HARD destructive boundary. The returned dict is consumed UNCHANGED by scope_gate: its prose names
    the hosts + methods + path prefixes (so ``grant_covers`` matches a benign POST/PUT/PATCH), and it records
    a cleanup_method with ``reversible: true`` (so ``grant_reversibility_ok`` passes without a delete_path).
    NEVER names DELETE, and NEVER sets a production/destructive write_class."""
    if not is_preauthorizable(class_id):
        return None
    cid = class_id.strip().lower()
    hs = [str(h).strip().lower() for h in (hosts or []) if str(h).strip()]
    if not hs:
        return None
    prefixes = [str(p).strip() for p in (path_prefixes or []) if str(p).strip()] or ["/"]
    methods = benign_methods(cid)
    # NOTE: the scope gate's method-matcher is purely LEXICAL (it scans the grant prose for method words),
    # so this text must name ONLY the covered verbs (POST/PUT/PATCH) and avoid every other HTTP-method word
    # (no "DELETE"/"GET"/"OPTIONS"/…) — otherwise a disclaimer mentioning a verb would accidentally cover it.
    scope_granted = (
        f"STANDING RoE pre-authorization for the BENIGN '{cid}' class: methods "
        f"{', '.join(m.upper() for m in methods)} to in-scope host(s) {', '.join(hs)} under path "
        f"prefix(es) {', '.join(prefixes)} — reversible, benign self-scoped proof only. Irreversible or "
        f"destructive actions (record removal, data loss, RCE, persistence, lateral movement) remain "
        f"operator-gated."
    )
    return {
        "phase": "exploitation",
        "scope_granted": scope_granted,
        "granted_by": granted_by or "operator (standing pre-authorization)",
        "method": "standing-roe-preauth",
        "granted_at": granted_at or _dt_preauth.datetime.now(_dt_preauth.timezone.utc).isoformat(),
        "intent": "write",
        "reversible": True,
        "cleanup_method": ("benign self-scoped marker only; the operator reverts any residual test record "
                           "via the application UI"),
        "note": (f"preauth-class={cid}; benign + reversible RoE-bounded confirmation; NOT a grant for "
                 f"destructive / irreversible actions (those stay operator-gated)"),
    }


def preauth_grants(classes, hosts, *, granted_by: str, path_prefixes=(),
                   granted_at: str | None = None) -> tuple:
    """Build standing grants for several classes at once. Returns ``(grants, refusals)`` where ``refusals``
    is a list of ``(class_id, reason)`` for every class that was NOT pre-authorizable — so the caller reports
    the hard-gated classes honestly instead of silently dropping them."""
    grants, refusals = [], []
    for c in classes or []:
        reason = preauth_refusal(c)
        if reason is not None:
            refusals.append((str(c), reason))
            continue
        g = preauth_grant(c, hosts, granted_by=granted_by, path_prefixes=path_prefixes,
                          granted_at=granted_at)
        if g is None:
            refusals.append((str(c), "no in-scope host to bind the grant to"))
        else:
            grants.append(g)
    return grants, refusals


def preauth_selftest() -> None:
    """Exercised by scripts/validate.py (via selftest) so the benign/destructive boundary stays deterministic
    AND the emitted grant actually satisfies the scope gate it will be consumed by."""
    # 1) A benign class is pre-authorizable; a destructive one is HARD-refused; unknown is fail-safe refused.
    assert is_preauthorizable("csrf") is True
    assert is_preauthorizable("upload-rce") is False
    assert is_preauthorizable("command-injection") is False
    assert is_preauthorizable("brand-new-class") is False
    assert preauth_refusal("deserialization") is not None
    assert preauth_refusal("csrf") is None

    # 2) A destructive class yields NO grant (the hard line).
    assert preauth_grant("upload-rce", ["x.com"], granted_by="op") is None
    g, refusals = preauth_grants(["csrf", "upload-rce"], ["x.com"], granted_by="op")
    assert len(g) == 1 and len(refusals) == 1 and refusals[0][0] == "upload-rce"

    # 3) The benign grant actually PASSES the scope gate it will feed — host + method + path covered,
    #    reversibility ok — AND still DENIES a DELETE (irreversible) on the same host (the hard line holds).
    try:
        import importlib.util
        from pathlib import Path as _P
        _hookp = _P(__file__).resolve().parent.parent / "cli" / "redstrike_cli" / "hooks" / "scope_gate.py"
        if _hookp.is_file():
            _spec = importlib.util.spec_from_file_location("rs_scope_gate_preauth_lint", _hookp)
            _sg = importlib.util.module_from_spec(_spec)
            _spec.loader.exec_module(_sg)
            grant = preauth_grant("csrf", ["example.com"], granted_by="op", path_prefixes=["/api"])
            assert _sg.grant_covers(grant, "POST", "example.com", "/api/comments") is True
            assert _sg.grant_reversibility_ok(grant) is True
            assert _sg.grant_covers(grant, "DELETE", "example.com", "/api/comments") is False
            assert _sg.grant_covers(grant, "POST", "not-in-scope.com", "/api/comments") is False
    except Exception as e:  # a scope-gate import issue must not fail the pure-logic selftest
        if not isinstance(e, (ImportError, FileNotFoundError, OSError)):
            raise

    print("escalation preauth selftest: OK")


def selftest() -> None:
    # 1) A find short-circuits — no escalation when something was already found.
    assert assess("sqli", 1, "high")["verdict"] == "found"

    # 2) High-prior empty must escalate, and the SQLi ladder leads with derive-not-assume
    #    (the 10-column lesson) — a capped UNION guess is NOT a clean result.
    a = assess("sqli", 0, "high")
    assert a["verdict"] == "escalate"
    assert a["remaining"][0] == "derive-not-assume"

    # 3) Low-prior empty is an acceptable clear (don't burn effort on no-signal surfaces).
    assert assess("open-redirect", 0, "low")["verdict"] == "clear-ok"

    # 4) Unknown prior is conservative (recall-safe): still escalate.
    assert assess("sqli", 0, "unknown")["verdict"] == "escalate"

    # 5) Exhausted ladder -> honest clear-after-escalation.
    full = _LADDERS[family_for("sqli")]
    assert assess("sqli", 0, "high", escalations_done=full)["verdict"] == "clear-after-escalation"

    # 6) XSS high-prior empty leads with browser-render (client-side detection lesson).
    assert assess("xss-dom", 0, "high")["remaining"][0] == "browser-render"
    # ...and a client-sanitizer blocker promotes the API-bypass technique to the front.
    assert assess("xss", 0, "high", blockers=["client-sanitizer"])["remaining"][0] == "api-inject-bypass-client"

    # 7) JWT/auth high-prior empty leads with the cookie+header token lesson.
    assert assess("jwt", 0, "high")["remaining"][0] == "token-cookie-and-header"

    # 8) A WAF blocker promotes waf-bypass to the front of the SQLi ladder.
    assert assess("sqli", 0, "high", blockers=["waf"])["remaining"][0] == "waf-bypass"

    # 9) Family resolution incl. keyword fallback + generic default.
    assert family_for("sqli-blind") == "sqli"
    assert family_for("something-xss-weird") == "xss"
    assert family_for("brand-new-class") == "generic"

    # 9b) Injection sub-classes are no longer mis-routed to the SQL ladder — each has its own,
    #     and a command-injection run is NEVER told to try SQL-UNION column derivation.
    assert family_for("command-injection") == "command"
    assert ladder_for("command-injection")[0] == "command-separators"
    assert "derive-not-assume" not in ladder_for("command-injection")
    assert family_for("ssti") == "ssti"
    assert family_for("deserialization") == "deser"
    assert family_for("xxe-blind") == "xxe"
    assert family_for("prototype-pollution") == "proto"
    assert family_for("nosql-injection") == "nosql"
    assert family_for("ldap-injection") == "ldap"
    assert family_for("path-traversal-lfi") == "lfi"

    # 9c) Classes that used to fall through to the vacuous generic ladder now have real ladders,
    #     and a family-specific blocker promotes its matching technique to the front.
    assert family_for("ssrf") == "ssrf"
    assert ladder_for("ssrf")[0] == "protocol-smuggling"
    assert ladder_for("ssrf", blockers=["ip-filter"])[0] == "ip-encoding"
    assert family_for("request-smuggling") == "smuggling"
    assert family_for("cache-poisoning") == "cache"
    assert family_for("open-redirect") == "redirect"
    assert family_for("race-condition") == "race"

    # 9d) Four classes that were still mis-routed (name contains "injection" -> sqli; or matched
    #     nothing -> vacuous generic; or the wrong explicit family) now resolve to their OWN ladder.
    assert family_for("crlf-injection") == "crlf"
    assert family_for("esi-injection") == "esi"
    assert family_for("host-header") == "host-header"
    assert family_for("parameter-pollution") == "hpp"
    assert "derive-not-assume" not in ladder_for("crlf-injection")   # no SQL-UNION advice
    assert "derive-not-assume" not in ladder_for("esi-injection")
    assert ladder_for("host-header")[0] == "override-header-sweep"   # not the generic 3-step ladder
    assert "second-identity" not in ladder_for("parameter-pollution")  # no IDOR advice

    # 9e) Thickened ladders now carry the PortSwigger techniques they were missing.
    assert "output-redirection" in ladder_for("command-injection")
    assert {"xinclude", "local-dtd-reuse"}.issubset(ladder_for("xxe"))
    assert {"syntax-injection", "time-based-blind", "field-name-enum"}.issubset(ladder_for("nosql-injection"))
    assert "cl0-0cl" in ladder_for("request-smuggling")
    assert "unkeyed-cookie" in ladder_for("cache-poisoning")
    assert {"partial-construction", "session-token-per-request", "connection-warming"}.issubset(ladder_for("race-condition"))
    assert "browser-api-gadget" in ladder_for("prototype-pollution")
    assert ladder_for("xxe", blockers=["external-fetch-blocked"])[0] == "local-dtd-reuse"

    # 9f) Auth ladder carries the PortSwigger auth-hardening techniques (2FA logic / brute-force-protection
    #     / remember-me cracking), and a rate-limit blocker promotes the protection-bypass probe.
    assert {"mfa-logic-swap", "brute-force-protection-bypass", "remember-me-crack"}.issubset(ladder_for("auth"))
    assert ladder_for("auth", blockers=["rate-limited"])[0] == "brute-force-protection-bypass"

    # 10) Standing RoE-bounded pre-authorization: benign classes grant, destructive stay hard-gated.
    preauth_selftest()

    print("escalation selftest: OK")


if __name__ == "__main__":
    import sys
    if "--selftest" in sys.argv:
        selftest()
    else:
        print(__doc__)
