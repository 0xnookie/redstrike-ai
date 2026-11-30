#!/usr/bin/env python3
"""program_intel.py -- OFFLINE, READ-ONLY bug-bounty program-intel feeder.

WHY THIS EXISTS
  Redstrike's bug-bounty mission (skills/bug-bounty) currently HAND-PARSES a program's
  scope + rules into scope.yaml and de-dupes submissions against nothing structured. This
  module is the missing feeder: given a platform + a program handle it pulls the program's
  PUBLIC SCOPE (in/out-of-scope assets), its POLICY (bounty/rules), and its disclosed-report
  HISTORY, and emits these artifacts into the engagement dir:

    <eng>/program_scope.json   structured scope + policy + manual-review bucket (canonical record)
    <eng>/scope.yaml           MERGED in/out-of-scope targets (operator-owned keys kept)
    <eng>/hacktivity.md        a duplicate-reference list of disclosed reports
    <eng>/precedent.json       the READ-ONLY de-dup oracle (disclosed reports) the submission path reads
    <eng>/program_review.md    the operator action list: manual-review assets + extracted conduct rules

SCOPE DISCIPLINES (why a scope importer can't silently broaden the authorized surface)
  The named-platform adapters classify every candidate in-scope asset:
    * ANCHORED EXACT HOST — a clean, fully-qualified host is admitted as an EXACT entry (a bare
      host in scope.yaml is matched host==pattern by the gate, i.e. `^host$`; it never silently
      admits a subdomain).
    * NEEDS MANUAL REVIEW — a WILDCARD (`*.x`) or a non-host asset (mobile app / source repo /
      hardware / ambiguous) is NEVER auto-admitted; it lands in a review bucket for the operator.
  Policy prose is mined into conduct rules (rate limit + forbidden actions) for the operator to
  fold into scope.yaml `rules:` (which stays operator-owned — the merge never edits it).

WHERE IT RUNS (and why that preserves --strict-mcp-config)
  Fetching from a live platform is an OUTWARD-FACING OPERATOR ACTION, run at SCOPE-SETUP
  time, OUTSIDE the autonomous engine — exactly like the operator typing a target URL. The
  engine itself is launched with `--strict-mcp-config` (MCP isolation): it never reaches out
  to a bug-bounty platform. By doing the (networked) intel pull here, as a plain operator
  script, the engine's MCP isolation is fully preserved — the engine only ever reads the
  already-written local artifacts, never the network. The autonomous engine does NOT invoke
  this module; a human does, before the hunt.

SAFETY INVARIANTS
  * READ-ONLY. This feeder NEVER submits a report. There is NO auto-submission path here.
  * FAIL-CLOSED. A failed or empty scope fetch writes a `scope_mode: "placeholder"` SENTINEL,
    never a clean-looking empty scope. A downstream scope check must REFUSE a placeholder
    rather than read an empty `out_of_scope` as "nothing is excluded" (the dangerous reading
    for a bounty program that *does* have exclusions). `is_usable_scope()` encodes that.
  * The scope.yaml merge NEVER overwrites operator-owned keys (authorized_by, window, rules,
    notes, source): it surgically unions only the in/out-of-scope target LISTS into the
    existing file, leaving every other byte intact.
  * Stdlib only (urllib for the operator-run fetch). Provider HTTP is injectable, so TESTS
    MOCK every response and make NO live network call.

PROVIDERS
  `GenericJsonProvider` maps operator-supplied JSON endpoints. The named read-only adapters
  (HackerOne / Bugcrowd / Intigriti / YesWeHack) translate that platform's PUBLIC program document
  (keyless) into the dataclasses, applying the disciplines above. Each reads ONE document — fetched
  from the platform's public URL built from the handle, or (preferred) a LOCAL `--source` dump the
  operator downloaded out-of-band — via a plain GET. A platform name is the operator's engagement
  surface, like a target URL, so naming it is fine.

CLI:  python scripts/program_intel.py <platform> <handle> --engagement <dir> [--source <file|url>]
Selftest:  python scripts/program_intel.py --selftest
"""
from __future__ import annotations

import abc
import argparse
import datetime as _dt
import ipaddress
import json
import re
import sys
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, List, Optional

# atomic_write: shared ledger-write helper. scripts/ is on sys.path for a direct run; fall back
# to a path-load when a test loads this module by path without scripts/ on sys.path.
try:
    from atomicio import atomic_write
except ImportError:  # pragma: no cover - only hit under path-based loading
    import importlib.util as _ilu
    _aspec = _ilu.spec_from_file_location("atomicio", str(Path(__file__).resolve().parent / "atomicio.py"))
    _amod = _ilu.module_from_spec(_aspec)
    _aspec.loader.exec_module(_amod)
    atomic_write = _amod.atomic_write  # type: ignore

SCOPE_MODE_FETCHED = "fetched"
SCOPE_MODE_PLACEHOLDER = "placeholder"

# A generic, platform-neutral User-Agent for the operator-run fetch. We never put the
# operator's name/email/project in an outbound request (privacy rule).
_USER_AGENT = "redstrike-program-intel/1 (offline scope feeder)"
_HTTP_TIMEOUT = 20

# asset_type -> scope.yaml bucket. Unknown types fall back to an identifier sniff.
_BUCKET_BY_ASSET = {
    "url": "urls", "api": "urls", "endpoint": "urls",
    "domain": "domains", "wildcard": "domains", "website": "domains", "web": "domains",
    "cidr": "cidrs", "ip_range": "cidrs", "ip": "cidrs", "ip_address": "cidrs",
}


# --------------------------------------------------------------------------- data model
def _bucket_for(identifier: str, asset_type: Optional[str]) -> str:
    """Classify a scope target into a scope.yaml bucket (domains/urls/cidrs)."""
    at = (asset_type or "").strip().lower()
    if at in _BUCKET_BY_ASSET:
        return _BUCKET_BY_ASSET[at]
    s = (identifier or "").strip()
    if s.startswith(("http://", "https://")):
        return "urls"
    if "/" in s:
        try:
            ipaddress.ip_network(s, strict=False)
            return "cidrs"
        except ValueError:
            pass
    return "domains"


# --------------------------------------------------------------------------- scope disciplines
# Two dispositions a fetched asset can take. The named-platform adapters classify every candidate
# in-scope asset into one of these; the GENERIC provider (operator-supplied JSON) is trusted as-is.
DISPOSITION_ADMIT = "admit"      # a clean exact host/url/cidr — safe to auto-admit into in_scope
DISPOSITION_REVIEW = "review"    # a wildcard / non-host / ambiguous asset — NEVER auto-admit

# asset_type tokens that are NEVER a plain web host/url/cidr (a mobile app id, source repo, hardware,
# a smart contract, …). An asset carrying one of these is routed to the manual-review bucket so it is
# never silently admitted as a web target — it belongs to a different skill/surface.
_REVIEW_ASSET_TOKENS = (
    "source", "code", "repo", "other", "mobile", "android", "ios", "play", "apple", "appstore",
    "app_store", "testflight", "apk", "ipa", "binary", "executable", "download", "desktop",
    "hardware", "device", "iot", "firmware", "smart_contract", "contract", "model", "package",
)
# asset_type tokens that DO denote a web host/url/cidr (so a label like "web_application" wins over a
# stray "application" match, and "api"/"domain"/"wildcard" are recognised as host-ish).
_HOSTISH_ASSET_TOKENS = (
    "url", "uri", "domain", "wildcard", "api", "endpoint", "website", "web", "cidr", "ip",
    "ip_range", "ip_address", "host", "subdomain",
)


def _is_wildcard(identifier) -> bool:
    """A scope entry that would match more than one exact host (any `*`)."""
    return "*" in (identifier or "")


def scope_disposition(identifier: str, asset_type: Optional[str] = None):
    """Classify a candidate IN-SCOPE asset into (disposition, reason).

    The ported discipline (fail-safe scope ingestion):
      * ANCHORED-EXACT-HOST — a clean, fully-qualified host is admitted as an EXACT entry. In
        redstrike's scope model a bare host in scope.yaml matches ONLY itself (the gate uses
        host == pattern), i.e. it is already `^host$`-anchored and never silently admits a
        subdomain. So an exact host is safe to auto-admit.
      * NEEDS-MANUAL-REVIEW — a WILDCARD (`*.x`) would broaden scope to every subdomain, and a
        non-host asset (mobile app, source repo, hardware, …) or an otherwise ambiguous identifier
        is not a web target at all. These are NEVER auto-admitted; they go to the review bucket for
        an operator to confirm and place by hand.
    """
    ident = (identifier or "").strip()
    at = (asset_type or "").strip().lower()
    if not ident:
        return DISPOSITION_REVIEW, "empty identifier"
    if _is_wildcard(ident):
        return (DISPOSITION_REVIEW,
                "wildcard entry — would admit every subdomain; confirm the authorized breadth "
                "before adding it to in_scope")
    if at and any(tok in at for tok in _REVIEW_ASSET_TOKENS) and \
            not any(tok in at for tok in _HOSTISH_ASSET_TOKENS):
        return (DISPOSITION_REVIEW,
                f"asset_type {asset_type!r} is not a web host/url/cidr — route to the owning skill")
    bucket = _bucket_for(ident, asset_type)
    if bucket == "domains":
        host = ident.rstrip(".")
        if " " in host or "/" in host:
            return DISPOSITION_REVIEW, "identifier is not a clean host (contains a space or path)"
        if "." not in host:
            return DISPOSITION_REVIEW, "single-label / non-FQDN identifier — ambiguous"
    return DISPOSITION_ADMIT, ""


# --------------------------------------------------------------------------- policy -> conduct rules
# Phrase families in a program's policy prose -> a normalized conduct-rule token. The extraction is
# conservative + additive: a rule we DON'T recognise simply isn't emitted (fail-safe), so a surfaced
# rule is always something the policy text actually said.
_CONDUCT_PHRASES = (
    (("denial of service", "denial-of-service", " dos ", "ddos", "resource exhaustion"), "no_dos"),
    (("automated scan", "automatic scan", "automated tool", "scanner", "brute force", "brute-force",
      "bruteforce", "mass automated", "aggressive scan"), "no_automated_scanning"),
    (("social engineering", "phishing", "vishing", "smishing", "pretexting"), "no_social_engineering"),
    (("physical attack", "physical access", "physical security", "tailgating"), "no_physical"),
    (("spam", "mass mail", "unsolicited mail"), "no_spam"),
    (("exfiltrat", "mass download", "download data", "data destruction", "delete data",
      "modify data", "data manipulation"), "no_data_tampering_or_exfiltration"),
    (("other users", "another user", "pivot", "lateral movement", "access accounts you do not own"),
     "no_pivoting_to_other_users"),
    (("do not disrupt", "no disruption", "degrade service", "service availability"), "no_service_disruption"),
)
# "N requests per second", "N req/s", "rate limit of N", "N rps", "max N requests/second".
_RPS_RE = re.compile(
    r"(\d{1,5})\s*(?:requests?|reqs?|calls?)?\s*(?:/|per|a)\s*(second|sec|s)\b", re.IGNORECASE)
_RPM_RE = re.compile(
    r"(\d{1,6})\s*(?:requests?|reqs?|calls?)?\s*(?:/|per|a)\s*(minute|min|m)\b", re.IGNORECASE)
_RATE_LIMIT_RE = re.compile(r"rate[\s-]*limit(?:ed)?\s*(?:of|to|:)?\s*(\d{1,5})", re.IGNORECASE)


def _extract_rate_limit(text: str) -> Optional[int]:
    """A requests-per-second ceiling parsed from policy prose, or None. 'per minute' is converted to a
    (floor-1) rps so the operator inherits a conservative cap."""
    t = text or ""
    m = _RPS_RE.search(t)
    if m:
        try:
            return max(1, int(m.group(1)))
        except ValueError:
            pass
    m = _RATE_LIMIT_RE.search(t)
    if m:
        try:
            return max(1, int(m.group(1)))
        except ValueError:
            pass
    m = _RPM_RE.search(t)
    if m:
        try:
            return max(1, int(m.group(1)) // 60) or 1
        except ValueError:
            pass
    return None


def derive_conduct_rules(text: str, extra=None):
    """Return (conduct_rules, rate_limit_rps) extracted from a program's policy prose.

    conduct_rules is an ordered, de-duplicated list of normalized tokens (e.g. 'no_dos',
    'no_automated_scanning', 'rate_limit_rps:5'); rate_limit_rps is the parsed numeric cap or None.
    `extra` folds in any already-structured disallowed tokens the platform JSON carried.
    """
    raw = (text or "").lower()
    # Normalize punctuation to spaces (and pad) so a space-anchored needle like " dos " still matches
    # "no DoS." — phrase matching runs on this; rate-limit parsing keeps the raw text ("/" / "per").
    t = " " + re.sub(r"[^a-z0-9]+", " ", raw) + " "
    rules: List[str] = []

    def _add(tok: str) -> None:
        if tok and tok not in rules:
            rules.append(tok)

    for x in (extra or []):
        s = str(x).strip().lower().replace(" ", "_").replace("-", "_")
        if s:
            _add(s if s.startswith("no_") else "no_" + s)
    for needles, token in _CONDUCT_PHRASES:
        if any(n in t for n in needles):
            _add(token)
    rps = _extract_rate_limit(raw)
    if rps is not None:
        _add(f"rate_limit_rps:{rps}")
    return rules, rps


@dataclass
class ScopeTarget:
    """One in/out-of-scope asset. `bucket` is derived from asset_type/identifier if omitted.

    `disposition` records the scope-discipline verdict (admit vs needs-manual-review) the named
    adapters stamp; `review_reason` explains a review verdict. The generic/operator path leaves
    disposition at the default 'admit'.
    """
    identifier: str
    asset_type: str = ""
    bucket: str = ""
    eligible_for_submission: bool = True
    eligible_for_bounty: bool = True
    instruction: str = ""
    disposition: str = DISPOSITION_ADMIT
    review_reason: str = ""

    def __post_init__(self) -> None:
        if not self.bucket:
            self.bucket = _bucket_for(self.identifier, self.asset_type)

    @property
    def match(self) -> str:
        """How this entry matches: 'wildcard' (admits subdomains), 'exact' (anchored `^host$`),
        'url' or 'cidr'. An exact host is anchored by the gate — it never admits a subdomain."""
        if self.bucket == "cidrs":
            return "cidr"
        if self.bucket == "urls":
            return "url"
        return "wildcard" if _is_wildcard(self.identifier) else "exact"

    def to_dict(self) -> dict:
        return {
            "identifier": self.identifier,
            "asset_type": self.asset_type,
            "bucket": self.bucket,
            "match": self.match,
            "anchored": self.match == "exact",
            "disposition": self.disposition,
            "review_reason": self.review_reason,
            "eligible_for_submission": self.eligible_for_submission,
            "eligible_for_bounty": self.eligible_for_bounty,
            "instruction": self.instruction,
        }


@dataclass
class ProgramScope:
    """A program's in/out-of-scope asset lists + the fail-closed scope_mode sentinel.

    `needs_review` is the manual-review bucket: wildcard / non-host / ambiguous assets that are
    NEVER auto-admitted into in_scope. They are recorded for the operator to confirm and place by
    hand, so a scope importer can never silently broaden the authorized surface.
    """
    platform: str
    handle: str
    name: str = ""
    in_scope: List[ScopeTarget] = field(default_factory=list)
    out_of_scope: List[ScopeTarget] = field(default_factory=list)
    needs_review: List[ScopeTarget] = field(default_factory=list)
    scope_mode: str = SCOPE_MODE_FETCHED
    placeholder_reason: str = ""

    @property
    def is_placeholder(self) -> bool:
        return self.scope_mode == SCOPE_MODE_PLACEHOLDER

    @classmethod
    def placeholder(cls, platform: str, handle: str, reason: str, *, name: str = "",
                    out_of_scope: Optional[List[ScopeTarget]] = None,
                    needs_review: Optional[List[ScopeTarget]] = None) -> "ProgramScope":
        """A fail-closed sentinel: fetch failed, or produced NOTHING auto-admissible. in_scope is
        empty by construction (nothing is admitted), but any parsed out_of_scope / needs_review is
        retained for the written record so the operator still sees what was found."""
        return cls(platform=platform, handle=handle, name=name,
                   out_of_scope=list(out_of_scope or []), needs_review=list(needs_review or []),
                   scope_mode=SCOPE_MODE_PLACEHOLDER,
                   placeholder_reason=reason or "scope fetch failed or returned empty")

    def buckets(self, targets: List[ScopeTarget]) -> dict:
        """Collapse a target list into {domains, cidrs, urls} de-duplicated identifier lists."""
        out = {"domains": [], "cidrs": [], "urls": []}
        for t in targets:
            out.setdefault(t.bucket, out["domains"]).append(t.identifier)
        return {k: _dedup(v) for k, v in out.items()}

    def to_dict(self, policy: Optional["ProgramPolicy"] = None, hacktivity_count: int = 0,
                disclosed_reports: Optional[List[dict]] = None) -> dict:
        return {
            "version": 1,
            "platform": self.platform,
            "handle": self.handle,
            "name": self.name,
            "scope_mode": self.scope_mode,
            "placeholder_reason": self.placeholder_reason or None,
            "generated_at": _now_iso(),
            "source": "program-intel feeder (offline, operator-run; engine never fetches)",
            "in_scope": [t.to_dict() for t in self.in_scope],
            "out_of_scope": [t.to_dict() for t in self.out_of_scope],
            "needs_review": [t.to_dict() for t in self.needs_review],
            "needs_review_count": len(self.needs_review),
            "policy": policy.to_dict() if policy else None,
            "hacktivity_count": hacktivity_count,
            "disclosed_reports": list(disclosed_reports or []),
        }


@dataclass
class ProgramPolicy:
    """A program's rules: whether it pays, whether submissions are open, and the hard rules."""
    platform: str
    handle: str
    offers_bounties: bool = False
    submission_allowed: bool = True
    disallowed: List[str] = field(default_factory=list)   # e.g. ["no_dos", "no_automated_scanning"]
    safe_harbor: bool = False
    notes: str = ""
    rate_limit_rps: Optional[int] = None                  # a parsed requests/second ceiling, if any
    conduct_rules: List[str] = field(default_factory=list)  # normalized tokens extracted from policy

    def to_dict(self) -> dict:
        return {
            "offers_bounties": self.offers_bounties,
            "submission_allowed": self.submission_allowed,
            "disallowed": list(self.disallowed),
            "safe_harbor": self.safe_harbor,
            "notes": self.notes,
            "rate_limit_rps": self.rate_limit_rps,
            "conduct_rules": list(self.conduct_rules),
        }


@dataclass
class HacktivityEntry:
    """One disclosed report — the raw material for de-duplicating a would-be submission."""
    title: str
    severity: str = ""
    weakness: str = ""
    state: str = ""
    disclosed_at: str = ""
    url: str = ""

    def to_dict(self) -> dict:
        return {
            "title": self.title,
            "severity": self.severity,
            "weakness": self.weakness,
            "state": self.state,
            "disclosed_at": self.disclosed_at,
            "url": self.url,
        }


# --------------------------------------------------------------------------- serializers
def scope_to_yaml(scope: ProgramScope) -> str:
    """Serialize a ProgramScope to a standalone YAML string.

    For a placeholder scope this emits a LOUD sentinel instead of empty lists, so the YAML
    itself can never be mistaken for a clean empty scope.
    """
    if scope.is_placeholder:
        return (
            f"# program scope for {scope.platform}:{scope.handle}\n"
            "# scope_mode: placeholder -- program-intel fetch FAILED/EMPTY.\n"
            "# Do NOT treat as authoritative: an empty out_of_scope here means UNKNOWN, not 'nothing excluded'.\n"
            f"scope_mode: placeholder\n"
            f"placeholder_reason: \"{_esc(scope.placeholder_reason)}\"\n"
            "in_scope: {}\n"
            "out_of_scope: {}\n"
        )
    ins = scope.buckets(scope.in_scope)
    out = scope.buckets(scope.out_of_scope)
    lines = [
        f"# program scope for {scope.platform}:{scope.handle} (scope_mode: fetched)",
        "# in_scope domains are EXACT hosts (anchored ^host$ — a bare host never admits a subdomain).",
        "scope_mode: fetched",
        "in_scope:",
        f"  domains:{_yaml_list(ins['domains'], '    ')}",
        f"  cidrs:{_yaml_list(ins['cidrs'], '    ')}",
        f"  urls:{_yaml_list(ins['urls'], '    ')}",
        "out_of_scope:",
        f"  domains:{_yaml_list(out['domains'], '    ')}",
        f"  cidrs:{_yaml_list(out['cidrs'], '    ')}",
        f"  urls:{_yaml_list(out['urls'], '    ')}",
    ]
    if scope.needs_review:
        lines.append("# needs_manual_review — NOT auto-admitted (wildcard/non-host/ambiguous). An")
        lines.append("# operator must confirm each is authorized before moving it into in_scope:")
        for t in scope.needs_review:
            reason = t.review_reason or "manual review"
            lines.append(f'#   - "{t.identifier}"  ({reason})')
    return "\n".join(lines) + "\n"


def scope_to_markdown(scope: ProgramScope) -> str:
    """Human-readable markdown view of a ProgramScope."""
    head = f"# Program scope — {scope.platform}:{scope.handle}"
    if scope.name:
        head += f" ({scope.name})"
    if scope.is_placeholder:
        return (
            f"{head}\n\n"
            "> **scope_mode: placeholder** — program-intel fetch failed/empty. "
            "Scope is UNKNOWN, not empty. Do not hunt until a real scope is populated.\n\n"
            f"Reason: {scope.placeholder_reason or 'n/a'}\n"
        )

    def _rows(targets: List[ScopeTarget]) -> str:
        if not targets:
            return "_(none)_\n"
        r = ["| asset | type | bounty | submit | notes |", "| --- | --- | --- | --- | --- |"]
        for t in targets:
            r.append(f"| `{t.identifier}` | {t.asset_type or t.bucket} | "
                     f"{'yes' if t.eligible_for_bounty else 'no'} | "
                     f"{'yes' if t.eligible_for_submission else 'no'} | {t.instruction} |")
        return "\n".join(r) + "\n"

    body = (
        f"{head}\n\n(scope_mode: fetched)\n\n"
        f"## In scope ({len(scope.in_scope)})\n\n{_rows(scope.in_scope)}\n"
        f"## Out of scope ({len(scope.out_of_scope)})\n\n{_rows(scope.out_of_scope)}"
    )
    if scope.needs_review:
        rows = ["| asset | type | reason |", "| --- | --- | --- |"]
        for t in scope.needs_review:
            rows.append(f"| `{t.identifier}` | {t.asset_type or t.bucket} | "
                        f"{t.review_reason or 'manual review'} |")
        body += (f"\n\n## Needs manual review ({len(scope.needs_review)})\n\n"
                 "_NOT auto-admitted — confirm each is authorized before adding it to in_scope._\n\n"
                 + "\n".join(rows) + "\n")
    return body


def hacktivity_to_markdown(entries: List[HacktivityEntry], platform: str, handle: str) -> str:
    """A duplicate-reference list: disclosed reports to check a would-be submission against."""
    head = (
        f"# Hacktivity / disclosed-report reference — {platform}:{handle}\n\n"
        "> Offline de-duplication reference. Before drafting a submission, check it against the\n"
        "> disclosed reports below. This is READ-ONLY intel; nothing here is submitted.\n\n"
    )
    if not entries:
        return head + "_No disclosed reports retrieved (empty history, or the platform exposes none)._\n"
    rows = ["| disclosed | severity | weakness | state | title | link |",
            "| --- | --- | --- | --- | --- | --- |"]
    for e in entries:
        link = f"[report]({e.url})" if e.url else ""
        title = (e.title or "").replace("|", "\\|")
        rows.append(f"| {e.disclosed_at} | {e.severity} | {e.weakness} | {e.state} | {title} | {link} |")
    return head + "\n".join(rows) + f"\n\n_{len(entries)} disclosed report(s)._\n"


# --------------------------------------------------------------------------- scope.yaml merge
def merge_scope_into_yaml_text(existing_text: str, scope: ProgramScope) -> str:
    """Union the scope's in/out-of-scope targets into an existing scope.yaml TEXT.

    FAIL-CLOSED: refuses to merge a placeholder scope (ValueError) so an empty/failed fetch can
    never silently populate (or appear to clear) the signed authorization file.

    Operator-owned keys (authorized_by, window, rules, oob, notes, source) are preserved
    byte-for-byte; only the in_scope / out_of_scope target LISTS are edited, as a union with
    whatever the operator already listed (dedup, order-preserving).
    """
    if scope.is_placeholder:
        raise ValueError("refusing to merge a placeholder scope into scope.yaml (fail-closed)")
    text = existing_text if existing_text.strip() else _MINIMAL_SCOPE_YAML
    text = _merge_yaml_lists(text, "in_scope", scope.buckets(scope.in_scope))
    text = _merge_yaml_lists(text, "out_of_scope", scope.buckets(scope.out_of_scope))
    return text


_MINIMAL_SCOPE_YAML = (
    "# scope.yaml created by program_intel; FILL IN authorized_by before launching.\n"
    'engagement: "<program-intel>"\n'
    'authorized_by: "<FILL IN: program authorization / handle on file>"\n'
    "window:\n"
    "  start: \n"
    "  end:   \n"
    "\n"
    "in_scope:\n"
    "  domains: []\n"
    "  cidrs: []\n"
    "  urls: []\n"
    "\n"
    "out_of_scope:\n"
    "  domains: []\n"
    "  cidrs: []\n"
    "  urls: []\n"
)


def _merge_yaml_lists(text: str, top_key: str, additions: dict) -> str:
    """Union list items under a top-level block's sub-keys, preserving the rest of the file."""
    # drop buckets that add nothing
    additions = {k: v for k, v in additions.items() if v}
    if not additions:
        return text
    lines = text.split("\n")
    top_idx = None
    top_re = re.compile(r"^" + re.escape(top_key) + r":\s*(#.*)?$")
    for i, ln in enumerate(lines):
        if top_re.match(ln):
            top_idx = i
            break
    if top_idx is None:
        # no such top-level block: append a fresh one.
        block = [f"{top_key}:"]
        for sk, items in additions.items():
            block.append(f"  {sk}:" + _yaml_list(items, "    "))
        tail = "" if text.endswith("\n") else "\n"
        return text + tail + "\n".join(block) + "\n"
    # block = lines after top_key up to the next indent-0 non-blank line
    end_idx = len(lines)
    for j in range(top_idx + 1, len(lines)):
        ln = lines[j]
        if ln.strip() == "":
            continue
        if len(ln) - len(ln.lstrip(" ")) == 0:
            end_idx = j
            break
    block = lines[top_idx + 1:end_idx]
    for sk, items in additions.items():
        block = _merge_subkey(block, sk, items)
    return "\n".join(lines[:top_idx + 1] + block + lines[end_idx:])


def _merge_subkey(block: List[str], sub_key: str, new_items: List[str]) -> List[str]:
    """Within a top-level block's lines, union `new_items` into `sub_key`'s list."""
    sk_re = re.compile(r"^(\s{2}" + re.escape(sub_key) + r"):(.*)$")
    sk_idx = None
    for i, ln in enumerate(block):
        if sk_re.match(ln):
            sk_idx = i
            break
    if sk_idx is None:
        # sub-key absent: append it (before any trailing blank lines in the block).
        insert_at = len(block)
        while insert_at > 0 and block[insert_at - 1].strip() == "":
            insert_at -= 1
        new_lines = [f"  {sub_key}:" + _yaml_list(_dedup(new_items), "    ")]
        return block[:insert_at] + new_lines + block[insert_at:]

    m = sk_re.match(block[sk_idx])
    rest = m.group(2)
    value, comment = _split_value_comment(rest)
    existing = _parse_inline_list(value)
    # collect block-style item lines that follow (indent >= 4, "- ...")
    item_end = sk_idx + 1
    while item_end < len(block):
        ln = block[item_end]
        stripped = ln.strip()
        if stripped == "":
            break
        indent = len(ln) - len(ln.lstrip(" "))
        if indent >= 4 and (stripped.startswith("- ") or stripped == "-"):
            existing.append(_unquote(stripped[1:].strip()))
            item_end += 1
        else:
            break
    merged = _dedup([e for e in existing if e] + [n for n in new_items])
    comment_suffix = f"  {comment}" if comment else ""
    header = f"  {sub_key}:" + (_yaml_list(merged, "    ") if merged else " []") + \
        (comment_suffix if not merged else "")
    # when we render a block list, keep the comment on the header line
    if merged:
        header = f"  {sub_key}:{comment_suffix}" + _yaml_list(merged, "    ")
    return block[:sk_idx] + [header] + block[item_end:]


# --------------------------------------------------------------------------- provider seam
class Provider(abc.ABC):
    """Abstract program-intel source.

    `http_get(url) -> str` is INJECTABLE so tests mock every response and never touch the
    network. The default fetcher is a plain read-only urllib GET — an operator action, run
    outside the engine (see the module docstring on --strict-mcp-config).
    """

    def __init__(self, platform: str, handle: str, http_get: Optional[Callable[[str], str]] = None):
        self.platform = platform
        self.handle = handle
        self._http_get = http_get or _urllib_get

    @abc.abstractmethod
    def fetch_scope(self) -> ProgramScope:
        ...

    @abc.abstractmethod
    def fetch_policy(self) -> Optional[ProgramPolicy]:
        ...

    @abc.abstractmethod
    def fetch_hacktivity(self) -> List[HacktivityEntry]:
        ...


class GenericJsonProvider(Provider):
    """Reference provider: pulls JSON from three operator-supplied endpoints and maps it.

    Expected (platform-neutral) JSON shapes — the seam a real platform adapter would translate
    its own API into:
      scope_url      -> {"name","in_scope":[{identifier,asset_type,eligible_for_submission,
                         eligible_for_bounty,instruction}],"out_of_scope":[...]}
      policy_url     -> {"offers_bounties","submission_allowed","disallowed":[...],
                         "safe_harbor","notes"}
      hacktivity_url -> {"entries":[{title,severity,weakness,state,disclosed_at,url}]}  (or a bare list)
    """

    def __init__(self, platform: str, handle: str,
                 scope_url: Optional[str] = None, policy_url: Optional[str] = None,
                 hacktivity_url: Optional[str] = None,
                 http_get: Optional[Callable[[str], str]] = None):
        super().__init__(platform, handle, http_get=http_get)
        self.scope_url = scope_url
        self.policy_url = policy_url
        self.hacktivity_url = hacktivity_url

    def fetch_scope(self) -> ProgramScope:
        if not self.scope_url:
            raise ValueError("GenericJsonProvider needs a scope_url to fetch scope")
        data = json.loads(self._http_get(self.scope_url))
        return ProgramScope(
            platform=self.platform, handle=self.handle,
            name=str(data.get("name", "") or ""),
            in_scope=self._map_targets(data.get("in_scope")),
            out_of_scope=self._map_targets(data.get("out_of_scope")),
        )

    def fetch_policy(self) -> Optional[ProgramPolicy]:
        if not self.policy_url:
            return None
        data = json.loads(self._http_get(self.policy_url))
        return ProgramPolicy(
            platform=self.platform, handle=self.handle,
            offers_bounties=bool(data.get("offers_bounties", False)),
            submission_allowed=bool(data.get("submission_allowed", True)),
            disallowed=[str(x) for x in (data.get("disallowed") or [])],
            safe_harbor=bool(data.get("safe_harbor", False)),
            notes=str(data.get("notes", "") or ""),
        )

    def fetch_hacktivity(self) -> List[HacktivityEntry]:
        if not self.hacktivity_url:
            return []
        data = json.loads(self._http_get(self.hacktivity_url))
        rows = data.get("entries") if isinstance(data, dict) else data
        out = []
        for r in rows or []:
            out.append(HacktivityEntry(
                title=str(r.get("title", "") or ""),
                severity=str(r.get("severity", "") or ""),
                weakness=str(r.get("weakness", "") or ""),
                state=str(r.get("state", "") or ""),
                disclosed_at=str(r.get("disclosed_at", "") or ""),
                url=str(r.get("url", "") or ""),
            ))
        return out

    @staticmethod
    def _map_targets(rows) -> List[ScopeTarget]:
        out = []
        for r in rows or []:
            out.append(ScopeTarget(
                identifier=str(r.get("identifier", "") or ""),
                asset_type=str(r.get("asset_type", "") or ""),
                eligible_for_submission=bool(r.get("eligible_for_submission", True)),
                eligible_for_bounty=bool(r.get("eligible_for_bounty", True)),
                instruction=str(r.get("instruction", "") or ""),
            ))
        return [t for t in out if t.identifier]


_UNSET = object()


class _PublicProgramProvider(Provider):
    """Base for a named platform's PUBLIC-program adapter — READ-ONLY, keyless.

    It reads ONE public artifact: a platform's public program page/dump, either fetched from the
    platform's own public URL (built from the handle) or — preferred — a LOCAL FILE the operator
    already downloaded (``source``). A single document is cached and re-used for scope/policy/
    hacktivity, so at most one network read happens, and it is a plain GET (no auth, no body, no
    submission). Every subclass only TRANSLATES the platform's JSON shape; nothing here writes.

    The scope disciplines are enforced centrally in ``_place``: a wildcard / non-host / ambiguous
    asset is routed to the manual-review bucket (never auto-admitted), an exact host is admitted as
    an anchored entry, and out-of-scope assets (exclusions) are recorded verbatim. On ANY parse
    problem a subclass returns an empty in_scope, which the collector turns into a fail-closed
    placeholder — admit nothing.
    """
    _PLATFORM_NAME = "platform"

    def __init__(self, platform: str, handle: str, source: Optional[str] = None,
                 http_get: Optional[Callable[[str], str]] = None):
        super().__init__(platform, handle, http_get=http_get)
        self.source = source
        self._doc = _UNSET

    # --- fetch plumbing (one read, cached) ---
    def _default_url(self) -> str:
        raise NotImplementedError

    def _read_text(self) -> str:
        """Read the public program document. A local-file ``source`` is read directly (the operator
        downloaded it out-of-band); otherwise ``source`` (a URL) or the platform's default public URL
        is fetched read-only. Never writes."""
        src = self.source
        if src:
            try:
                p = Path(src)
                if p.is_file():
                    return p.read_text(encoding="utf-8")
            except OSError:
                pass
            return self._http_get(src)
        return self._http_get(self._default_url())

    def _doc_json(self):
        if self._doc is _UNSET:
            self._doc = json.loads(self._read_text())
        return self._doc

    # --- discipline-enforcing placement ---
    def _place(self, buckets: dict, identifier, asset_type="", *, in_scope: bool = True,
               eligible_for_submission: bool = True, eligible_for_bounty: bool = True,
               instruction: str = "") -> None:
        ident = str(identifier or "").strip()
        if not ident:
            return
        t = ScopeTarget(
            identifier=ident, asset_type=str(asset_type or ""),
            eligible_for_submission=bool(eligible_for_submission),
            eligible_for_bounty=bool(eligible_for_bounty),
            instruction=str(instruction or ""))
        if (not in_scope) or (not eligible_for_submission):
            t.disposition = "out"
            buckets["out"].append(t)
            return
        disp, reason = scope_disposition(ident, asset_type)
        # anchored-exact-host normalization for the urls bucket: a BARE host labelled api/url is really
        # an EXACT host (the gate matches a bare host in `domains`, but NOT a scheme-less entry in
        # `urls` — which would silently drop it). A scheme-less host+PATH can't be cleanly anchored at
        # host granularity without over-broadening, so it is routed to manual review instead.
        if disp == DISPOSITION_ADMIT and t.bucket == "urls" and "://" not in ident:
            if "/" in ident:
                disp = DISPOSITION_REVIEW
                reason = "scheme-less host+path — confirm the exact target to admit (no silent widening)"
            else:
                t.bucket = "domains"
        t.disposition = disp
        t.review_reason = reason
        (buckets["in"] if disp == DISPOSITION_ADMIT else buckets["review"]).append(t)

    @staticmethod
    def _mk_buckets() -> dict:
        return {"in": [], "out": [], "review": []}

    def _scope(self, buckets: dict, name: str = "") -> ProgramScope:
        return ProgramScope(
            platform=self.platform, handle=self.handle, name=str(name or ""),
            in_scope=buckets["in"], out_of_scope=buckets["out"], needs_review=buckets["review"])

    # --- Provider API ---
    def fetch_scope(self) -> ProgramScope:
        return self._parse_scope(self._doc_json())

    def fetch_policy(self) -> Optional[ProgramPolicy]:
        try:
            return self._parse_policy(self._doc_json())
        except Exception:  # noqa: BLE001 - policy is advisory; absence is non-fatal
            return None

    def fetch_hacktivity(self) -> List[HacktivityEntry]:
        try:
            return self._parse_hacktivity(self._doc_json())
        except Exception:  # noqa: BLE001 - dup-reference is best-effort
            return []

    # --- subclass hooks ---
    def _parse_scope(self, data) -> ProgramScope:
        raise NotImplementedError

    def _parse_policy(self, data) -> Optional[ProgramPolicy]:
        return _generic_policy(self.platform, self.handle, data)

    def _parse_hacktivity(self, data) -> List[HacktivityEntry]:
        return _generic_hacktivity(data)


def _policy_text(data) -> str:
    """Concatenate the common free-text policy fields a public program document may carry."""
    if not isinstance(data, dict):
        return ""
    parts = []
    for k in ("policy", "rules", "rules_of_engagement", "description", "brief", "scope_description",
              "out_of_scope_instructions", "disclosure_policy", "safe_harbor", "guidelines"):
        v = data.get(k)
        if isinstance(v, str):
            parts.append(v)
        elif isinstance(v, dict):
            parts.extend(str(x) for x in v.values() if isinstance(x, str))
    return "\n".join(parts)


def _as_bool(v) -> bool:
    if isinstance(v, bool):
        return v
    if isinstance(v, (int, float)):
        return bool(v)
    return str(v or "").strip().lower() in ("true", "yes", "1", "on")


def _generic_policy(platform: str, handle: str, data) -> Optional[ProgramPolicy]:
    """Best-effort policy extraction from a public program document, with conduct-rule derivation."""
    if not isinstance(data, dict):
        return None
    text = _policy_text(data)
    offers = _as_bool(data.get("offers_bounties") or data.get("bounty") or data.get("bounties")
                      or data.get("offers_rewards") or data.get("rewards"))
    submission_allowed = True
    if "submission_allowed" in data:
        submission_allowed = _as_bool(data.get("submission_allowed"))
    elif "accepts_submissions" in data:
        submission_allowed = _as_bool(data.get("accepts_submissions"))
    safe_harbor = _as_bool(data.get("safe_harbor")) or ("safe harbor" in (text or "").lower())
    extra = [str(x) for x in (data.get("disallowed") or data.get("forbidden") or [])]
    conduct_rules, rps = derive_conduct_rules(text, extra)
    if not (text or conduct_rules or offers or safe_harbor or extra):
        return None
    disallowed = [r for r in conduct_rules if r.startswith("no_")]
    return ProgramPolicy(
        platform=platform, handle=handle, offers_bounties=offers,
        submission_allowed=submission_allowed, disallowed=disallowed, safe_harbor=safe_harbor,
        notes=(text or "")[:2000], rate_limit_rps=rps, conduct_rules=conduct_rules)


def _generic_hacktivity(data) -> List[HacktivityEntry]:
    """Best-effort disclosed-report extraction (most public SCOPE dumps carry none -> [])."""
    if isinstance(data, dict):
        rows = (data.get("hacktivity") or data.get("disclosed_reports") or data.get("reports")
                or data.get("entries") or [])
    elif isinstance(data, list):
        rows = data
    else:
        rows = []
    out = []
    for r in rows or []:
        if not isinstance(r, dict):
            continue
        out.append(HacktivityEntry(
            title=str(r.get("title", "") or ""),
            severity=str(r.get("severity", "") or ""),
            weakness=str(r.get("weakness") or r.get("vulnerability_type") or "") or "",
            state=str(r.get("state", "") or ""),
            disclosed_at=str(r.get("disclosed_at") or r.get("disclosed") or "") or "",
            url=str(r.get("url", "") or ""),
        ))
    return [e for e in out if e.title]


def _first_list(data, *keys):
    """Return the first value under `keys` (dot-nav supported) that is a non-empty list, else []."""
    for key in keys:
        cur = data
        ok = True
        for part in key.split("."):
            if isinstance(cur, dict) and part in cur:
                cur = cur[part]
            else:
                ok = False
                break
        if ok and isinstance(cur, list) and cur:
            return cur
    return []


class HackerOneProvider(_PublicProgramProvider):
    """HackerOne public program policy — its structured-scopes shape.

    Accepts the structured-scope list wherever a public dump places it; each scope carries
    ``asset_type`` (URL / WILDCARD / CIDR / DOMAIN / API / SOURCE_CODE / *_APP_ID / OTHER …),
    ``asset_identifier``, ``eligible_for_submission`` and ``eligible_for_bounty``. A scope that is
    not eligible for submission is treated as out-of-scope.
    """
    _PLATFORM_NAME = "HackerOne"

    def _default_url(self) -> str:
        return f"https://hackerone.com/{self.handle}.json"

    def _rows(self, data):
        if not isinstance(data, dict):
            return []
        return _first_list(
            data,
            "relationships.structured_scopes.data",
            "structured_scopes.data", "structured_scopes", "assets", "scopes", "data")

    def _parse_scope(self, data) -> ProgramScope:
        buckets = self._mk_buckets()
        for r in self._rows(data):
            if not isinstance(r, dict):
                continue
            a = r.get("attributes") if isinstance(r.get("attributes"), dict) else r
            self._place(
                buckets,
                a.get("asset_identifier") or a.get("identifier") or a.get("asset"),
                a.get("asset_type") or a.get("type"),
                in_scope=True,
                eligible_for_submission=a.get("eligible_for_submission", True),
                eligible_for_bounty=a.get("eligible_for_bounty", True),
                instruction=a.get("instruction") or "")
        name = ""
        if isinstance(data, dict):
            name = str(data.get("name") or (data.get("attributes") or {}).get("name") or "")
        return self._scope(buckets, name)


class BugcrowdProvider(_PublicProgramProvider):
    """Bugcrowd public engagement brief — its target/target-group shape.

    Accepts a flat ``targets`` list or ``target_groups`` with per-group in/out-of-scope; each target
    carries a ``category`` (website / api / android / ios / other / hardware …) and a name/uri.
    """
    _PLATFORM_NAME = "Bugcrowd"

    def _default_url(self) -> str:
        return f"https://bugcrowd.com/{self.handle}/target_groups.json"

    def _parse_scope(self, data) -> ProgramScope:
        buckets = self._mk_buckets()
        if isinstance(data, dict) and isinstance(data.get("target_groups"), list):
            for grp in data["target_groups"]:
                if not isinstance(grp, dict):
                    continue
                grp_in = _as_bool(grp.get("in_scope", True)) if "in_scope" in grp else True
                for tgt in grp.get("targets") or []:
                    self._place_bc_target(buckets, tgt, grp_in)
        else:
            rows = []
            if isinstance(data, dict):
                rows = (data.get("targets") or data.get("in_scope") or [])
                for tgt in data.get("out_of_scope") or []:
                    self._place_bc_target(buckets, tgt, False)
            elif isinstance(data, list):
                rows = data
            for tgt in rows:
                self._place_bc_target(buckets, tgt, None)
        name = str(data.get("name", "")) if isinstance(data, dict) else ""
        return self._scope(buckets, name)

    def _place_bc_target(self, buckets, tgt, group_in):
        if isinstance(tgt, str):
            ident, cat, in_scope = tgt, "", (group_in if group_in is not None else True)
        elif isinstance(tgt, dict):
            ident = tgt.get("name") or tgt.get("uri") or tgt.get("target") or tgt.get("identifier")
            cat = tgt.get("category") or tgt.get("type") or ""
            if "in_scope" in tgt:
                in_scope = _as_bool(tgt.get("in_scope"))
            else:
                in_scope = group_in if group_in is not None else True
        else:
            return
        self._place(buckets, ident, cat, in_scope=in_scope)


class IntigritiProvider(_PublicProgramProvider):
    """Intigriti public program — its domains/endpoints shape.

    Accepts a ``domains`` (or ``content.domains``) list; each entry carries an ``endpoint`` and a
    ``type`` (url / android / ios / other …, numeric or label) and a ``tier``. An out-of-scope tier
    (or a false in-scope flag) is recorded as an exclusion.
    """
    _PLATFORM_NAME = "Intigriti"
    _TYPE_CODES = {1: "url", 2: "android", 3: "ios", 4: "other", 5: "device",
                   6: "other", 7: "ip", 8: "wildcard"}

    def _default_url(self) -> str:
        return f"https://app.intigriti.com/programs/{self.handle}.json"

    def _parse_scope(self, data) -> ProgramScope:
        buckets = self._mk_buckets()
        rows = []
        if isinstance(data, dict):
            rows = _first_list(data, "domains", "content.domains", "scope.domains", "targets", "assets")
        elif isinstance(data, list):
            rows = data
        for d in rows:
            if not isinstance(d, dict):
                continue
            ident = d.get("endpoint") or d.get("url") or d.get("domain") or d.get("identifier")
            atype = d.get("type")
            if isinstance(atype, (int, float)):
                atype = self._TYPE_CODES.get(int(atype), "other")
            in_scope = True
            tier = str(d.get("tier") or d.get("tier_name") or "").strip().lower()
            if tier in ("out_of_scope", "out-of-scope", "no_scope", "none"):
                in_scope = False
            if "isInScope" in d:
                in_scope = _as_bool(d.get("isInScope"))
            elif "in_scope" in d:
                in_scope = _as_bool(d.get("in_scope"))
            self._place(buckets, ident, atype, in_scope=in_scope,
                        eligible_for_bounty=not str(tier).startswith("no_reward"))
        name = str(data.get("name", "")) if isinstance(data, dict) else ""
        return self._scope(buckets, name)


class YesWeHackProvider(_PublicProgramProvider):
    """YesWeHack public program — its scopes shape.

    Accepts a ``scopes`` list; each entry carries a ``scope`` identifier and a ``scope_type``
    (web-application / api / ip-address / mobile-application-* / source-code / other …). A separate
    out-of-scope list (``out_of_scope`` / ``out_of_scopes``) is recorded as exclusions.
    """
    _PLATFORM_NAME = "YesWeHack"

    def _default_url(self) -> str:
        return f"https://api.yeswehack.com/programs/{self.handle}"

    def _parse_scope(self, data) -> ProgramScope:
        buckets = self._mk_buckets()
        in_rows = []
        if isinstance(data, dict):
            in_rows = _first_list(data, "scopes", "scope", "assets", "targets")
            for s in (data.get("out_of_scope") or data.get("out_of_scopes") or []):
                self._place_ywh(buckets, s, in_scope=False)
        elif isinstance(data, list):
            in_rows = data
        for s in in_rows:
            self._place_ywh(buckets, s, in_scope=True)
        name = str(data.get("title") or data.get("name") or "") if isinstance(data, dict) else ""
        return self._scope(buckets, name)

    def _place_ywh(self, buckets, s, *, in_scope):
        if isinstance(s, str):
            self._place(buckets, s, "", in_scope=in_scope)
            return
        if not isinstance(s, dict):
            return
        ident = s.get("scope") or s.get("asset") or s.get("target") or s.get("identifier")
        atype = s.get("scope_type") or s.get("type") or ""
        self._place(buckets, ident, atype, in_scope=in_scope,
                    eligible_for_bounty=_as_bool(s.get("eligible_for_bounty", True))
                    if "eligible_for_bounty" in s else True)


# registry: platform name -> provider class. `generic` is the operator-supplied-JSON reference
# provider; the named ones read that platform's PUBLIC program document (keyless, read-only).
PROVIDERS = {
    "generic": GenericJsonProvider,
    "hackerone": HackerOneProvider,
    "bugcrowd": BugcrowdProvider,
    "intigriti": IntigritiProvider,
    "yeswehack": YesWeHackProvider,
}


def get_provider(platform: str, handle: str, **kwargs) -> Provider:
    key = (platform or "").strip().lower()
    cls = PROVIDERS.get(key)
    if cls is None:
        raise ValueError(f"unknown platform '{platform}'. Known: {', '.join(sorted(PROVIDERS))}")
    if cls is GenericJsonProvider:
        return cls(platform=key, handle=handle,
                   scope_url=kwargs.get("scope_url"), policy_url=kwargs.get("policy_url"),
                   hacktivity_url=kwargs.get("hacktivity_url"), http_get=kwargs.get("http_get"))
    return cls(platform=key, handle=handle, source=kwargs.get("source"),
               http_get=kwargs.get("http_get"))


# --------------------------------------------------------------------------- collection
def collect_program_intel(provider: Provider):
    """Fetch scope (safety-critical, fail-closed) + policy + hacktivity (best-effort).

    Returns (ProgramScope, ProgramPolicy|None, [HacktivityEntry]). If the SCOPE fetch raises or
    yields no in-scope targets, the returned scope is a fail-closed PLACEHOLDER sentinel.
    Policy/hacktivity failures are non-fatal (None / []), since they do not gate hunting.
    """
    try:
        scope = provider.fetch_scope()
        if not scope.in_scope:
            # Nothing auto-admissible. Fail closed, but RETAIN any out-of-scope / needs-review the
            # parse produced so the operator still sees what was found (a wildcard-only program lands
            # here: all its assets went to the manual-review bucket, none were auto-admitted).
            reason = ("scope produced no auto-admissible in-scope assets — all entries need manual "
                      "review (wildcard/non-host/ambiguous)") if scope.needs_review else \
                "scope fetch returned no in-scope assets"
            scope = ProgramScope.placeholder(
                provider.platform, provider.handle, reason, name=scope.name,
                out_of_scope=scope.out_of_scope, needs_review=scope.needs_review)
    except Exception as exc:  # noqa: BLE001 - any failure must fail closed, not crash the operator
        scope = ProgramScope.placeholder(
            provider.platform, provider.handle, f"scope fetch failed: {exc}")

    policy = None
    try:
        policy = provider.fetch_policy()
    except Exception:  # noqa: BLE001 - policy is advisory; absence is noted, not fatal
        policy = None

    hacktivity: List[HacktivityEntry] = []
    try:
        hacktivity = provider.fetch_hacktivity()
    except Exception:  # noqa: BLE001 - dup-reference is best-effort
        hacktivity = []

    return scope, policy, hacktivity


def is_usable_scope(program_scope: dict) -> bool:
    """A downstream gate's check: a placeholder (or empty-in-scope) program_scope is NOT usable.

    This is the fail-closed read: never treat a placeholder's empty out_of_scope as
    "nothing excluded" — refuse instead.
    """
    if not isinstance(program_scope, dict):
        return False
    if program_scope.get("scope_mode") != SCOPE_MODE_FETCHED:
        return False
    return bool(program_scope.get("in_scope"))


def precedent_to_dict(scope: ProgramScope, hacktivity: List[HacktivityEntry]) -> dict:
    """The READ-ONLY de-dup oracle artifact (precedent.json): the disclosed-report precedents a
    would-be submission is checked against downstream. Consumed by scripts/bugcrowd_submission.py; it
    is NEVER a submission path."""
    return {
        "version": 1,
        "platform": scope.platform,
        "handle": scope.handle,
        "generated_at": _now_iso(),
        "source": "program-intel feeder (offline, operator-run; read-only de-dup oracle)",
        "disclosed_reports": [e.to_dict() for e in hacktivity],
    }


def program_review_markdown(scope: ProgramScope, policy: Optional[ProgramPolicy]) -> str:
    """The operator action list: the manual-review scope bucket + the extracted conduct rules — the
    two things the operator must fold into scope.yaml by hand (the merge never auto-admits either)."""
    head = f"# Program intel — operator review — {scope.platform}:{scope.handle}\n\n"
    out = [head,
           "> program-intel extracted the items below for you to ACTION by hand. They are NOT\n"
           "> auto-applied: a wildcard/ambiguous asset is never auto-admitted, and conduct rules are\n"
           "> advisory until you transcribe them into scope.yaml `rules:`.\n\n"]
    out.append(f"## Needs manual review ({len(scope.needs_review)})\n\n")
    if scope.needs_review:
        out.append("Confirm each is in the authorized scope, then add it to scope.yaml `in_scope` "
                   "(a wildcard broadens to every subdomain — add it only if that breadth is authorized).\n\n")
        out.append("| asset | type | reason |\n| --- | --- | --- |\n")
        for t in scope.needs_review:
            out.append(f"| `{t.identifier}` | {t.asset_type or t.bucket} | "
                       f"{t.review_reason or 'manual review'} |\n")
    else:
        out.append("_None — every in-scope asset was an exact host/url/cidr (auto-admitted)._\n")
    out.append("\n## Conduct rules (from the program policy)\n\n")
    if policy and (policy.conduct_rules or policy.rate_limit_rps is not None):
        out.append("Fold these into scope.yaml `rules:` (operator-owned — program-intel never edits them):\n\n")
        if policy.rate_limit_rps is not None:
            out.append(f"- `rate_limit_rps: {policy.rate_limit_rps}`\n")
        for r in policy.conduct_rules:
            if not r.startswith("rate_limit_rps:"):
                out.append(f"- `{r}`\n")
        if policy.safe_harbor:
            out.append("- safe-harbor: the program states a safe-harbor / disclosure policy — read it.\n")
    else:
        out.append("_No machine-extractable conduct rules were found in the policy text — read the "
                   "program policy and transcribe its rules by hand._\n")
    return "".join(out)


# --------------------------------------------------------------------------- orchestration
def run(provider: Provider, engagement_dir, *, do_merge: bool = True) -> dict:
    """Collect intel + write the engagement artifacts. Returns a result summary dict.

    Writes (always): program_scope.json (the canonical record, incl. the manual-review bucket +
    extracted conduct rules), hacktivity.md (human dup-reference), precedent.json (the machine
    de-dup oracle), and program_review.md (the operator action list). Merges only the AUTO-ADMITTED
    in_scope + out_of_scope into scope.yaml.

    On a placeholder scope: writes the records (sentinel) but SKIPS the scope.yaml merge and reports
    usable=False. This is READ-ONLY: nothing here submits a report or writes to a platform.
    """
    eng = Path(engagement_dir)
    eng.mkdir(parents=True, exist_ok=True)
    scope, policy, hacktivity = collect_program_intel(provider)
    hv_dicts = [e.to_dict() for e in hacktivity]

    ps_path = eng / "program_scope.json"
    atomic_write(ps_path, json.dumps(
        scope.to_dict(policy, len(hacktivity), disclosed_reports=hv_dicts), indent=2) + "\n")

    hv_path = eng / "hacktivity.md"
    atomic_write(hv_path, hacktivity_to_markdown(hacktivity, provider.platform, provider.handle))

    # precedent.json — the read-only de-dup oracle the submission/triage path consults (never submits).
    precedent_path = eng / "precedent.json"
    atomic_write(precedent_path, json.dumps(precedent_to_dict(scope, hacktivity), indent=2) + "\n")

    # program_review.md — the operator action list (manual-review assets + extracted conduct rules).
    review_path = eng / "program_review.md"
    atomic_write(review_path, program_review_markdown(scope, policy))

    merged_scope_yaml = False
    scope_yaml_path = eng / "scope.yaml"
    if scope.is_placeholder:
        pass  # fail-closed: do not touch scope.yaml on a placeholder
    elif do_merge:
        existing = scope_yaml_path.read_text(encoding="utf-8") if scope_yaml_path.is_file() else ""
        atomic_write(scope_yaml_path, merge_scope_into_yaml_text(existing, scope))
        merged_scope_yaml = True

    return {
        "platform": provider.platform,
        "handle": provider.handle,
        "scope_mode": scope.scope_mode,
        "usable": is_usable_scope(scope.to_dict(policy, len(hacktivity))),
        "in_scope_count": len(scope.in_scope),
        "out_of_scope_count": len(scope.out_of_scope),
        "needs_review_count": len(scope.needs_review),
        "hacktivity_count": len(hacktivity),
        "conduct_rules": list(policy.conduct_rules) if policy else [],
        "rate_limit_rps": policy.rate_limit_rps if policy else None,
        "merged_scope_yaml": merged_scope_yaml,
        "program_scope_json": str(ps_path),
        "hacktivity_md": str(hv_path),
        "precedent_json": str(precedent_path),
        "program_review_md": str(review_path),
        "scope_yaml": str(scope_yaml_path),
        "placeholder_reason": scope.placeholder_reason or None,
    }


# --------------------------------------------------------------------------- helpers
def _dedup(items: List[str]) -> List[str]:
    seen, out = set(), []
    for it in items:
        if it not in seen:
            seen.add(it)
            out.append(it)
    return out


def _yaml_list(items: List[str], indent: str) -> str:
    if not items:
        return " []"
    return "\n" + "\n".join(f'{indent}- "{s}"' for s in items)


def _unquote(s: str) -> str:
    s = s.strip()
    if len(s) >= 2 and s[0] == s[-1] and s[0] in ("'", '"'):
        return s[1:-1]
    return s


def _parse_inline_list(value: str) -> List[str]:
    v = value.strip()
    if not v or v == "[]":
        return []
    if v.startswith("[") and v.endswith("]"):
        inner = v[1:-1].strip()
        if not inner:
            return []
        return [_unquote(p.strip()) for p in inner.split(",") if p.strip()]
    # a scalar on the key line (unusual for a list key) — treat as one item
    return [_unquote(v)]


def _split_value_comment(rest: str) -> tuple:
    """Split 'value  # comment' respecting quotes. Returns (value, '# comment' or '')."""
    q = None
    for i, ch in enumerate(rest):
        if q:
            if ch == q:
                q = None
        elif ch in ("'", '"'):
            q = ch
        elif ch == "#":
            return rest[:i].strip(), rest[i:].strip()
    return rest.strip(), ""


def _esc(s: str) -> str:
    return (s or "").replace("\\", "\\\\").replace('"', '\\"')


def _now_iso() -> str:
    return _dt.datetime.now(_dt.timezone.utc).isoformat().replace("+00:00", "Z")


def _urllib_get(url: str) -> str:
    """Read-only GET (operator action). NOT invoked by tests (they inject http_get)."""
    req = urllib.request.Request(url, headers={"User-Agent": _USER_AGENT, "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=_HTTP_TIMEOUT) as resp:  # noqa: S310 - operator-supplied URL
        return resp.read().decode("utf-8", errors="replace")


# --------------------------------------------------------------------------- CLI
def build_argparser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="program_intel.py",
        description="Offline, read-only bug-bounty program-intel feeder "
                    "(scope/policy/dup-reference). No auto-submission.")
    p.add_argument("platform", help=f"program platform ({', '.join(sorted(PROVIDERS))})")
    p.add_argument("handle", help="program handle/identifier on that platform")
    p.add_argument("--engagement", required=True, help="engagement directory to write artifacts into")
    p.add_argument("--source", help="(named provider) a LOCAL public-program dump the operator "
                                     "downloaded, or an explicit public URL to GET (default: the "
                                     "platform's public program URL built from the handle)")
    p.add_argument("--scope-url", help="(generic provider) JSON endpoint for the program scope")
    p.add_argument("--policy-url", help="(generic provider) JSON endpoint for the program policy")
    p.add_argument("--hacktivity-url", help="(generic provider) JSON endpoint for disclosed reports")
    p.add_argument("--no-merge", action="store_true", help="do NOT merge into scope.yaml (write intel only)")
    p.add_argument("--selftest", action="store_true", help="run the built-in self-test and exit")
    return p


def main(argv=None, provider_factory: Callable[..., Provider] = get_provider) -> int:
    """CLI entry point. `provider_factory` is injectable so tests drive a mocked provider."""
    argv = list(sys.argv[1:] if argv is None else argv)
    if "--selftest" in argv:
        selftest()
        return 0
    args = build_argparser().parse_args(argv)
    try:
        provider = provider_factory(
            args.platform, args.handle, source=args.source,
            scope_url=args.scope_url, policy_url=args.policy_url, hacktivity_url=args.hacktivity_url)
    except ValueError as exc:
        print(f"program_intel: {exc}", file=sys.stderr)
        return 2

    result = run(provider, args.engagement, do_merge=not args.no_merge)

    print(f"program_intel: {result['platform']}:{result['handle']} -> {args.engagement}")
    print(f"  program_scope.json : scope_mode={result['scope_mode']} "
          f"in={result['in_scope_count']} out={result['out_of_scope_count']} "
          f"review={result['needs_review_count']}")
    print(f"  hacktivity.md      : {result['hacktivity_count']} disclosed report(s)")
    print(f"  precedent.json     : {result['hacktivity_count']} precedent(s) for de-dup")
    if result["conduct_rules"]:
        print(f"  conduct rules      : {', '.join(result['conduct_rules'])}")
    if result["needs_review_count"]:
        print(f"  NEEDS REVIEW       : {result['needs_review_count']} wildcard/ambiguous asset(s) "
              f"NOT auto-admitted — see program_review.md", file=sys.stderr)
    if result["scope_mode"] == SCOPE_MODE_PLACEHOLDER:
        print("  scope.yaml         : NOT merged (fail-closed placeholder sentinel written)", file=sys.stderr)
        print(f"  FAIL-CLOSED: {result['placeholder_reason']}", file=sys.stderr)
        print("  A downstream scope check must REFUSE this placeholder (not read empty as 'nothing excluded').",
              file=sys.stderr)
        return 3
    print(f"  scope.yaml         : {'merged' if result['merged_scope_yaml'] else 'left unchanged (--no-merge)'}"
          " (authorized_by preserved)")
    return 0


# --------------------------------------------------------------------------- selftest
def selftest() -> None:
    # bucket classification
    assert _bucket_for("*.example.com", "") == "domains"
    assert _bucket_for("https://api.example.com", "") == "urls"
    assert _bucket_for("203.0.113.0/24", "") == "cidrs"
    assert _bucket_for("api.example.com", "api") == "urls"
    assert _bucket_for("x", "domain") == "domains"

    # fetched scope -> serializers + merge
    scope = ProgramScope(
        platform="generic", handle="acme", name="Acme",
        in_scope=[ScopeTarget("*.acme.com", "wildcard"), ScopeTarget("https://api.acme.com", "url")],
        out_of_scope=[ScopeTarget("blog.acme.com", "domain")])
    assert "fetched" in scope_to_yaml(scope)
    assert "api.acme.com" in scope_to_markdown(scope)

    base = (
        'engagement: "acme-2026"\n'
        'authorized_by: "ACME security team, auth ref #42"\n'
        "window:\n  start: 2026-01-01T00:00:00Z\n  end:   2026-02-01T00:00:00Z\n\n"
        "in_scope:\n  domains:\n    - \"existing.acme.com\"\n  cidrs: []\n  urls: []\n\n"
        "out_of_scope:          # excludes win\n  domains: []\n  cidrs: []\n")
    merged = merge_scope_into_yaml_text(base, scope)
    assert 'authorized_by: "ACME security team, auth ref #42"' in merged, "authorized_by must survive"
    assert "existing.acme.com" in merged and "*.acme.com" in merged, "in_scope union"
    assert "https://api.acme.com" in merged, "url bucket merged"
    assert "blog.acme.com" in merged, "out_of_scope merged"
    assert "# excludes win" in merged, "comment preserved"
    # idempotent: merging again adds nothing new
    assert merge_scope_into_yaml_text(merged, scope) == merged, "merge must be idempotent"

    # placeholder sentinel
    ph = ProgramScope.placeholder("generic", "acme", "boom")
    assert ph.is_placeholder and ph.scope_mode == SCOPE_MODE_PLACEHOLDER
    assert "placeholder" in scope_to_yaml(ph) and "boom" in scope_to_yaml(ph)
    try:
        merge_scope_into_yaml_text(base, ph)
        raise AssertionError("merging a placeholder must raise")
    except ValueError:
        pass
    assert is_usable_scope(scope.to_dict()) is True
    assert is_usable_scope(ph.to_dict()) is False

    # generic provider with injected (mocked) http_get — NO network
    fixtures = {
        "s": json.dumps({"name": "Acme", "in_scope": [{"identifier": "*.acme.com", "asset_type": "wildcard"}],
                         "out_of_scope": [{"identifier": "blog.acme.com", "asset_type": "domain"}]}),
        "p": json.dumps({"offers_bounties": True, "disallowed": ["no_dos"]}),
        "h": json.dumps({"entries": [{"title": "Stored XSS in profile", "severity": "high",
                                      "weakness": "XSS", "disclosed_at": "2025-01-01"}]}),
    }
    prov = GenericJsonProvider("generic", "acme", scope_url="s", policy_url="p", hacktivity_url="h",
                               http_get=lambda u: fixtures[u])
    sc, pol, hv = collect_program_intel(prov)
    assert not sc.is_placeholder and len(sc.in_scope) == 1 and len(sc.out_of_scope) == 1
    assert pol and pol.offers_bounties and pol.disallowed == ["no_dos"]
    assert len(hv) == 1 and "XSS" in hacktivity_to_markdown(hv, "generic", "acme")

    # failing scope fetch -> placeholder
    def _boom(_u):
        raise RuntimeError("network down")
    sc2, _, _ = collect_program_intel(GenericJsonProvider("generic", "x", scope_url="s", http_get=_boom))
    assert sc2.is_placeholder

    # scope disciplines: exact host admitted (anchored), wildcard/non-host -> manual review
    assert scope_disposition("api.acme.com", "url")[0] == DISPOSITION_ADMIT
    assert scope_disposition("*.acme.com", "wildcard")[0] == DISPOSITION_REVIEW
    assert scope_disposition("com.acme.app", "GOOGLE_PLAY_APP_ID")[0] == DISPOSITION_REVIEW
    assert ScopeTarget("acme.com").match == "exact" and ScopeTarget("acme.com").to_dict()["anchored"]

    # conduct-rule extraction from policy prose
    rules, rps = derive_conduct_rules("No DoS. Please rate limit to 5 requests per second. "
                                      "Automated scanning is forbidden.")
    assert "no_dos" in rules and "no_automated_scanning" in rules and rps == 5

    # named HackerOne adapter with an injected public dump — NO network, applies the disciplines
    h1_doc = json.dumps({"relationships": {"structured_scopes": {"data": [
        {"attributes": {"asset_type": "URL", "asset_identifier": "api.acme.com",
                        "eligible_for_submission": True}},
        {"attributes": {"asset_type": "WILDCARD", "asset_identifier": "*.acme.com",
                        "eligible_for_submission": True}},
        {"attributes": {"asset_type": "DOMAIN", "asset_identifier": "legacy.acme.com",
                        "eligible_for_submission": False}}]}}})
    h1 = HackerOneProvider("hackerone", "acme", http_get=lambda u: h1_doc)
    hsc = h1.fetch_scope()
    assert [t.identifier for t in hsc.in_scope] == ["api.acme.com"], "exact host auto-admitted"
    assert [t.identifier for t in hsc.needs_review] == ["*.acme.com"], "wildcard -> manual review"
    assert [t.identifier for t in hsc.out_of_scope] == ["legacy.acme.com"], "not-submittable -> out"

    # a wildcard-only program fails closed (nothing auto-admitted) but keeps the review record
    only_wild = json.dumps({"targets": [{"name": "*.acme.com", "category": "website"}]})
    bsc, _, _ = collect_program_intel(BugcrowdProvider("bugcrowd", "acme", http_get=lambda u: only_wild))
    assert bsc.is_placeholder and [t.identifier for t in bsc.needs_review] == ["*.acme.com"]

    # malformed fetch -> fail closed
    bad, _, _ = collect_program_intel(YesWeHackProvider("yeswehack", "acme", http_get=lambda u: "not json"))
    assert bad.is_placeholder

    print("program_intel selftest: OK")


if __name__ == "__main__":
    sys.exit(main())
