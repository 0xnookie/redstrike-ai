#!/usr/bin/env python3
"""
cve_applicable.py -- deterministic CVE version-APPLICABILITY gate (does this detected version actually
fall in the CVE's affected range?).

The cve-intelligence skill's discipline is explicit: a detected version must be RANGE-matched against each
CVE's `affected_range` "using real version-range semantics ... NOT a substring/LIKE match" (`3.5.0` is not
in `<3.4.0`). Until now that range decision was made only by Claude reasoning in-prose over `cve_kb.jsonl` —
accurate but non-deterministic and un-auditable. This module turns that decision into deterministic,
testable code: given a version + an `affected_range` (+ optional `fixed_version`), it returns one of three
verdicts. `scripts/cve_prioritize.py` then RANKS what this gate has already version-matched (it assumes
version-matched input and never drops).

THE THREE-VALUED VERDICT (fail-closed by construction):
  * AFFECTED      -- the version PROVABLY satisfies the affected constraint (and is not provably patched).
  * NOT_AFFECTED  -- the version PROVABLY falls outside every affected band, OR is provably at/after a
                     stated `fixed_version`. This is a TRUE negative -- safe to drop (skill step 3:
                     "drop mismatches").
  * UNKNOWN       -- cannot be decided deterministically offline (missing/unparseable version, empty or
                     unparseable range, an ambiguous pre-release suffix). Per the recall rule this is an
                     **open-proof-gap** -- surfaced, NEVER a silent drop.

The ONLY dangerous error a version gate can make is a false NOT_AFFECTED (a silent false negative). So the
comparator NEVER guesses an ordering: if either operand is not cleanly comparable the clause is UNKNOWN, and
a band only yields NOT_AFFECTED when a clause is PROVABLY false. A false AFFECTED or a false UNKNOWN only
keeps a candidate in play (the verify.md gauntlet still has to confirm it) -- recall-safe.

Version model: SemVer-ish. A clean dotted-numeric release (`1.2.3`, `6.4.2`, `2.4.58`, a leading `v`
tolerated) compares precisely; shorter releases are zero-padded (`1.2` == `1.2.0`); build metadata (`+...`)
is ignored. A pre-release suffix sorts BELOW the same release (`1.2.3-rc1` < `1.2.3`), and when two versions
share a numeric base but carry DIFFERENT suffixes the order is genuinely ambiguous offline -> UNKNOWN. The
range grammar matches bench_labgen's: space-separated clauses within a band are ANDed, `||` separates OR
bands; operators `>= <= == = < >` (a bare plain version in a band means `=`).

Stdlib only. Usage:
  python scripts/cve_applicable.py --check "3.5.0" "<3.4.0"            # -> not_affected  (exit 4)
  python scripts/cve_applicable.py --check "4.17.20" ">=4.0.0 <4.17.21"   # -> affected  (exit 0)
  python scripts/cve_applicable.py --check "1.0.0" "" --fixed 1.2.0   # -> affected (< fixed)
  python scripts/cve_applicable.py --gate cves.json [--json]          # partition a list of CVE records
  python scripts/cve_applicable.py --selftest
`--check` exit codes: 0 affected, 4 not_affected, 3 unknown (open-proof-gap), 1 error (2 is argparse's).

`cves.json` for --gate = a list of {component?, version?, affected_range?, fixed_version?, cve?|id?, ...};
each record is returned annotated with `applicable` + `applicable_reason`, partitioned into affected /
open_proof_gap / not_applicable. The gate NEVER drops -- it partitions; the caller decides.
"""
import argparse
import json
import re
import sys
from pathlib import Path

AFFECTED = "affected"
NOT_AFFECTED = "not_affected"
UNKNOWN = "unknown"

# Range grammar -- kept consistent with scripts/bench_labgen.py (the other half of the affected_range
# vocabulary: that module pins a range -> a concrete lab version; this one decides a version in/out of a range).
PLAIN_VERSION_RE = re.compile(r"^[0-9][0-9A-Za-z.\-+_]*$")
RANGE_CLAUSE_RE = re.compile(r"(>=|<=|==|=|<|>)\s*([0-9][0-9A-Za-z.\-+_]*)")
_RELEASE_RE = re.compile(r"^([0-9]+(?:\.[0-9]+)*)(.*)$")


def parse_version(s):
    """Parse a version string into a comparison handle, or None if it is not a version.

    Returns (base, suffix): `base` is the tuple of ints of the dotted-numeric release; `suffix` is '' for a
    clean release or the verbatim pre-release/build remainder otherwise. None => unparseable (the caller
    treats an unparseable operand as UNKNOWN, never guessing an order)."""
    if not isinstance(s, str):
        return None
    s = s.strip()
    if s[:1] in ("v", "V") and s[1:2].isdigit():  # tolerate a go-style 'v' prefix
        s = s[1:]
    if not s or not s[0].isdigit():
        return None
    core = s.split("+", 1)[0]  # build metadata is ignored in precedence (semver)
    m = _RELEASE_RE.match(core)
    if not m:
        return None
    try:
        base = tuple(int(x) for x in m.group(1).split("."))
    except ValueError:  # pragma: no cover -- regex already guarantees digits
        return None
    return (base, m.group(2).lstrip("-").strip())


def _cmp_base(a, b):
    """-1/0/1 comparing two int-tuple releases, zero-padded to equal length (1.2 == 1.2.0)."""
    n = max(len(a), len(b))
    a2 = a + (0,) * (n - len(a))
    b2 = b + (0,) * (n - len(b))
    return (a2 > b2) - (a2 < b2)


def compare(v1, v2):
    """-1/0/1 if v1 </=/> v2, or None if not DETERMINISTICALLY comparable. v1/v2 are parse_version handles.

    Differing numeric bases are definitive regardless of any suffix (any pre-release of 1.2.3 is still
    < 1.3.0). At an equal base: clean == clean; a clean release outranks a pre-release of the same base
    (1.2.3 > 1.2.3-rc1); two different suffixes on the same base are ambiguous offline -> None."""
    if v1 is None or v2 is None:
        return None
    (b1, s1), (b2, s2) = v1, v2
    c = _cmp_base(b1, b2)
    if c != 0:
        return c
    if s1 == s2:
        return 0
    if not s1 and s2:
        return 1
    if s1 and not s2:
        return -1
    return None  # same base, two different pre-release suffixes -> genuinely ambiguous


def _satisfies(vh, op, bh):
    """True/False/None(unknown): does version handle `vh` satisfy `op` against bound handle `bh`?"""
    c = compare(vh, bh)
    if c is None:
        return None
    if op in ("=", "=="):
        return c == 0
    if op == ">=":
        return c >= 0
    if op == "<=":
        return c <= 0
    if op == ">":
        return c > 0
    if op == "<":
        return c < 0
    return None  # pragma: no cover -- RANGE_CLAUSE_RE never yields another operator


def parse_range(affected_range):
    """affected_range string -> list of OR-bands, each a list of (op, bound_str) clauses ANDed together.

    '||' separates OR bands; within a band, each `op version` clause is ANDed. A band that carries no
    operator clause but is itself a bare plain version is treated as a single `=` clause. [] if nothing
    parseable (the caller maps that to UNKNOWN unless a fixed_version decides it)."""
    if not isinstance(affected_range, str) or not affected_range.strip():
        return []
    groups = []
    for band in affected_range.split("||"):
        clauses = RANGE_CLAUSE_RE.findall(band)
        if clauses:
            groups.append(clauses)
        elif PLAIN_VERSION_RE.match(band.strip()):
            groups.append([("=", band.strip())])
    return groups


def applicability(version, affected_range, fixed_version=None):
    """(verdict, reason) for a detected `version` vs an `affected_range` (+ optional `fixed_version`).

    Fail-closed: anything not PROVABLE is UNKNOWN (an open-proof-gap), and a provable patch (version at/after
    `fixed_version`) wins over an affected-range match."""
    vh = parse_version(version)
    if vh is None:
        return UNKNOWN, "version not pinned/parseable -> open-proof-gap"

    fh = parse_version(fixed_version) if fixed_version else None
    if fh is not None:
        c = compare(vh, fh)
        if c is not None and c >= 0:  # provably at/after the fix => patched
            return NOT_AFFECTED, f"version >= fixed_version {fixed_version} (patched)"

    groups = parse_range(affected_range)
    if not groups:
        # No usable range. A fixed_version alone still decides the common "affected = everything before the
        # fix" feed shape (GHSA often states only a first-fixed version).
        if fh is not None:
            c = compare(vh, fh)
            if c is not None and c < 0:
                return AFFECTED, f"version < fixed_version {fixed_version}"
            return UNKNOWN, "fixed_version not comparable -> open-proof-gap"
        return UNKNOWN, "no affected_range to match -> open-proof-gap"

    any_unknown = False
    for clauses in groups:
        verdicts = [_satisfies(vh, op, parse_version(bound)) for op, bound in clauses]
        if all(x is True for x in verdicts):
            return AFFECTED, "within affected range"
        if any(x is False for x in verdicts):
            continue  # this band provably excludes the version; try the next OR band
        any_unknown = True  # no clause provably false, but at least one was undecidable
    if any_unknown:
        return UNKNOWN, "affected_range not deterministically decidable -> open-proof-gap"
    return NOT_AFFECTED, "outside every affected band"


def classify_record(rec):
    """A CVE record -> the same record annotated with `applicable` + `applicable_reason` (never mutates in
    place). Reads `version`, `affected_range`, `fixed_version`."""
    rec = dict(rec)
    verdict, reason = applicability(rec.get("version"), rec.get("affected_range"), rec.get("fixed_version"))
    rec["applicable"] = verdict
    rec["applicable_reason"] = reason
    return rec


def gate(records):
    """Annotate every record and PARTITION (never silently drops):
      {affected, open_proof_gap, not_applicable}. open_proof_gap IS the UNKNOWN bucket -- the recall-safe
    set the caller must surface, not discard. not_applicable is the provable true-negative set."""
    out = {"affected": [], "open_proof_gap": [], "not_applicable": []}
    for r in records:
        r = classify_record(r)
        if r["applicable"] == AFFECTED:
            out["affected"].append(r)
        elif r["applicable"] == UNKNOWN:
            out["open_proof_gap"].append(r)
        else:
            out["not_applicable"].append(r)
    return out


def selftest():
    # --- version parse + compare ---
    assert parse_version("1.2.3") == ((1, 2, 3), "")
    assert parse_version("v2.4.58") == ((2, 4, 58), "")          # go-style 'v' tolerated
    assert parse_version("1.2.3+build7") == ((1, 2, 3), "")      # build metadata ignored
    assert parse_version("1.2.3-rc1") == ((1, 2, 3), "rc1")
    assert parse_version(None) is None and parse_version("") is None and parse_version("abc") is None
    assert compare(parse_version("1.2"), parse_version("1.2.0")) == 0      # zero-pad equality
    assert compare(parse_version("1.2.3"), parse_version("1.3.0")) == -1
    assert compare(parse_version("1.2.3"), parse_version("1.2.3-rc1")) == 1  # clean > pre-release
    assert compare(parse_version("1.3.0-rc1"), parse_version("1.2.3")) == 1  # pre-release still after prior release
    assert compare(parse_version("1.2.3-a"), parse_version("1.2.3-b")) is None  # ambiguous suffix

    def v(ver, rng, fixed=None):
        return applicability(ver, rng, fixed)[0]

    # --- the schema's own example: 3.5.0 is NOT in <3.4.0 (range decision, not substring) ---
    assert v("3.5.0", "<3.4.0") == NOT_AFFECTED
    assert v("3.3.0", "<3.4.0") == AFFECTED
    # exact
    assert v("6.4.2", "=6.4.2") == AFFECTED and v("6.4.3", "=6.4.2") == NOT_AFFECTED
    assert v("6.4.2", "==6.4.2") == AFFECTED
    # bounded AND band
    assert v("4.17.20", ">=4.0.0 <4.17.21") == AFFECTED
    assert v("4.17.21", ">=4.0.0 <4.17.21") == NOT_AFFECTED
    assert v("3.9.0", ">=4.0.0 <4.17.21") == NOT_AFFECTED
    # OR bands (||)
    assert v("1.5.0", "<1.0.0 || >=2.0.0") == NOT_AFFECTED
    assert v("2.5.0", "<1.0.0 || >=2.0.0") == AFFECTED
    assert v("0.9.0", "<1.0.0 || >=2.0.0") == AFFECTED
    # bare plain version in a band means '='
    assert v("1.4.1", "1.4.1") == AFFECTED and v("1.4.2", "1.4.1") == NOT_AFFECTED
    # zero-padding across clause bounds
    assert v("1.2", ">=1.2.0") == AFFECTED and v("1.2", ">1.2.0") == NOT_AFFECTED

    # --- fixed_version gate (patched wins over an affected-range match) ---
    assert v("2.6.3", ">=2.0.0 <2.6.3", "2.6.3") == NOT_AFFECTED     # provably patched
    assert v("2.6.2", ">=2.0.0 <2.6.3", "2.6.3") == AFFECTED
    assert v("1.0.0", "", "1.2.0") == AFFECTED                        # range-less: affected = < fixed
    assert v("1.3.0", "", "1.2.0") == NOT_AFFECTED
    assert v("1.2.0", "", "1.2.0") == NOT_AFFECTED                    # == fixed => patched

    # --- fail-closed UNKNOWN (open-proof-gap), never a silent drop ---
    assert v(None, "<3.4.0") == UNKNOWN                               # version not pinned
    assert v("abc", "<3.4.0") == UNKNOWN                              # version unparseable
    assert v("1.2.3", "") == UNKNOWN                                  # no range, no fixed
    assert v("1.2.3", "garbage!!") == UNKNOWN                         # unparseable range
    assert v("1.2.3-beta", ">=1.2.3-alpha") == UNKNOWN               # ambiguous suffix -> undecidable
    # a band with one unknown clause and no provably-false clause is UNKNOWN, not AFFECTED/NOT_AFFECTED
    assert v("1.2.3-beta", ">=1.0.0 <1.2.3-zzz") == UNKNOWN

    # --- gate() partitions and NEVER drops ---
    recs = [
        {"cve": "CVE-A", "component": "x", "version": "4.17.20", "affected_range": ">=4.0.0 <4.17.21"},  # affected
        {"cve": "CVE-B", "component": "x", "version": "5.0.0", "affected_range": ">=4.0.0 <4.17.21"},    # not
        {"cve": "CVE-C", "component": "x", "affected_range": "<3.4.0"},                                  # no version -> unknown
    ]
    g = gate(recs)
    assert [r["cve"] for r in g["affected"]] == ["CVE-A"]
    assert [r["cve"] for r in g["not_applicable"]] == ["CVE-B"]
    assert [r["cve"] for r in g["open_proof_gap"]] == ["CVE-C"]
    assert len(g["affected"]) + len(g["not_applicable"]) + len(g["open_proof_gap"]) == len(recs)  # nothing dropped
    assert all("applicable_reason" in r for bucket in g.values() for r in bucket)

    print("cve_applicable.py selftest: OK (range-match verdict affected/not_affected/unknown; "
          "fail-closed unknown=open-proof-gap, never a silent drop; fixed_version patch-gate; OR bands)")
    return 0


_EXIT = {AFFECTED: 0, UNKNOWN: 3, NOT_AFFECTED: 4}


def _load_records(path):
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if isinstance(data, dict):  # tolerate {cves|entries:[...]} (the cve_intel.json shape)
        data = data.get("cves") or data.get("entries") or []
    if not isinstance(data, list):
        sys.exit("[!] --gate input must be a JSON list of CVE records (or a {cves|entries:[...]} object)")
    return [r for r in data if isinstance(r, dict)]


def main():
    ap = argparse.ArgumentParser(description="Deterministic CVE version-applicability gate (range-match a "
                                             "detected version against a CVE affected_range).")
    ap.add_argument("--check", nargs=2, metavar=("VERSION", "AFFECTED_RANGE"),
                    help="decide one version vs one affected_range; prints the verdict")
    ap.add_argument("--fixed", metavar="FIXED_VERSION", help="optional first-fixed version (with --check)")
    ap.add_argument("--gate", metavar="CVES_JSON", help="a JSON list of CVE records to partition")
    ap.add_argument("--json", action="store_true", dest="as_json", help="machine-readable output for --gate")
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args()

    if args.selftest:
        return selftest()

    if args.check:
        version, rng = args.check
        verdict, reason = applicability(version, rng, args.fixed)
        label = {AFFECTED: "AFFECTED", NOT_AFFECTED: "NOT AFFECTED", UNKNOWN: "UNKNOWN (open-proof-gap)"}[verdict]
        print(f"{label}: {version} vs '{rng}'" + (f" (fixed {args.fixed})" if args.fixed else ""))
        print(f"    reason: {reason}")
        if verdict == UNKNOWN:
            print("    [i] carry as an open-proof-gap -- surfaced, NOT dropped (cve-intelligence verify.md recall rule)")
        return _EXIT[verdict]

    if args.gate:
        g = gate(_load_records(args.gate))
        if args.as_json:
            print(json.dumps(g, indent=2))
            return 0
        tot = sum(len(v) for v in g.values())
        print(f"# CVE applicability gate ({tot} records: "
              f"{len(g['affected'])} affected, {len(g['not_applicable'])} not-applicable, "
              f"{len(g['open_proof_gap'])} open-proof-gap)")
        for bucket, rows in (("AFFECTED", g["affected"]),
                             ("OPEN-PROOF-GAP", g["open_proof_gap"]),
                             ("NOT-APPLICABLE", g["not_applicable"])):
            for r in rows:
                cid = r.get("cve") or r.get("id") or "?"
                comp = r.get("component", "")
                ver = r.get("version", "?")
                print(f"  {bucket:<15} {cid:<18} {comp}@{ver:<12} [{r.get('affected_range','')}] "
                      f"-- {r['applicable_reason']}")
        if g["open_proof_gap"]:
            print("\n[i] open-proof-gap rows are NOT dropped: surface them (version unpinnable / range "
                  "undecidable), per the cve-intelligence recall rule.")
        return 0

    ap.error("need --check VERSION RANGE, --gate CVES_JSON, or --selftest")


if __name__ == "__main__":
    sys.exit(main())
