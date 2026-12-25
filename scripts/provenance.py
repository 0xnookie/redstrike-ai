#!/usr/bin/env python3
"""provenance.py -- launcher-signed, export-verifiable provenance for an engagement.

trust fix: verdicts, the model ledger, and dispatch records were plain files inside the engagement
directory that any agent/script could write or edit. This module emits Ed25519-signed receipts under
``runtime/provenance/`` that bind:

  * each executor dispatch (role, model, source, engine, session, prompt/invocation hashes, timestamp);
  * each model-ledger entry (dispatcher-attested, not self-reported);
  * each reviewer verdict file (``reviews/<id>.verdict.json``, secondary verdicts,
    ``runtime/exhaustion_review.json``, recall-audit verdict) to the hash of the verdict, the reviewer
    model, the hash of the reviewer's prompt (its ``.claude/agents/<name>.md`` definition), the hash
    of the referenced evidence, the engine invocation(s), and a timestamp;
  * a close-time signed manifest over every receipt file, so deleting/altering receipts is detectable.

Signing uses pure-stdlib Ed25519 (no third-party dependency; RFC 8032 test vector in ``--selftest``).
The private key is a 32-byte seed stored OUTSIDE the engagement directory (default
``~/.redstrike/provenance/ed25519.key``; override with ``REDSTRIKE_PROVENANCE_KEY``), so an artifact
written inside the engagement cannot mint a valid receipt. Any client can verify offline with the
public key embedded in each receipt (``--verify`` / ``verify_engagement``).

Stdlib only. CLI:
  python scripts/provenance.py --attest --engagement <dir> [--repo <repo>]
  python scripts/provenance.py --verify --engagement <dir> [--json]
  python scripts/provenance.py --selftest
"""
from __future__ import annotations

import argparse
import datetime as _dt
import hashlib
import json
import os
import re
import secrets
import sys
from pathlib import Path

try:
    from atomicio import atomic_write
except ImportError:  # pragma: no cover - only under path-based loading without scripts/ on sys.path
    import importlib.util as _ilu
    _aspec = _ilu.spec_from_file_location("atomicio", str(Path(__file__).resolve().parent / "atomicio.py"))
    _amod = _ilu.module_from_spec(_aspec)
    _aspec.loader.exec_module(_amod)
    atomic_write = _amod.atomic_write

REPO_ROOT = Path(__file__).resolve().parent.parent
SCHEMA_VERSION = 1
PROV_DIR = "runtime/provenance"
RECEIPTS_DIR = "runtime/provenance/receipts"
MANIFEST_REL = "runtime/provenance/manifest.json"
PUBKEY_REL = "runtime/provenance/pubkey.txt"
ALG = "ed25519"
KEY_ENV = "REDSTRIKE_PROVENANCE_KEY"

# =================================================================================================
# Pure-stdlib Ed25519 (RFC 8032). 32-byte seed -> 32-byte public key; 64-byte signature.
# =================================================================================================
_P = 2 ** 255 - 19
_L = 2 ** 252 + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_I = pow(2, (_P - 1) // 4, _P)
_BX = 15112221349535400772501151409588531511454012693041857206046113283949847762202
_BY = 46316835694926478169428394003475163141307993866256225615783033603165251855960
_B = (_BX, _BY, 1, (_BX * _BY) % _P)


def _sha512(b: bytes) -> bytes:
    return hashlib.sha512(b).digest()


def _xrecover(y: int) -> int:
    xx = (y * y - 1) * pow(_D * y * y + 1, _P - 2, _P) % _P
    x = pow(xx, (_P + 3) // 8, _P)
    if (x * x - xx) % _P != 0:
        x = x * _I % _P
    if x % 2 != 0:
        x = _P - x
    return x


def _ed_add(p1, p2):
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = (y1 - x1) * (y2 - x2) % _P
    b = (y1 + x1) * (y2 + x2) % _P
    c = 2 * t1 * t2 * _D % _P
    d = 2 * z1 * z2 % _P
    e = (b - a) % _P
    f = (d - c) % _P
    g = (d + c) % _P
    h = (b + a) % _P
    return (e * f % _P, g * h % _P, f * g % _P, e * h % _P)


def _ed_mul(s: int, pt):
    q = (0, 1, 1, 0)
    while s > 0:
        if s & 1:
            q = _ed_add(q, pt)
        pt = _ed_add(pt, pt)
        s >>= 1
    return q


def _ed_encode(pt) -> bytes:
    x, y, z, _t = pt
    zi = pow(z, _P - 2, _P)
    x = x * zi % _P
    y = y * zi % _P
    out = bytearray(y.to_bytes(32, "little"))
    out[31] |= (x & 1) << 7
    return bytes(out)


def _ed_decode(b: bytes):
    if len(b) != 32:
        return None
    y = int.from_bytes(b, "little") & ((1 << 255) - 1)
    if y >= _P:
        return None
    x = _xrecover(y)
    if (x & 1) != (b[31] >> 7):
        x = _P - x
    pt = (x, y, 1, (x * y) % _P)
    # on-curve check
    if (-x * x + y * y - 1 - _D * x * x * y * y) % _P != 0:
        return None
    return pt


def _ed_equal(p1, p2) -> bool:
    x1, y1, z1, _ = p1
    x2, y2, z2, _ = p2
    return (x1 * z2 - x2 * z1) % _P == 0 and (y1 * z2 - y2 * z1) % _P == 0


def ed25519_public_key(seed: bytes) -> bytes:
    if len(seed) != 32:
        raise ValueError("ed25519 seed must be 32 bytes")
    h = _sha512(seed)
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return _ed_encode(_ed_mul(a, _B))


def ed25519_sign(seed: bytes, msg: bytes) -> bytes:
    if len(seed) != 32:
        raise ValueError("ed25519 seed must be 32 bytes")
    h = _sha512(seed)
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    prefix = h[32:]
    r = int.from_bytes(_sha512(prefix + msg), "little") % _L
    r_enc = _ed_encode(_ed_mul(r, _B))
    pub = _ed_encode(_ed_mul(a, _B))
    k = int.from_bytes(_sha512(r_enc + pub + msg), "little") % _L
    s = (r + k * a) % _L
    return r_enc + s.to_bytes(32, "little")


def ed25519_verify(pub: bytes, msg: bytes, sig: bytes) -> bool:
    try:
        if len(pub) != 32 or len(sig) != 64:
            return False
        r_pt = _ed_decode(sig[:32])
        a_pt = _ed_decode(pub)
        if r_pt is None or a_pt is None:
            return False
        s = int.from_bytes(sig[32:], "little")
        if s >= _L:
            return False
        k = int.from_bytes(_sha512(sig[:32] + pub + msg), "little") % _L
        lhs = _ed_mul(s, _B)
        rhs = _ed_add(r_pt, _ed_mul(k, a_pt))
        return _ed_equal(lhs, rhs)
    except Exception:
        return False


# =================================================================================================
# Keys + canonical envelope helpers
# =================================================================================================
def default_key_path() -> Path:
    env = os.environ.get(KEY_ENV, "").strip()
    if env:
        return Path(env).expanduser()
    return Path.home() / ".redstrike" / "provenance" / "ed25519.key"


def load_or_create_seed(key_path=None) -> bytes:
    """Load the 32-byte Ed25519 seed, creating it (0600) on first use. Stored outside the engagement."""
    p = Path(key_path).expanduser() if key_path else default_key_path()
    if p.is_file():
        raw = p.read_text(encoding="utf-8").strip()
        try:
            seed = bytes.fromhex(raw)
        except ValueError as e:
            raise ValueError(f"provenance key {p} is not valid hex") from e
        if len(seed) != 32:
            raise ValueError(f"provenance key {p} must be 32 bytes (64 hex chars)")
        return seed
    seed = secrets.token_bytes(32)
    p.parent.mkdir(parents=True, exist_ok=True)
    atomic_write(p, seed.hex() + "\n")
    try:
        os.chmod(p, 0o600)
    except OSError:
        pass
    return seed


def _utcnow() -> str:
    return _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def canonical_json(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _model_family(model) -> str:
    if not model:
        return ""
    s = str(model).strip().lower()
    if not s:
        return ""
    for tok in ("opus", "sonnet", "haiku"):
        if tok in s:
            return tok
    return re.sub(r"[^a-z]+", "-", re.sub(r"[0-9]+", "", s)).strip("-") or s


def _vendor_of(model) -> str:
    """Normalize a model string to its vendor token (mirrors scripts/model_ledger.vendor_of).

    Kept local so provenance.py stays importable without model_ledger (model_ledger imports this module).
    The taxonomy: claude/opus/sonnet/haiku -> anthropic; a provider slug before '/' wins; a deepseek token
    -> deepseek; otherwise a digit-stripped token or 'unknown'."""
    if not model:
        return ""
    s = str(model).strip().lower()
    if not s:
        return ""
    if "claude" in s or any(tok in s for tok in ("opus", "sonnet", "haiku")):
        return "anthropic"
    if "deepseek" in s:
        return "deepseek"
    if "/" in s:
        return s.split("/", 1)[0].strip() or "unknown"
    return "unknown"


def sign_envelope(kind: str, payload: dict, *, key_path=None) -> dict:
    seed = load_or_create_seed(key_path)
    pub = ed25519_public_key(seed)
    sig = ed25519_sign(seed, canonical_json(payload))
    return {
        "v": SCHEMA_VERSION,
        "kind": kind,
        "alg": ALG,
        "pubkey": pub.hex(),
        "payload": payload,
        "sig": sig.hex(),
    }


def verify_envelope(env: dict) -> tuple[bool, str]:
    """(ok, error) for one signed envelope. Pure; never raises."""
    try:
        if not isinstance(env, dict):
            return False, "envelope is not an object"
        if env.get("alg") != ALG:
            return False, f"unsupported alg {env.get('alg')!r}"
        pub = bytes.fromhex(str(env.get("pubkey") or ""))
        sig = bytes.fromhex(str(env.get("sig") or ""))
        payload = env.get("payload")
        if not isinstance(payload, dict):
            return False, "payload is not an object"
        if not ed25519_verify(pub, canonical_json(payload), sig):
            return False, "signature does not verify"
        return True, ""
    except Exception as e:  # noqa: BLE001
        return False, f"malformed envelope ({type(e).__name__})"


# =================================================================================================
# Ledger-entry attestation (called by scripts/model_ledger.py)
# =================================================================================================
def _entry_body(entry: dict) -> dict:
    return {k: v for k, v in entry.items() if k != "attestation"}


def attest_entry(entry: dict, *, key_path=None) -> dict:
    """Return an attestation block binding a model-ledger entry's canonical body."""
    seed = load_or_create_seed(key_path)
    pub = ed25519_public_key(seed)
    sig = ed25519_sign(seed, canonical_json(_entry_body(entry)))
    return {"alg": ALG, "pubkey": pub.hex(), "sig": sig.hex()}


def verify_entry(entry: dict) -> bool:
    try:
        att = entry.get("attestation")
        if not isinstance(att, dict) or att.get("alg") != ALG:
            return False
        pub = bytes.fromhex(str(att.get("pubkey") or ""))
        sig = bytes.fromhex(str(att.get("sig") or ""))
        return ed25519_verify(pub, canonical_json(_entry_body(entry)), sig)
    except Exception:
        return False


# =================================================================================================
# Receipt emission
# =================================================================================================
def receipts_dir(eng) -> Path:
    return Path(eng) / RECEIPTS_DIR


def _write_receipt(eng, filename: str, envelope: dict) -> Path:
    d = receipts_dir(eng)
    d.mkdir(parents=True, exist_ok=True)
    out = d / filename
    atomic_write(out, json.dumps(envelope, indent=2, sort_keys=True) + "\n")
    return out


def _safe_seq_name(prefix: str) -> str:
    ts = _dt.datetime.now(_dt.timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    return f"{prefix}-{ts}-{secrets.token_hex(4)}.json"


def emit_dispatch(eng, *, role: str, model: str, source=None, agent_id=None, category=None,
                  engine=None, session_id=None, prompt_sha256=None, invocation_sha256=None,
                  key_path=None) -> dict:
    """Emit + persist a signed dispatch receipt. Best-effort wrapper callers use via emit_dispatch_safe."""
    payload = {
        "ts": _utcnow(),
        "engagement": Path(eng).name,
        "role": str(role or ""),
        "category": category,
        "model": str(model or ""),
        "model_family": _model_family(model),
        "source": source,
        "agent_id": agent_id,
        "engine": engine,
        "session_id": session_id,
        "prompt_sha256": prompt_sha256,
        "invocation_sha256": invocation_sha256,
    }
    env = sign_envelope("dispatch", payload, key_path=key_path)
    _write_receipt(eng, _safe_seq_name("dispatch"), env)
    return env


def emit_dispatch_safe(eng, **kwargs):
    """Non-raising dispatch emitter for the runloop hot path (a receipt failure never breaks a hunt)."""
    try:
        if not str(kwargs.get("model") or "").strip():
            return None
        return emit_dispatch(eng, **kwargs)
    except Exception:  # noqa: BLE001
        return None


# =================================================================================================
# Toolbox-execution + egress-lifecycle receipts (Phase 4: the container toolbox)
# =================================================================================================
# Commands executed through the hardened container toolbox (cli/redstrike_cli/shell_session.py) and
# the per-engagement egress boundary provisioned for it previously left no SIGNED trail -- only the
# shell session's own runtime/shell_log.jsonl (an in-engagement, unsigned file). These emitters fold
# both into the launcher-signed receipt stream under runtime/provenance/receipts/, so the existing
# --attest manifest and --verify cover them like dispatch/verdict receipts. Callers MUST use the
# *_safe wrappers on the hot path -- a provenance failure must never break command execution or
# teardown (mirrors emit_dispatch_safe). NO SECRET VALUES: the command is bound by SHA-256 plus a
# redacted/truncated string the caller prepares (the raw command never reaches this module).
def emit_toolbox_exec(eng, *, session_id=None, mode="container", container=None,
                      command_sha256=None, command_redacted=None, targets=None,
                      gate_decision=None, status=None, exit_code=None, action=None,
                      interactive=None, host=None, key_path=None) -> dict:
    """Emit + persist a signed ``toolbox-exec`` receipt for ONE command confirmed run through a
    container toolbox session. Binds the engagement/session/container, the command SHA-256 + a
    redacted/truncated command string (NEVER the raw command/secret), the extracted target host(s),
    the gate decision, the exit/status, a timestamp and the operator host."""
    payload = {
        "ts": _utcnow(),
        "engagement": Path(eng).name,
        "session_id": session_id,
        "mode": str(mode or ""),
        "action": action,
        "container": container,
        "command_sha256": command_sha256,
        "command_redacted": command_redacted,
        "targets": list(targets or []),
        "gate_decision": gate_decision,
        "status": status,
        "exit_code": exit_code,
        "interactive": interactive,
        "host": host,
    }
    env = sign_envelope("toolbox-exec", payload, key_path=key_path)
    _write_receipt(eng, _safe_seq_name("toolbox-exec"), env)
    return env


def emit_toolbox_exec_safe(eng, **kwargs):
    """Non-raising ``toolbox-exec`` emitter for the shell hot path (a receipt failure never breaks a
    command). A command SHA-256 is required (nothing to attest without it)."""
    try:
        if not str(kwargs.get("command_sha256") or "").strip():
            return None
        return emit_toolbox_exec(eng, **kwargs)
    except Exception:  # noqa: BLE001
        return None


def emit_egress_event(eng, *, event=None, container=None, network=None, table=None,
                      subnet=None, allowlist_digest=None, allowed_count=None, enforced=None,
                      override=None, reason=None, detail=None, operator=None, host=None,
                      key_path=None) -> dict:
    """Emit + persist a signed ``egress-event`` receipt for one point in the container egress
    lifecycle (``event`` in provision | teardown | override | disabled). Binds the engagement, the
    container/network/nft-table name, the resolved allowlist DIGEST (a hash, not the full list), and
    whether egress was ENFORCED vs OVERRIDDEN -- so the network boundary a container ran under is on
    the signed engagement record."""
    payload = {
        "ts": _utcnow(),
        "engagement": Path(eng).name,
        "event": str(event or ""),
        "container": container,
        "network": network,
        "table": table,
        "subnet": subnet,
        "allowlist_digest": allowlist_digest,
        "allowed_count": allowed_count,
        "enforced": enforced,
        "override": override,
        "reason": reason,
        "detail": detail,
        "operator": operator,
        "host": host,
    }
    env = sign_envelope("egress-event", payload, key_path=key_path)
    _write_receipt(eng, _safe_seq_name("egress-event"), env)
    return env


def emit_egress_event_safe(eng, **kwargs):
    """Non-raising ``egress-event`` emitter (an egress receipt failure never breaks provision or
    teardown). An ``event`` is required."""
    try:
        if not str(kwargs.get("event") or "").strip():
            return None
        return emit_egress_event(eng, **kwargs)
    except Exception:  # noqa: BLE001
        return None


# =================================================================================================
# Verdict attestation
# =================================================================================================
_VERDICT_GLOBS = (
    "reviews/*.verdict.json",
    "*/reviews/*.verdict.json",
    "reviews/*.secondary.verdict.json",
    "*/reviews/*.secondary.verdict.json",
)


def _verdict_file_id(rel: str) -> str:
    """Finding/engagement id from an engagement-relative verdict path."""
    name = Path(rel).name
    if rel.endswith("runtime/exhaustion_review.json"):
        return "exhaustion"
    for suffix in (".secondary.verdict.json", ".verdict.json"):
        if name.endswith(suffix):
            return name[: -len(suffix)]
    return Path(rel).stem


def _all_verdict_files(eng: Path) -> list[Path]:
    seen, out = set(), []
    for pat in _VERDICT_GLOBS:
        for p in sorted(eng.glob(pat)):
            r = p.resolve()
            if r not in seen and p.is_file():
                seen.add(r)
                out.append(p)
    ex = eng / "runtime" / "exhaustion_review.json"
    if ex.is_file() and ex.resolve() not in seen:
        seen.add(ex.resolve())
        out.append(ex)
    return sorted(out, key=lambda p: p.relative_to(eng).as_posix())


def _load_json(path: Path):
    try:
        d = json.loads(path.read_text(encoding="utf-8"))
        return d if isinstance(d, dict) else {}
    except Exception:
        return {}


def _findings_docs(eng: Path) -> list[Path]:
    out = []
    root = eng / "findings.json"
    if root.is_file():
        out.append(root)
    out.extend(sorted(eng.glob("*/findings.json")))
    cons = eng / "report" / "findings_consolidated.json"
    if cons.is_file():
        out.append(cons)
    # per-skill copies can be nested one deeper too
    out.extend(sorted(eng.glob("*/*/findings.json")))
    seen, uniq = set(), []
    for p in out:
        r = p.resolve()
        if r not in seen:
            seen.add(r)
            uniq.append(p)
    return uniq


def _iter_findings(doc):
    if isinstance(doc, list):
        return [f for f in doc if isinstance(f, dict)]
    if isinstance(doc, dict):
        return [f for f in (list(doc.get("findings") or []) + list(doc.get("attack_chains") or []))
                if isinstance(f, dict)]
    return []


def _resolve_evidence_ref(eng: Path, ref: str, base_dir: Path):
    if not ref:
        return None
    p = Path(str(ref))
    cands = [p] if p.is_absolute() else [eng / str(ref), base_dir / str(ref), eng / "evidence" / str(ref)]
    for c in cands:
        try:
            if c.is_file():
                return c
        except OSError:
            continue
    return None


def _read_findings_doc(path: Path):
    """Parse a findings document that may be a bare LIST or a {findings, attack_chains} object."""
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001
        return None


def _finding_docs_for(eng: Path, finding_id: str):
    """Yield (findings_file, finding_obj) pairs matching finding_id across all findings layouts."""
    for ff in _findings_docs(eng):
        doc = _read_findings_doc(ff)
        if doc is None:
            continue
        for f in _iter_findings(doc):
            if str(f.get("id") or "") == str(finding_id):
                yield ff, f


def evidence_seal_sha256(eng: Path) -> str | None:
    """The sealed evidence-vault digest (evidence/manifest.json time_anchor.manifest_digest, else the raw
    file sha256), or None when the vault was never sealed. Binds verdict receipts to the evidence seal."""
    try:
        mp = Path(eng) / "evidence" / "manifest.json"
        if not mp.is_file():
            return None
        doc = _load_json(mp)
        anchor = doc.get("time_anchor") if isinstance(doc, dict) else None
        if isinstance(anchor, dict) and isinstance(anchor.get("manifest_digest"), str) and anchor["manifest_digest"]:
            return anchor["manifest_digest"]
        return sha256_file(mp)
    except Exception:  # noqa: BLE001
        return None


def evidence_digest_for(eng: Path, finding_id: str) -> str:
    """sha256 over the canonical sorted [{ref, sha256}] list of EVERY artifact a finding cites: its main
    `evidence[]` refs PLUS the `positive_poc.evidence_refs` and `negative_control.evidence_refs` (contract),
    plus the evidence-vault seal digest when the vault was sealed (`__evidence_seal__`). So a verdict receipt
    binds the reviewer's decision to the positive proof, the negative control, AND the evidence seal (not only
    the legacy evidence[] list). Hash of "[]" when the finding has no refs; never raises."""
    items: dict[str, str] = {}
    try:
        for ff, f in _finding_docs_for(eng, finding_id):
            for ev in (f.get("evidence") or []):
                if not isinstance(ev, dict):
                    continue
                ref = ev.get("ref")
                fp = _resolve_evidence_ref(eng, ref, ff.parent)
                if fp is not None:
                    items[str(ref)] = sha256_file(fp)
                elif isinstance(ev.get("sha256"), str):
                    items[str(ref)] = ev["sha256"]
            for block_key, prefix in (("positive_poc", "positive_poc"), ("negative_control", "negative_control")):
                blk = f.get(block_key)
                if not isinstance(blk, dict):
                    continue
                refs = blk.get("evidence_refs")
                if not isinstance(refs, list):
                    continue
                for ref in refs:
                    if not isinstance(ref, str) or not ref.strip():
                        continue
                    fp = _resolve_evidence_ref(eng, ref, ff.parent)
                    if fp is not None:
                        items[f"{prefix}:{ref}"] = sha256_file(fp)
                    else:
                        items[f"{prefix}:{ref}"] = "MISSING"
        seal = evidence_seal_sha256(eng)
        if seal:
            items["__evidence_seal__"] = seal
        canon = [{"ref": k, "sha256": items[k]} for k in sorted(items)]
        return sha256_bytes(canonical_json(canon))
    except Exception:  # noqa: BLE001
        return hashlib.sha256(b"").hexdigest()


def contract_digest_for(eng: Path, finding_id: str) -> dict:
    """Canonical sha256 of the finding's contract blocks (positive_poc, negative_control,
    expected_vs_observed) plus cvss_vector; None for an absent block. Binds a reviewer verdict receipt to the
    exact negative control and expected-vs-observed claim it reviewed."""
    out = {"negative_control_sha256": None, "positive_poc_sha256": None,
           "expected_vs_observed_sha256": None, "cvss_vector_sha256": None}
    try:
        for _ff, f in _finding_docs_for(eng, finding_id):
            for key, out_key in (("negative_control", "negative_control_sha256"),
                                 ("positive_poc", "positive_poc_sha256"),
                                 ("expected_vs_observed", "expected_vs_observed_sha256")):
                blk = f.get(key)
                if blk is not None:
                    out[out_key] = sha256_bytes(canonical_json(blk))
            vec = f.get("cvss_vector")
            if isinstance(vec, str) and vec.strip():
                out["cvss_vector_sha256"] = sha256_bytes(vec.strip().encode("utf-8"))
    except Exception:  # noqa: BLE001
        pass
    return out


def _reviewer_dispatch_binding(eng: Path, reviewer: str) -> dict:
    """Bind a reviewer verdict to the dispatcher-attested model-ledger entries for that reviewer and to any
    reviewer-role dispatch receipts. `model_ledger_entry_sha256` is the canonical body hash of each matching
    ledger entry (without its attestation field), so a verdict receipt proves WHICH attested model identity
    produced the review rather than a self-reported model string."""
    entries = []
    try:
        led = _load_json(eng / "runtime" / "model_ledger.json")
        entries = led.get("entries") if isinstance(led.get("entries"), list) else []
    except Exception:  # noqa: BLE001
        entries = []
    matched = []
    for e in entries:
        if not isinstance(e, dict):
            continue
        role = str(e.get("role") or "")
        agent_id = str(e.get("agent_id") or "")
        if reviewer and agent_id == reviewer:
            matched.append(e)
        elif reviewer in ("exhaustion-adversary", "recall-audit") and role == "exhaustion-adversary":
            matched.append(e)
        elif reviewer == "adversarial-verify" and role == "secondary-review":
            matched.append(e)
    if not matched and reviewer:
        # fallback: a reviewer-role entry whose agent_id is absent (legacy ledger) still counts as a binding
        for e in entries:
            if isinstance(e, dict) and str(e.get("role") or "") in ("reviewer", "secondary-review", "exhaustion-adversary") \
                    and not e.get("agent_id"):
                matched.append(e)
    hashes = sorted({sha256_bytes(canonical_json(_entry_body(e))) for e in matched})
    # reviewer-role dispatch receipts (emit_dispatch may be called for reviewer roles on future paths)
    rec_ids = []
    try:
        for p in sorted(receipts_dir(eng).glob("dispatch-*.json")):
            env = _load_json(p)
            payload = env.get("payload") if isinstance(env, dict) else None
            if not isinstance(payload, dict):
                continue
            role = str(payload.get("role") or "")
            if role in ("reviewer", "secondary-review", "exhaustion-adversary") or (
                    reviewer and str(payload.get("agent_id") or "") == reviewer):
                rec_ids.append(p.name)
    except Exception:  # noqa: BLE001
        pass
    return {
        "reviewer": reviewer,
        "model_ledger_entry_sha256": hashes,
        "dispatch_receipt_ids": rec_ids,
        "dispatch_digest": sha256_bytes(canonical_json(rec_ids)),
    }


def _reviewer_model(eng: Path, reviewer: str, repo: Path | None) -> str | None:
    """Resolve the reviewer model from model_ledger (agent_id match / role fallback), else the agent
    frontmatter pin. Pure read; returns None when unknown."""
    try:
        led = _load_json(eng / "runtime" / "model_ledger.json")
        entries = led.get("entries") if isinstance(led.get("entries"), list) else []
        for e in entries:
            if not isinstance(e, dict):
                continue
            if reviewer and str(e.get("agent_id") or "") == reviewer and e.get("model"):
                return str(e["model"])
        if reviewer == "exhaustion-adversary":
            for e in reversed(entries):
                if isinstance(e, dict) and e.get("role") == "exhaustion-adversary" and e.get("model"):
                    return str(e["model"])
        if reviewer == "adversarial-verify":
            for e in reversed(entries):
                if isinstance(e, dict) and e.get("role") == "secondary-review" and e.get("model"):
                    return str(e["model"])
        for e in reversed(entries):
            if isinstance(e, dict) and e.get("role") in ("reviewer", "secondary-review") and e.get("model"):
                if reviewer.endswith("-verify"):
                    return str(e["model"])
        # frontmatter pin fallback
        if repo:
            ap = Path(repo) / ".claude" / "agents" / f"{reviewer}.md"
            if ap.is_file():
                for line in ap.read_text(encoding="utf-8", errors="replace").splitlines():
                    m = re.match(r"^\s*model\s*:\s*(.+?)\s*$", line, re.IGNORECASE)
                    if m:
                        return m.group(1).strip().strip('"').strip("'") or None
    except Exception:  # noqa: BLE001
        pass
    return None


def _reviewer_prompt_sha(repo: Path | None, reviewer: str) -> str | None:
    if not repo or not reviewer:
        return None
    try:
        ap = Path(repo) / ".claude" / "agents" / f"{reviewer}.md"
        if ap.is_file():
            return sha256_file(ap)
    except Exception:  # noqa: BLE001
        pass
    return None


def _dispatch_binding(eng: Path) -> dict:
    """Bind a verdict to the engine invocation context: session id + canonical digest over the dispatch
    receipts present at attestation time."""
    session_id = None
    sf = eng / "runtime" / "session.json"
    if sf.is_file():
        try:
            session_id = json.loads(sf.read_text(encoding="utf-8")).get("session_id")
        except Exception:
            session_id = None
    ids = []
    try:
        for p in sorted(receipts_dir(eng).glob("dispatch-*.json")):
            env = _load_json(p)
            payload = env.get("payload") if isinstance(env, dict) else None
            if isinstance(payload, dict) and payload.get("role") == "executor":
                ids.append(p.name)
    except Exception:
        pass
    return {
        "session_id": session_id,
        "dispatch_receipt_ids": ids,
        "dispatch_digest": sha256_bytes(canonical_json(ids)),
    }


def attest_verdict_files(eng, repo=None, *, key_path=None) -> list[dict]:
    """Sign one receipt per verdict file, binding verdict hash + reviewer model + reviewer prompt hash +
    evidence hash + engine invocation + timestamp. Deterministic filename per verdict path (idempotent;
    re-attestation overwrites the old receipt). Returns the envelopes written. Never raises."""
    written: list[dict] = []
    try:
        eng_p = Path(eng).resolve()
        repo_p = Path(repo).resolve() if repo else None
        binding = _dispatch_binding(eng_p)
        for vp in _all_verdict_files(eng_p):
            rel = vp.resolve().relative_to(eng_p).as_posix()
            raw = vp.read_bytes()
            data = _load_json(vp)
            reviewer = str(data.get("reviewer") or "").strip()
            if not reviewer:
                if rel.endswith("runtime/exhaustion_review.json"):
                    reviewer = "exhaustion-adversary"
                elif rel.endswith("recall_audit.verdict.json"):
                    reviewer = "recall-audit"
                else:
                    reviewer = _verdict_file_id(rel) + "-verify"
            finding_id = _verdict_file_id(rel)
            reviewer_model = _reviewer_model(eng_p, reviewer, repo_p)
            payload = {
                "ts": _utcnow(),
                "engagement": eng_p.name,
                "verdict_path": rel,
                "verdict_sha256": sha256_bytes(raw),
                "finding_id": finding_id,
                "reviewer": reviewer,
                "verdict": data.get("verdict"),
                "reviewer_model": reviewer_model,
                "reviewer_model_family": _model_family(reviewer_model),
                "reviewer_vendor": _vendor_of(reviewer_model),
                "reviewer_prompt_sha256": _reviewer_prompt_sha(repo_p, reviewer),
                "evidence_sha256": evidence_digest_for(eng_p, finding_id),
                "evidence_seal_sha256": evidence_seal_sha256(eng_p),
                "contract": contract_digest_for(eng_p, finding_id),
                "reviewer_dispatch": _reviewer_dispatch_binding(eng_p, reviewer),
                "engine_invocation": binding,
            }
            env = sign_envelope("verdict", payload, key_path=key_path)
            fname = f"verdict-{hashlib.sha256(rel.encode('utf-8')).hexdigest()[:24]}.json"
            _write_receipt(eng_p, fname, env)
            written.append(env)
    except Exception:  # noqa: BLE001 - best-effort; verification reports what is missing
        pass
    return written


def attest_engagement(eng, repo=None, *, key_path=None) -> dict:
    """Close-time finalization: attest every verdict file, ensure the pubkey is recorded, and write the
    signed manifest over all receipt files. Idempotent; never raises."""
    try:
        eng_p = Path(eng).resolve()
        seed = load_or_create_seed(key_path)
        pub = ed25519_public_key(seed)
        verdicts = attest_verdict_files(eng_p, repo=repo, key_path=key_path)
        prov = eng_p / PROV_DIR
        prov.mkdir(parents=True, exist_ok=True)
        pub_path = eng_p / PUBKEY_REL
        atomic_write(pub_path, pub.hex() + "\n")
        files = []
        for p in sorted(receipts_dir(eng_p).glob("*.json")):
            files.append({
                "file": f"{RECEIPTS_DIR}/{p.name}",
                "sha256": sha256_file(p),
            })
        payload = {
            "ts": _utcnow(),
            "engagement": eng_p.name,
            "receipt_count": len(files),
            "receipts": files,
            "receipts_digest": sha256_bytes(canonical_json(files)),
            "pubkey": pub.hex(),
        }
        env = sign_envelope("manifest", payload, key_path=key_path)
        atomic_write(eng_p / MANIFEST_REL, json.dumps(env, indent=2, sort_keys=True) + "\n")
        return {
            "engagement": eng_p.name,
            "receipts": len(files),
            "verdicts_attested": len(verdicts),
            "pubkey": pub.hex(),
            "manifest": MANIFEST_REL,
        }
    except Exception as e:  # noqa: BLE001
        return {"error": f"{type(e).__name__}: {e}"}


# =================================================================================================
# Verification (offline; uses each receipt's embedded public key)
# =================================================================================================
def verify_engagement(eng) -> dict:
    """Verify all receipts, the signed manifest, verdict-file coverage/immutability, and model-ledger
    attestations. Returns {present, ok, errors[], ...}. Never raises."""
    eng_p = Path(eng).resolve()
    rdir = receipts_dir(eng_p)
    mpath = eng_p / MANIFEST_REL
    result = {
        "present": False, "ok": True, "errors": [], "receipt_count": 0,
        "dispatch_count": 0, "verdict_count": 0, "toolbox_exec_count": 0,
        "egress_event_count": 0, "manifest_ok": None,
        "pubkey": None, "verdicts_covered": 0, "ledger_entries": 0, "ledger_attested": 0,
    }
    receipt_files = sorted(rdir.glob("*.json")) if rdir.is_dir() else []
    if not receipt_files and not mpath.is_file():
        return result
    result["present"] = True
    errors = []
    pubkeys = set()
    receipts = []
    for p in receipt_files:
        try:
            env = json.loads(p.read_text(encoding="utf-8"))
        except Exception as e:  # noqa: BLE001
            errors.append(f"receipt unreadable: {p.name} ({type(e).__name__})")
            continue
        ok, why = verify_envelope(env)
        if not ok:
            errors.append(f"receipt {p.name}: {why}")
            continue
        pubkeys.add(env.get("pubkey"))
        receipts.append((p, env))
    if len(pubkeys) > 1:
        errors.append("receipts carry more than one signing key (mixed provenance)")
    if pubkeys:
        result["pubkey"] = sorted(pubkeys)[0]
    by_kind = {}
    for _p, env in receipts:
        by_kind[env.get("kind")] = by_kind.get(env.get("kind"), 0) + 1
    result["receipt_count"] = len(receipts)
    result["dispatch_count"] = by_kind.get("dispatch", 0)
    result["verdict_count"] = by_kind.get("verdict", 0)
    result["toolbox_exec_count"] = by_kind.get("toolbox-exec", 0)
    result["egress_event_count"] = by_kind.get("egress-event", 0)

    # manifest: signed, lists every receipt file with matching sha256, no unlisted receipts
    if mpath.is_file():
        try:
            menv = json.loads(mpath.read_text(encoding="utf-8"))
        except Exception as e:  # noqa: BLE001
            menv = None
            errors.append(f"manifest unreadable ({type(e).__name__})")
        if isinstance(menv, dict):
            ok, why = verify_envelope(menv)
            if not ok:
                errors.append(f"manifest: {why}")
            else:
                mp = menv.get("payload") or {}
                if result["pubkey"] and menv.get("pubkey") and menv.get("pubkey") != result["pubkey"]:
                    errors.append("manifest signed by a different key than the receipts")
                listed = {}
                for item in (mp.get("receipts") or []):
                    if isinstance(item, dict) and item.get("file"):
                        listed[item["file"]] = item.get("sha256")
                actual = {f"{RECEIPTS_DIR}/{p.name}": sha256_file(p) for p in receipt_files}
                for rel, sha in listed.items():
                    if rel not in actual:
                        errors.append(f"manifest lists missing receipt {rel}")
                    elif actual[rel] != sha:
                        errors.append(f"receipt altered since manifest: {rel}")
                for rel in actual:
                    if rel not in listed:
                        errors.append(f"receipt not listed in manifest: {rel}")
                if mp.get("receipts_digest") != sha256_bytes(canonical_json(
                        [{"file": k, "sha256": listed[k]} for k in sorted(listed)])):
                    errors.append("manifest receipts_digest mismatch")
        result["manifest_ok"] = not any(e.startswith(("manifest", "receipt altered", "receipt not listed"))
                                        for e in errors)
    else:
        result["manifest_ok"] = False
        errors.append("signed provenance manifest missing (run attestation at close)")

    # verdict coverage: every current verdict file has a receipt whose sha matches; every attested verdict
    # file still exists and is unchanged
    receipt_by_verdict = {}
    for p, env in receipts:
        if env.get("kind") != "verdict":
            continue
        payload = env.get("payload") or {}
        vrel = payload.get("verdict_path")
        if vrel:
            receipt_by_verdict[vrel] = payload
    current = {}
    for vp in _all_verdict_files(eng_p):
        try:
            rel = vp.resolve().relative_to(eng_p).as_posix()
            current[rel] = sha256_file(vp)
        except Exception:
            continue
    for rel, sha in current.items():
        if rel not in receipt_by_verdict:
            errors.append(f"verdict file has no signed receipt: {rel}")
        elif receipt_by_verdict[rel].get("verdict_sha256") != sha:
            errors.append(f"verdict file altered since attestation: {rel}")
        else:
            result["verdicts_covered"] += 1
            payload = receipt_by_verdict[rel]
            fid = payload.get("finding_id")
            # provenance tightening: bind the verdict receipt to the finding's evidence/negative control,
            # the evidence seal, and the reviewer's attested model identity.
            if isinstance(payload.get("evidence_sha256"), str) and payload["evidence_sha256"]:
                if evidence_digest_for(eng_p, fid) != payload["evidence_sha256"]:
                    errors.append(f"verdict receipt for {rel}: evidence / negative-control digest changed "
                                  f"since attestation (finding {fid})")
            if "evidence_seal_sha256" in payload:
                if evidence_seal_sha256(eng_p) != payload.get("evidence_seal_sha256"):
                    errors.append(f"verdict receipt for {rel}: evidence-vault seal changed since attestation")
            if isinstance(payload.get("contract"), dict):
                cur_contract = contract_digest_for(eng_p, fid)
                for key in ("negative_control_sha256", "positive_poc_sha256",
                            "expected_vs_observed_sha256", "cvss_vector_sha256"):
                    if payload["contract"].get(key) != cur_contract.get(key):
                        errors.append(f"verdict receipt for {rel}: {key.replace('_sha256', '')} changed "
                                      f"since attestation (finding {fid})")
            pinned = payload.get("reviewer_dispatch")
            if isinstance(pinned, dict):
                cur_bind = _reviewer_dispatch_binding(eng_p, str(payload.get("reviewer") or ""))
                pinned_hashes = set(pinned.get("model_ledger_entry_sha256") or [])
                cur_hashes = set(cur_bind.get("model_ledger_entry_sha256") or [])
                if pinned_hashes and not (pinned_hashes & cur_hashes):
                    errors.append(f"verdict receipt for {rel}: reviewer model identity is no longer bound to "
                                  f"its attested model-ledger entry (reviewer {payload.get('reviewer')!r})")
                for rid in (pinned.get("dispatch_receipt_ids") or []):
                    if not (rdir / str(rid)).is_file():
                        errors.append(f"verdict receipt for {rel}: bound reviewer dispatch receipt missing: {rid}")
            rm = payload.get("reviewer_model")
            if isinstance(rm, str) and rm:
                cur_rm = _reviewer_model(eng_p, str(payload.get("reviewer") or ""), None)
                if cur_rm and cur_rm != rm:
                    errors.append(f"verdict receipt for {rel}: reviewer model identity drift "
                                  f"(attested {rm!r}, ledger/{cur_rm!r})")
    for rel in receipt_by_verdict:
        if rel not in current:
            errors.append(f"attested verdict file is missing: {rel}")

    # model ledger: every entry must carry a valid dispatcher attestation when provenance is present
    lp = eng_p / "runtime" / "model_ledger.json"
    if lp.is_file():
        try:
            led = json.loads(lp.read_text(encoding="utf-8"))
            entries = led.get("entries") if isinstance(led.get("entries"), list) else []
        except Exception:
            entries = []
            errors.append("model_ledger.json unreadable")
        result["ledger_entries"] = len(entries)
        for i, e in enumerate(entries):
            if not isinstance(e, dict):
                continue
            if verify_entry(e):
                result["ledger_attested"] += 1
                # ledger entry attested by a different key than the receipts is suspicious
                att_pub = (e.get("attestation") or {}).get("pubkey")
                if result["pubkey"] and att_pub and att_pub != result["pubkey"]:
                    errors.append(f"model_ledger entry {i} attested by a different key")
            else:
                errors.append(f"model_ledger entry {i} ({e.get('role')}/{e.get('agent_id') or '-'}) "
                              "is not dispatcher-attested (self-reported / unsigned)")

    result["errors"] = errors
    result["ok"] = not errors
    return result


def selftest() -> int:
    # RFC 8032 test vector 1 (empty message)
    seed = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    pub = ed25519_public_key(seed)
    assert pub.hex() == "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", pub.hex()
    sig = ed25519_sign(seed, b"")
    assert sig.hex() == ("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
                         "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"), sig.hex()
    assert ed25519_verify(pub, b"", sig)
    assert not ed25519_verify(pub, b"x", sig)
    bad = bytearray(sig)
    bad[0] ^= 1
    assert not ed25519_verify(pub, b"", bytes(bad))
    # second RFC 8032 vector (1-byte message 0x72) -- catches clamping/prefix bugs
    s2 = bytes.fromhex("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb")
    p2 = ed25519_public_key(s2)
    assert p2.hex() == "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", p2.hex()
    sg2 = ed25519_sign(s2, b"\x72")
    assert ed25519_verify(p2, b"\x72", sg2)
    print("provenance.py selftest: OK (RFC 8032 Ed25519 sign/verify/tamper)")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Launcher-signed provenance receipts (Ed25519, stdlib).")
    ap.add_argument("--engagement", help="engagement directory")
    ap.add_argument("--repo", default=str(REPO_ROOT), help="redstrike repo root (for reviewer prompt hashes)")
    ap.add_argument("--attest", action="store_true", help="attest verdict files + write signed manifest")
    ap.add_argument("--verify", action="store_true", help="verify receipts, manifest, verdicts, ledger")
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--json", action="store_true", dest="as_json")
    ap.add_argument("--key", default=None, help="override ed25519 key path (default: env or ~/.redstrike)")
    args = ap.parse_args(argv)
    if args.selftest:
        return selftest()
    if not args.engagement:
        ap.error("--engagement is required (or pass --selftest)")
    eng = Path(args.engagement)
    if not eng.is_dir():
        print(f"error: engagement dir not found: {eng}", file=sys.stderr)
        return 2
    if args.attest:
        res = attest_engagement(eng, repo=args.repo, key_path=args.key)
        if args.as_json:
            print(json.dumps(res, indent=2))
        else:
            print(f"provenance attested: {res.get('receipts', 0)} receipt(s), "
                  f"{res.get('verdicts_attested', 0)} verdict(s) -> {res.get('manifest', MANIFEST_REL)}")
        return 0 if "error" not in res else 1
    if args.verify:
        res = verify_engagement(eng)
        if args.as_json:
            print(json.dumps(res, indent=2))
        elif not res.get("present"):
            print("VERIFY: no provenance receipts (legacy engagement — nothing to verify)")
        elif res.get("ok"):
            print(f"VERIFY OK: {res['receipt_count']} receipt(s) ({res['dispatch_count']} dispatch, "
                  f"{res['verdict_count']} verdict, {res['toolbox_exec_count']} toolbox-exec, "
                  f"{res['egress_event_count']} egress-event), {res['verdicts_covered']} verdict "
                  f"file(s) covered, {res['ledger_attested']}/{res['ledger_entries']} ledger entries attested")
        else:
            print(f"VERIFY FAIL: {len(res['errors'])} provenance error(s)")
            for e in res["errors"]:
                print(f"  - {e}")
        return 0 if (res.get("ok") and res.get("present")) or not res.get("present") else 3
    ap.error("choose --attest, --verify, or --selftest")


if __name__ == "__main__":
    raise SystemExit(main())
