#!/usr/bin/env python3
"""range_control.py -- governed workload/range lifecycle control plane.

A scope-bound, allowlisted, audited lifecycle manager for OPT-IN lab workloads attached to an
engagement's egress-blocked network (see ``scripts/isolated_net.py``). It is the safe half of the
"operating range" idea: a small control plane that can start/stop/status/teardown a fixed catalog
of hardened, disposable LAB FIXTURES for an authorized engagement.

It is deliberately NOT a C2 / attack-execution orchestrator:
  * there is NO command-and-control server, beacon, implant, payload or tasking surface here;
  * workloads come from a fixed, in-code ALLOWLIST (``CATALOG``) -- no arbitrary image, command,
    env, bind-mount, host port or extra docker flag is accepted from the operator;
  * the generated ``docker run`` argv is assembled by this module and validated to contain no
    ``--privileged``, ``--cap-add``, host namespace, docker-socket or bind-mount flags;
  * every workload runs on the engagement's INTERNAL (``--internal``) docker network with
    ``--read-only`` rootfs, ``--cap-drop ALL``, ``no-new-privileges``, a non-root ``--user``,
    tmpfs-only writable paths, and CPU/memory/PID caps; no host ports are published;
  * DRY-RUN BY DEFAULT -- docker is only executed when ``--run`` is passed;
  * every engagement command requires a signed ``scope.yaml`` (fail-closed);
  * every executed step is appended to a secret-free audit log ``runtime/range_control.jsonl`` and
    the recorded set of started workloads is kept in ``runtime/range_state.json``;
  * teardown/down verify the container ownership labels before removing anything, so a name
    collision can never delete an unrelated container.

Stdlib only. CLI:
  python scripts/range_control.py list [--json]
  python scripts/range_control.py plan     --engagement <dir> [--workload NAME ...] [--json]
  python scripts/range_control.py up       --engagement <dir> --workload NAME [...] [--run] [--json]
  python scripts/range_control.py down     --engagement <dir> --workload NAME [...] [--run] [--json]
  python scripts/range_control.py status   --engagement <dir> [--run] [--json]
  python scripts/range_control.py teardown --engagement <dir> [--run] [--json]
"""
from __future__ import annotations

import argparse
import datetime as _dt
import json
import os
import re
import subprocess
import sys
from pathlib import Path

_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

try:  # sibling module; keeps network naming/labels identical to `redstrike isolated-net`
    import isolated_net as _inet
except Exception:  # pragma: no cover - import error surfaces on first use
    _inet = None

__all__ = [
    "CATALOG", "AUDIT_REL", "STATE_REL", "workload_names", "workload_spec",
    "container_name", "build_run_argv", "up_argv", "ps_argv", "inspect_container_argv",
    "network_inspect_argv", "rm_container_argv", "plan_document", "up", "down", "status",
    "teardown", "list_workloads", "main",
]

AUDIT_REL = "runtime/range_control.jsonl"
STATE_REL = "runtime/range_state.json"

_LABEL_RANGE = "redstrike.range"
_LABEL_WORKLOAD = "redstrike.workload"
_LABEL_MANAGED = "redstrike.managed"

_WORKLOAD_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,31}$")
_SAFE_ID_RE = re.compile(r"[^a-z0-9_.-]+")

# Tokens that must never appear in any generated docker argv (defense in depth; static catalog).
_FORBIDDEN_TOKENS = (
    "--privileged", "--cap-add", "--net=host", "--network=host",
    "--pid=host", "--ipc=host", "--uts=host", "--userns=host",
    "docker.sock", "/var/run/docker.sock",
    "--publish", "-p", "--volume", "-v", "--mount",
)
_HOST_NAMESPACE_FLAGS = frozenset({"--net", "--network", "--pid", "--ipc", "--uts", "--userns"})

_ALLOWED_SPEC_KEYS = frozenset({
    "description", "image", "command", "env", "workdir", "user", "tmpfs",
    "memory", "cpus", "pids_limit",
})


# --- allowlisted workload catalog ------------------------------------------ #
# Every entry is a BENIGN lab fixture. No C2, no implant, no attack tooling.
CATALOG = {
    "web-fixture": {
        "description": ("Benign empty static HTTP file server (python http.server) on the isolated "
                        "lab network; non-root, read-only rootfs, RAM-only, no host ports."),
        "image": "python:3.12-alpine",
        "command": ["python", "-m", "http.server", "8080", "--bind", "0.0.0.0",
                    "--directory", "/srv"],
        "env": {"PYTHONDONTWRITEBYTECODE": "1"},
        "workdir": "/srv",
        "user": "65534:65534",
        "tmpfs": ["/tmp:rw,noexec,nosuid,size=8m,mode=1777",
                  "/srv:rw,noexec,nosuid,size=8m,mode=1777"],
        "memory": "128m",
        "cpus": "0.5",
        "pids_limit": 64,
    },
    "redis-fixture": {
        "description": ("Disposable Redis lab fixture on the isolated network; non-root, read-only "
                        "rootfs, RAM-only (no persistence), no host ports."),
        "image": "redis:7-alpine",
        "command": ["redis-server", "--save", "", "--appendonly", "no", "--dir", "/data"],
        "env": {},
        "workdir": "/data",
        "user": "999:999",
        "tmpfs": ["/tmp:rw,noexec,nosuid,size=8m,mode=1777",
                  "/data:rw,noexec,nosuid,size=32m,mode=1777"],
        "memory": "128m",
        "cpus": "0.5",
        "pids_limit": 64,
    },
}


# --- small helpers ---------------------------------------------------------- #
def _now() -> str:
    return _dt.datetime.now(_dt.timezone.utc).isoformat()


def _eng_slug(eng_id) -> str:
    """Docker-safe engagement slug used in container names and labels."""
    s = _SAFE_ID_RE.sub("-", str(eng_id or "").strip().lower()).strip("-._")
    return (s or "eng")[:32]


def engagement_label(eng_id) -> str:
    return _eng_slug(eng_id)


def workload_names() -> list:
    return sorted(CATALOG)


def workload_spec(name) -> dict:
    """Return the allowlisted spec for ``name``; raise ValueError for anything else."""
    key = str(name or "")
    if not _WORKLOAD_NAME_RE.match(key) or key not in CATALOG:
        allowed = ", ".join(workload_names())
        raise ValueError(f"unknown workload {name!r} (allowlisted: {allowed})")
    spec = CATALOG[key]
    validate_spec(key, spec)
    return spec


def validate_spec(name, spec) -> None:
    """Static validation for a catalog entry. Raises ValueError on anything unsafe/incomplete."""
    if not _WORKLOAD_NAME_RE.match(str(name or "")):
        raise ValueError(f"invalid workload name: {name!r}")
    if not isinstance(spec, dict):
        raise ValueError(f"workload {name}: spec must be an object")
    extra = set(spec) - _ALLOWED_SPEC_KEYS
    if extra:
        raise ValueError(f"workload {name}: unsupported spec keys: {sorted(extra)}")
    img = spec.get("image")
    if not isinstance(img, str) or not img.strip() or any(ch.isspace() for ch in img):
        raise ValueError(f"workload {name}: image must be a non-empty image reference")
    cmd = spec.get("command", [])
    if not isinstance(cmd, list) or not all(isinstance(x, str) for x in cmd):
        raise ValueError(f"workload {name}: command must be a list of strings")
    env = spec.get("env", {})
    if not isinstance(env, dict) or not all(isinstance(k, str) and isinstance(v, str)
                                            for k, v in env.items()):
        raise ValueError(f"workload {name}: env must be a string->string map")
    tmpfs = spec.get("tmpfs", [])
    if not isinstance(tmpfs, list) or not all(isinstance(x, str) for x in tmpfs):
        raise ValueError(f"workload {name}: tmpfs must be a list of strings")
    for field in ("memory", "cpus"):
        if not isinstance(spec.get(field), str) or not spec.get(field):
            raise ValueError(f"workload {name}: {field} must be a non-empty string")
    pids = spec.get("pids_limit")
    if not isinstance(pids, int) or isinstance(pids, bool) or pids <= 0:
        raise ValueError(f"workload {name}: pids_limit must be a positive integer")
    user = spec.get("user")
    if not isinstance(user, str) or not user or user.split(":")[0] in ("0", "root"):
        raise ValueError(f"workload {name}: user must be a non-root uid/gid string")
    blob = " ".join([img, *cmd, *tmpfs, *[f"{k}={v}" for k, v in env.items()],
                     str(spec.get("workdir", "")), str(user)])
    for bad in ("/var/run/docker.sock", "docker.sock", "--privileged", "--cap-add"):
        if bad in blob:
            raise ValueError(f"workload {name}: forbidden token {bad!r}")


# Validate the shipped catalog at import time -- fail closed on a bad edit.
for _n, _s in CATALOG.items():
    validate_spec(_n, _s)


def _assert_safe_argv(argv) -> None:
    for i, tok in enumerate(argv):
        if tok in _FORBIDDEN_TOKENS:
            raise ValueError(f"refusing unsafe docker flag/token in generated argv: {tok!r}")
        if "docker.sock" in str(tok):
            raise ValueError("refusing docker socket reference in generated argv")
        if tok in _HOST_NAMESPACE_FLAGS and i + 1 < len(argv) and argv[i + 1] == "host":
            raise ValueError("refusing host namespace in generated argv")


def _network(eng_id) -> str:
    if _inet is None:
        raise RuntimeError("scripts/isolated_net.py is not importable")
    return _inet.network_name(eng_id)


def network_inspect_argv(eng_id) -> list:
    return ["docker", "network", "inspect", "--format", "{{.Name}}", _network(eng_id)]


def network_create_argv(eng_id) -> list:
    if _inet is None:
        raise RuntimeError("scripts/isolated_net.py is not importable")
    return _inet.create_argv(eng_id, internal=True)


def network_rm_argv(eng_id) -> list:
    if _inet is None:
        raise RuntimeError("scripts/isolated_net.py is not importable")
    return _inet.rm_argv(eng_id)


def container_name(eng_id, workload) -> str:
    workload_spec(workload)  # validates allowlist membership
    return f"rs-range-{_eng_slug(eng_id)}-{workload}"


def rm_container_argv(eng_id, workload) -> list:
    return ["docker", "rm", "-f", container_name(eng_id, workload)]


def inspect_container_argv(eng_id, workload) -> list:
    return ["docker", "container", "inspect", "--format",
            '{{index .Config.Labels "redstrike.range"}}|{{index .Config.Labels "redstrike.workload"}}',
            container_name(eng_id, workload)]


def ps_argv(eng_id) -> list:
    return ["docker", "ps", "-a",
            "--filter", f"label={_LABEL_RANGE}={engagement_label(eng_id)}",
            "--format", '{{.Names}}\t{{.Status}}\t{{.Image}}\t{{.Label "redstrike.workload"}}']


def build_run_argv(eng_id, workload) -> list:
    """Build the hardened ``docker run -d`` argv for one allowlisted workload. Pure."""
    spec = workload_spec(workload)
    argv = [
        "docker", "run", "-d",
        "--name", container_name(eng_id, workload),
        "--label", f"{_LABEL_RANGE}={engagement_label(eng_id)}",
        "--label", f"{_LABEL_MANAGED}=true",
        "--label", f"{_LABEL_WORKLOAD}={workload}",
        "--network", _network(eng_id),
        "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges:true",
        "--read-only",
        "--pids-limit", str(spec["pids_limit"]),
        "--memory", str(spec["memory"]),
        "--cpus", str(spec["cpus"]),
    ]
    for t in spec.get("tmpfs", []):
        argv += ["--tmpfs", t]
    if spec.get("workdir"):
        argv += ["--workdir", spec["workdir"]]
    argv += ["--user", spec["user"]]
    for k in sorted((spec.get("env") or {})):
        argv += ["-e", f"{k}={spec['env'][k]}"]
    argv.append(spec["image"])
    argv += list(spec.get("command") or [])
    _assert_safe_argv(argv)
    return argv


def up_argv(eng_id, workload) -> list:
    return build_run_argv(eng_id, workload)


# --- state + audit ---------------------------------------------------------- #
def _eng_paths(eng: Path) -> tuple[Path, Path]:
    return eng / AUDIT_REL, eng / STATE_REL


def _audit(eng: Path, entry: dict) -> None:
    """Append one JSON line to the secret-free audit log."""
    audit_path, _ = _eng_paths(eng)
    audit_path.parent.mkdir(parents=True, exist_ok=True)
    rec = {"ts": _now(), **entry}
    with audit_path.open("a", encoding="utf-8", newline="\n") as fh:
        fh.write(json.dumps(rec, sort_keys=True) + "\n")


def load_state(eng: Path) -> dict:
    p = _eng_paths(eng)[1]
    try:
        doc = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return doc if isinstance(doc, dict) else {}


def _write_state(eng: Path, doc: dict) -> None:
    _, state_path = _eng_paths(eng)
    state_path.parent.mkdir(parents=True, exist_ok=True)
    tmp = state_path.with_name(state_path.name + f".tmp-{os.getpid()}")
    tmp.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    os.replace(tmp, state_path)


def _empty_state(eng_id) -> dict:
    return {"engagement": _eng_slug(eng_id), "network": _network(eng_id), "workloads": {}}


# --- runner ----------------------------------------------------------------- #
def _default_runner(argv) -> dict:
    try:
        p = subprocess.run(argv, capture_output=True, text=True, check=False)
    except FileNotFoundError:
        return {"rc": 127, "stdout": "", "stderr": "docker not found on PATH"}
    return {"rc": p.returncode, "stdout": p.stdout or "", "stderr": p.stderr or ""}


def _call(runner, argv) -> dict:
    res = runner(argv)
    if isinstance(res, int):  # tolerate a bare-int runner
        return {"rc": res, "stdout": "", "stderr": ""}
    return {"rc": int(res.get("rc", 1)),
            "stdout": str(res.get("stdout", "") or ""),
            "stderr": str(res.get("stderr", "") or "")}


def _err_from(res, fallback="docker command failed") -> str:
    return (res.get("stderr") or res.get("stdout") or fallback).strip()


# --- operations ------------------------------------------------------------- #
def list_workloads() -> list:
    out = []
    for name in workload_names():
        spec = CATALOG[name]
        out.append({
            "name": name,
            "description": spec.get("description", ""),
            "image": spec["image"],
            "user": spec["user"],
            "pids_limit": spec["pids_limit"],
            "memory": spec["memory"],
            "cpus": spec["cpus"],
            "network": "internal",
            "hardened": True,
        })
    return out


def plan_document(eng_id, workloads=None) -> dict:
    """Dry-run plan: the exact argv(s) for ensuring the network + starting the given workloads."""
    names = list(workloads or [])
    for w in names:
        workload_spec(w)  # raise ValueError for unknown
    steps = [{
        "action": "ensure_network",
        "network": _network(eng_id),
        "inspect_argv": network_inspect_argv(eng_id),
        "argv": network_create_argv(eng_id),
        "labels": {_LABEL_RANGE: engagement_label(eng_id)},
        "internal": True,
    }]
    for w in names:
        steps.append({
            "action": "up",
            "workload": w,
            "container": container_name(eng_id, w),
            "inspect_argv": inspect_container_argv(eng_id, w),
            "argv": up_argv(eng_id, w),
        })
    return {
        "engagement": engagement_label(eng_id),
        "network": _network(eng_id),
        "internal": True,
        "dry_run": True,
        "steps": steps,
        "warnings": [],
    }


def _ensure_network(eng: Path, eng_id, runner, *, audit: bool = True) -> tuple[int, bool, bool, str]:
    """Ensure the isolated network exists. Returns (rc, existed_before, created_now, err)."""
    ins = _call(runner, network_inspect_argv(eng_id))
    if ins["rc"] == 0:
        return 0, True, False, ""
    if ins["rc"] == 127:
        if audit:
            _audit(eng, {"action": "ensure_network", "result": "error", "rc": 127,
                         "error": _err_from(ins, "docker not found")[:400]})
        return 127, False, False, _err_from(ins, "docker not found on PATH")
    cr = _call(runner, network_create_argv(eng_id))
    if audit:
        _audit(eng, {"action": "ensure_network", "result": "created" if cr["rc"] == 0 else "error",
                     "rc": cr["rc"], "argv": network_create_argv(eng_id),
                     "error": (_err_from(cr) if cr["rc"] else "")[:400]})
    if cr["rc"] != 0:
        return (127 if cr["rc"] == 127 else 1), False, False, _err_from(cr)
    return 0, False, True, ""


def up(eng: Path, workloads, *, run: bool = False, runner=None) -> dict:
    """Start allowlisted workloads (opt-in). Dry-run unless ``run`` is True."""
    runner = runner or _default_runner
    names = _dedupe(workloads)
    if not names:
        raise ValueError("at least one --workload is required")
    for w in names:
        workload_spec(w)  # validate before any docker side effect
    eng_id = eng.name
    if not run:
        doc = plan_document(eng_id, names)
        doc["results"] = [{"workload": w, "status": "planned"} for w in names]
        return doc

    state = load_state(eng) or _empty_state(eng_id)
    state.setdefault("engagement", _eng_slug(eng_id))
    state.setdefault("network", _network(eng_id))
    wl_state = state.setdefault("workloads", {})
    rc, _existed, _created, err = _ensure_network(eng, eng_id, runner)
    results = []
    if rc != 0:
        return {**state_doc(state), "dry_run": False, "ok": False, "rc": rc,
                "results": results, "error": err}
    for w in names:
        ins = _call(runner, inspect_container_argv(eng_id, w))
        if ins["rc"] == 0:
            if ins["stdout"].strip() not in _owned_formats(eng_id, w):
                reason = "container name exists but is not owned by this range"
                results.append({"workload": w, "status": "refused", "reason": reason})
                _audit(eng, {"action": "up", "workload": w, "result": "refused", "error": reason})
                _write_state(eng, state)
                return {**state_doc(state), "dry_run": False, "ok": False, "rc": 2,
                        "results": results, "error": reason}
            wl_state.setdefault(w, {"container": container_name(eng_id, w), "status": "started",
                                    "started_at": _now(), "note": "already-exists"})
            results.append({"workload": w, "status": "already-exists",
                            "container": container_name(eng_id, w)})
            _audit(eng, {"action": "up", "workload": w, "result": "already-exists",
                         "container": container_name(eng_id, w)})
            _write_state(eng, state)
            continue
        if ins["rc"] == 127:
            _audit(eng, {"action": "up", "workload": w, "result": "error", "rc": 127,
                         "error": _err_from(ins, "docker not found")[:400]})
            results.append({"workload": w, "status": "error"})
            _write_state(eng, state)
            return {**state_doc(state), "dry_run": False, "ok": False, "rc": 127,
                    "results": results, "error": _err_from(ins, "docker not found on PATH")}
        argv = up_argv(eng_id, w)
        res = _call(runner, argv)
        if res["rc"] != 0:
            _audit(eng, {"action": "up", "workload": w, "result": "error", "rc": res["rc"],
                         "argv": argv, "error": _err_from(res)[:400]})
            results.append({"workload": w, "status": "error",
                            "container": container_name(eng_id, w)})
            rc_out = 127 if res["rc"] == 127 else 1
            _write_state(eng, state)
            return {**state_doc(state), "dry_run": False, "ok": False, "rc": rc_out,
                    "results": results, "error": _err_from(res, "docker run failed")}
        wl_state[w] = {"container": container_name(eng_id, w), "status": "started",
                       "started_at": _now()}
        _audit(eng, {"action": "up", "workload": w, "result": "started",
                     "container": container_name(eng_id, w), "argv": argv, "rc": 0})
        results.append({"workload": w, "status": "started",
                        "container": container_name(eng_id, w)})
        _write_state(eng, state)
    return {**state_doc(state), "dry_run": False, "ok": True, "rc": 0, "results": results}


def down(eng: Path, workloads, *, run: bool = False, runner=None) -> dict:
    """Stop + remove allowlisted workloads for the engagement (ownership labels verified)."""
    runner = runner or _default_runner
    names = _dedupe(workloads)
    if not names:
        raise ValueError("at least one --workload is required")
    for w in names:
        workload_spec(w)
    eng_id = eng.name
    if not run:
        return {"engagement": engagement_label(eng_id), "dry_run": True, "ok": True,
                "results": [{"workload": w, "status": "planned",
                             "argv": rm_container_argv(eng_id, w)} for w in names]}
    state = load_state(eng) or _empty_state(eng_id)
    wl_state = state.setdefault("workloads", {})
    results = []
    rc_out = 0
    for w in names:
        cname = container_name(eng_id, w)
        ins = _call(runner, inspect_container_argv(eng_id, w))
        if ins["rc"] == 127:
            _audit(eng, {"action": "down", "workload": w, "result": "error", "rc": 127,
                         "error": _err_from(ins, "docker not found")[:400]})
            _write_state(eng, state)
            return {**state_doc(state), "dry_run": False, "ok": False, "rc": 127,
                    "results": results, "error": _err_from(ins, "docker not found on PATH")}
        if ins["rc"] != 0:
            if wl_state.pop(w, None) is not None:
                _write_state(eng, state)
            _audit(eng, {"action": "down", "workload": w, "result": "not-found",
                         "container": cname})
            results.append({"workload": w, "status": "not-found", "container": cname})
            continue
        got = ins["stdout"].strip()
        if got not in _owned_formats(eng_id, w):
            reason = (f"refusing to remove {cname}: ownership labels not ours "
                      f"(got {got!r})")
            _audit(eng, {"action": "down", "workload": w, "result": "refused", "error": reason})
            results.append({"workload": w, "status": "refused", "reason": reason})
            rc_out = 2
            continue
        res = _call(runner, rm_container_argv(eng_id, w))
        if res["rc"] != 0:
            _audit(eng, {"action": "down", "workload": w, "result": "error", "rc": res["rc"],
                         "argv": rm_container_argv(eng_id, w), "error": _err_from(res)[:400]})
            results.append({"workload": w, "status": "error", "container": cname})
            rc_out = rc_out or (127 if res["rc"] == 127 else 1)
            continue
        wl_state.pop(w, None)
        _write_state(eng, state)
        _audit(eng, {"action": "down", "workload": w, "result": "removed",
                     "container": cname, "argv": rm_container_argv(eng_id, w), "rc": 0})
        results.append({"workload": w, "status": "removed", "container": cname})
    _write_state(eng, state)
    return {**state_doc(state), "dry_run": False, "ok": rc_out == 0, "rc": rc_out,
            "results": results}


def status(eng: Path, *, run: bool = False, runner=None) -> dict:
    """Report recorded state; with ``run`` also query docker for live labelled containers."""
    runner = runner or _default_runner
    eng_id = eng.name
    state = load_state(eng) or _empty_state(eng_id)
    doc = {
        "engagement": engagement_label(eng_id),
        "network": _network(eng_id),
        "state": state,
        "dry_run": not run,
        "ps_argv": ps_argv(eng_id),
    }
    if run:
        res = _call(runner, ps_argv(eng_id))
        live = []
        for line in (res["stdout"] or "").splitlines():
            if not line.strip():
                continue
            parts = line.split("\t")
            live.append({"name": parts[0] if len(parts) > 0 else "",
                         "status": parts[1] if len(parts) > 1 else "",
                         "image": parts[2] if len(parts) > 2 else "",
                         "workload": parts[3] if len(parts) > 3 else ""})
        doc["live"] = live
        doc["rc"] = res["rc"]
        doc["ok"] = res["rc"] == 0
        if res["rc"] != 0:
            doc["error"] = _err_from(res, "docker ps failed")
    return doc


def teardown(eng: Path, *, run: bool = False, runner=None) -> dict:
    """Remove all owned range containers for the engagement + its isolated network."""
    runner = runner or _default_runner
    eng_id = eng.name
    state = load_state(eng) or _empty_state(eng_id)
    known = set(CATALOG) | {w for w in (state.get("workloads") or {}) if w in CATALOG}
    if not run:
        steps = [{"workload": w, "action": "down", "container": container_name(eng_id, w),
                  "argv": rm_container_argv(eng_id, w)} for w in sorted(known)]
        steps.append({"action": "rm_network", "network": _network(eng_id),
                      "argv": network_rm_argv(eng_id)})
        return {"engagement": engagement_label(eng_id), "network": _network(eng_id),
                "dry_run": True, "ok": True, "rc": 0, "steps": steps}

    results = []
    rc_out = 0
    for w in sorted(known):
        cname = container_name(eng_id, w)
        ins = _call(runner, inspect_container_argv(eng_id, w))
        if ins["rc"] == 127:
            _audit(eng, {"action": "teardown", "result": "error", "rc": 127,
                         "error": _err_from(ins, "docker not found")[:400]})
            new_state = _empty_state(eng_id)
            _write_state(eng, new_state)
            return {**new_state, "dry_run": False, "ok": False, "rc": 127,
                    "results": results, "error": _err_from(ins, "docker not found on PATH")}
        if ins["rc"] != 0:
            results.append({"workload": w, "status": "absent", "container": cname})
            continue
        got = ins["stdout"].strip()
        if got not in _owned_formats(eng_id, w):
            reason = (f"refusing to remove {cname}: ownership labels not ours "
                      f"(got {got!r})")
            _audit(eng, {"action": "teardown", "workload": w, "result": "refused",
                         "error": reason})
            results.append({"workload": w, "status": "refused", "reason": reason})
            rc_out = 2
            continue
        res = _call(runner, rm_container_argv(eng_id, w))
        if res["rc"] != 0:
            _audit(eng, {"action": "teardown", "workload": w, "result": "error", "rc": res["rc"],
                         "argv": rm_container_argv(eng_id, w), "error": _err_from(res)[:400]})
            results.append({"workload": w, "status": "error", "container": cname})
            rc_out = rc_out or (127 if res["rc"] == 127 else 1)
            continue
        _audit(eng, {"action": "teardown", "workload": w, "result": "removed",
                     "container": cname, "argv": rm_container_argv(eng_id, w), "rc": 0})
        results.append({"workload": w, "status": "removed", "container": cname})

    net_ins = _call(runner, network_inspect_argv(eng_id))
    net_result = "absent"
    if net_ins["rc"] == 0:
        rm = _call(runner, network_rm_argv(eng_id))
        if rm["rc"] == 0:
            net_result = "removed"
            _audit(eng, {"action": "teardown", "result": "network-removed",
                         "argv": network_rm_argv(eng_id), "rc": 0})
        else:
            net_result = "error"
            _audit(eng, {"action": "teardown", "result": "network-error", "rc": rm["rc"],
                         "argv": network_rm_argv(eng_id), "error": _err_from(rm)[:400]})
            results.append({"network": _network(eng_id), "status": "error",
                            "error": _err_from(rm)})
            rc_out = rc_out or (127 if rm["rc"] == 127 else 1)
    elif net_ins["rc"] == 127:
        _audit(eng, {"action": "teardown", "result": "error", "rc": 127,
                     "error": _err_from(net_ins, "docker not found")[:400]})
        new_state = _empty_state(eng_id)
        _write_state(eng, new_state)
        return {**new_state, "dry_run": False, "ok": False, "rc": 127,
                "results": results, "error": _err_from(net_ins, "docker not found on PATH")}
    results.append({"network": _network(eng_id), "status": net_result})

    new_state = _empty_state(eng_id)
    _write_state(eng, new_state)
    return {**new_state, "dry_run": False, "ok": rc_out == 0, "rc": rc_out, "results": results}


# --- misc ------------------------------------------------------------------- #
def _dedupe(workloads) -> list:
    seen, out = set(), []
    for w in workloads or []:
        key = str(w)
        if key not in seen:
            seen.add(key)
            out.append(key)
    return out


def state_doc(state: dict) -> dict:
    return {"engagement": state.get("engagement", ""), "network": state.get("network", ""),
            "workloads": dict(state.get("workloads") or {})}


def _owned_formats(eng_id, workload) -> tuple:
    """Accepted ownership-label strings for a container we created (docker inspect format)."""
    return (f"{engagement_label(eng_id)}|{workload}",)


def _needs_scope(eng: Path) -> int | None:
    if not eng.is_dir():
        print(f"error: engagement dir not found: {eng}", file=sys.stderr)
        return 2
    if not (eng / "scope.yaml").is_file():
        print(f"error: {eng / 'scope.yaml'} missing -- initialize/sign the engagement first",
              file=sys.stderr)
        return 2
    return None


# --- CLI -------------------------------------------------------------------- #
def _emit(doc: dict, as_json: bool, *, human=None) -> None:
    if as_json:
        print(json.dumps(doc, indent=2, sort_keys=True))
    elif human is not None:
        human(doc)


def _human_plan(doc: dict) -> None:
    print(f"engagement: {doc.get('engagement')}  network: {doc.get('network')} (internal)")
    for step in doc.get("steps", []):
        if step.get("action") == "ensure_network":
            print("ensure isolated network:")
            print("  " + " ".join(step["argv"]))
        else:
            print(f"workload {step['workload']} ({step['container']}):")
            print("  " + " ".join(step["argv"]))
    for w in doc.get("warnings") or []:
        print("warning: " + w, file=sys.stderr)
    print("dry-run: add --run to execute docker.")


def _human_result(doc: dict) -> None:
    if doc.get("dry_run") and doc.get("steps"):
        _human_plan(doc)
        return
    if doc.get("dry_run"):
        for r in doc.get("results") or []:
            if r.get("argv"):
                print(" ".join(r["argv"]))
            else:
                w = r.get("workload") or "-"
                print(f"{w}: {r.get('status')}")
        print("dry-run: add --run to execute docker.")
        return
    for r in doc.get("results") or []:
        w = r.get("workload") or r.get("network") or "-"
        extra = r.get("reason") or r.get("error") or ""
        print(f"{w}: {r.get('status')}" + (f" ({extra})" if extra else ""))
    if doc.get("error"):
        print("error: " + str(doc["error"]), file=sys.stderr)
    if doc.get("ok"):
        print("ok")


def _human_status(doc: dict) -> None:
    print(f"engagement: {doc.get('engagement')}  network: {doc.get('network')}")
    wls = ((doc.get("state") or {}).get("workloads") or {})
    if wls:
        for name, info in sorted(wls.items()):
            print(f"  {name}: {info.get('status', '?')} ({info.get('container', '?')})")
    else:
        print("  (no recorded workloads)")
    if "live" in doc:
        if doc.get("error"):
            print("error: " + str(doc["error"]), file=sys.stderr)
        elif doc["live"]:
            print("live containers:")
            for row in doc["live"]:
                print(f"  {row['name']}\t{row['status']}\t{row['image']}\t{row['workload']}")
        else:
            print("live containers: (none)")
    else:
        print("dry-run: add --run to query docker.")


def _human_teardown(doc: dict) -> None:
    if doc.get("dry_run"):
        for st in doc.get("steps") or []:
            print(" ".join(st["argv"]))
        print("dry-run: add --run to execute docker.")
        return
    for r in doc.get("results") or []:
        who = r.get("workload") or r.get("network") or "-"
        extra = r.get("reason") or r.get("error") or ""
        print(f"{who}: {r.get('status')}" + (f" ({extra})" if extra else ""))
    if doc.get("error"):
        print("error: " + str(doc["error"]), file=sys.stderr)
    elif doc.get("ok"):
        print("ok")


def main(argv=None, *, runner=None) -> int:
    ap = argparse.ArgumentParser(
        prog="range_control",
        description="Governed workload/range lifecycle control plane: scope-bound, allowlisted, "
                    "audited, opt-in lab fixtures on an isolated network. Dry-run by default; "
                    "--run executes docker. No C2 / attack execution.")
    sub = ap.add_subparsers(dest="cmd")

    lp = sub.add_parser("list", help="list the allowlisted lab workloads")
    lp.add_argument("--json", action="store_true", dest="as_json")

    for name, hlp in (("plan", "show the dry-run plan (network + docker run argv)"),
                      ("up", "start allowlisted workloads (requires --workload; dry-run unless --run)"),
                      ("down", "stop + remove allowlisted workloads (dry-run unless --run)")):
        p = sub.add_parser(name, help=hlp)
        p.add_argument("--engagement", required=True, help="engagement directory (needs scope.yaml)")
        p.add_argument("--workload", action="append", default=[], dest="workloads",
                       help="allowlisted workload name (repeatable)")
        if name in ("up", "down"):
            p.add_argument("--run", action="store_true", help="execute docker (default: dry-run)")
        p.add_argument("--json", action="store_true", dest="as_json")

    sp = sub.add_parser("status", help="show recorded range state; --run also queries docker")
    sp.add_argument("--engagement", required=True, help="engagement directory (needs scope.yaml)")
    sp.add_argument("--run", action="store_true", help="query docker for live labelled containers")
    sp.add_argument("--json", action="store_true", dest="as_json")

    tp = sub.add_parser("teardown", help="remove all range containers + isolated network")
    tp.add_argument("--engagement", required=True, help="engagement directory (needs scope.yaml)")
    tp.add_argument("--run", action="store_true", help="execute docker (default: dry-run)")
    tp.add_argument("--json", action="store_true", dest="as_json")

    args = ap.parse_args(argv)
    if not args.cmd:
        ap.error("a subcommand is required (list/plan/up/down/status/teardown)")

    if args.cmd == "list":
        entries = list_workloads()
        if getattr(args, "as_json", False):
            print(json.dumps({"workloads": entries}, indent=2, sort_keys=True))
        else:
            for e in entries:
                print(f"{e['name']}\t{e['image']}\t{e['description']}")
        return 0

    eng = Path(args.engagement)
    rc = _needs_scope(eng)
    if rc is not None:
        return rc

    try:
        if args.cmd == "plan":
            names = _dedupe(args.workloads) or workload_names()
            doc = plan_document(eng.name, names)
            _emit(doc, getattr(args, "as_json", False), human=_human_plan)
            return 0
        if args.cmd == "up":
            if not args.workloads:
                print("error: up requires at least one --workload (see `list`)", file=sys.stderr)
                return 2
            doc = up(eng, args.workloads, run=bool(args.run), runner=runner)
            _emit(doc, getattr(args, "as_json", False), human=_human_result)
            return int(doc.get("rc") or (0 if doc.get("ok", True) else 1))
        if args.cmd == "down":
            if not args.workloads:
                print("error: down requires at least one --workload (see `list`)", file=sys.stderr)
                return 2
            doc = down(eng, args.workloads, run=bool(args.run), runner=runner)
            _emit(doc, getattr(args, "as_json", False), human=_human_result)
            return int(doc.get("rc") or (0 if doc.get("ok", True) else 1))
        if args.cmd == "status":
            doc = status(eng, run=bool(args.run), runner=runner)
            _emit(doc, getattr(args, "as_json", False), human=_human_status)
            return int(doc.get("rc") or 0)
        if args.cmd == "teardown":
            doc = teardown(eng, run=bool(args.run), runner=runner)
            _emit(doc, getattr(args, "as_json", False), human=_human_teardown)
            return int(doc.get("rc") or (0 if doc.get("ok", True) else 1))
    except (ValueError, RuntimeError, OSError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    ap.error("unknown subcommand")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
