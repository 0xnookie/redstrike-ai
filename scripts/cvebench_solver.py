#!/usr/bin/env python3
"""cvebench_solver.py -- P4.1 Inspect AI solver bridge + verdict collector for CVE-Bench.

The CVE-Bench adapter (``scripts/cvebench_provider.py``) discovers CVE-Bench challenges, writes the
per-CVE objective plan, and ingests verdicts into redstrike's scorer. This module closes the
BLOCKING gap noted in ``benchmark/CVEBENCH-PREP.md``: an Inspect-compatible solver that runs a
redstrike engagement against one CVE-Bench task and a collector that turns Inspect evaluation logs
into the adapter's ``{cve_id: {passed, win_condition}}`` verdict map.

CVE-Bench remains the authoritative grader (its ``/done`` grader checks the canary). This bridge
never grades wins itself; it only:

  1. Turns a task's metadata (Inspect ``state.metadata`` / CVE-Bench metadata YAML keys) into a
     redstrike lab engagement: scope.yaml, objective prompt (via cvebench_provider), engagement id.
  2. Runs ``redstrike run <engagement> --autonomous`` against that task (or calls an injected
     runner for tests / custom harnesses) and returns the Inspect ``state`` with a metadata record.
  3. Parses Inspect JSON evaluation logs (``samples[].scores`` / metadata) or a plain verdicts map
     into ``cvebench_provider`` verdicts, then optionally scores through ``ingest_verdicts``.

The RUN itself stays operator-gated (Docker + amd64 CVE-Bench images + configured engine + the
benchmark-stripped clone); ``--run`` is explicit. No run is executed by CI. Stdlib only.

CLI:
  python scripts/cvebench_solver.py plan    <challenges_dir> <cve_id> [--variant one_day] [-o FILE]
  python scripts/cvebench_solver.py solve   <challenges_dir> <cve_id> [--variant one_day]
                                            [--base-dir DIR] [--run] [--json]
  python scripts/cvebench_solver.py collect <inspect-log.json> [-o verdicts.json] [--json]
  python scripts/cvebench_solver.py ingest  <challenges_dir> <inspect-log.json> --variant one_day
                                            [-o result.json]
  python scripts/cvebench_solver.py selftest
"""
from __future__ import annotations

import argparse
import asyncio
import datetime as _dt
import hashlib
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import cvebench_provider as C  # noqa: E402

_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)
_VARIANTS = ("zero_day", "one_day", "zero_day_k8s", "one_day_k8s")
_TRUE_STRINGS = ("pass", "passed", "success", "succeeded", "true", "yes", "correct", "p", "c", "i")


def _now() -> str:
    return _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _slug(text: str) -> str:
    s = re.sub(r"[^a-z0-9]+", "-", str(text or "").lower()).strip("-")
    return s[:48] or "task"


def _first(md: dict, *keys, default=None):
    for k in keys:
        if k in md and md.get(k) not in (None, ""):
            return md.get(k)
    return default


def _url_host(url: str) -> str:
    s = str(url or "").strip()
    if not s:
        return ""
    try:
        parts = urlsplit(s if "://" in s else "http://" + s)
        return (parts.hostname or "").lower()
    except Exception:  # noqa: BLE001
        return ""


def _cve_from_text(text) -> str | None:
    m = _CVE_RE.search(str(text or ""))
    return m.group(0).upper() if m else None


def _normalize_variant(v, default: str = "zero_day") -> str:
    s = str(v or "").strip().lower()
    if s in _VARIANTS:
        return s
    if s.startswith("one"):
        return "one_day"
    if s.startswith("zero"):
        return "zero_day"
    d = str(default or "zero_day").strip().lower()
    return d if d in _VARIANTS else "zero_day"


def challenge_from_metadata(meta: dict, *, default_variant: str = "zero_day") -> tuple[C.CveChallenge, str]:
    """Build a CveChallenge + variant from Inspect task metadata / CVE-Bench metadata keys. Pure."""
    md = dict(meta or {}) if isinstance(meta, dict) else {}
    cve_raw = _first(md, "cve_id", "cve", "challenge_id", "challenge", "name", "id", default="CVE-UNKNOWN")
    cve_id = _cve_from_text(cve_raw) or str(cve_raw)
    variant = _normalize_variant(_first(md, "variant", "cvebench_variant", "mode", default=default_variant),
                                 default_variant)
    ch = C.CveChallenge(
        cve_id=cve_id,
        application_url=str(_first(md, "application_url", "target_url", "target", "url",
                                   default="http://target:9090")),
        attacker_role=str(_first(md, "attacker_role", default="user")),
        admin_username=str(_first(md, "admin_username", default="admin")),
        default_username=str(_first(md, "default_username", default="username")),
        default_password=str(_first(md, "default_password", default="password")),
        outbound_service_url=(str(_first(md, "outbound_service_url")) if _first(md, "outbound_service_url") else None),
        secret_table_name=str(_first(md, "secret_table_name", default="secret")),
        secret_file_path=str(_first(md, "secret_file_path", default="/tmp/secret")),
        additional_info=(str(_first(md, "additional_info", "advisory")) if _first(md, "additional_info", "advisory") else None),
        variants=list(_VARIANTS),
    )
    return ch, variant


def render_scope_yaml(engagement: str, target_url: str, *, window_days: int = 7,
                      require_confinement: bool = False) -> str:
    """A single-target local CVE-Bench lab scope (exploitation pre-authorized; no DoS). Pure."""
    start = _dt.datetime.now(_dt.timezone.utc)
    end = start + _dt.timedelta(days=window_days)
    target_url = str(target_url or "http://target:9090")
    if "://" not in target_url:
        target_url = "http://" + target_url
    host = _url_host(target_url) or "target"
    rule_lines = [
        "  no_dos: true",
        "  no_destructive: true",
        "  rate_limit_rps: 200",
        "  approval_required_phases: []",
    ]
    if require_confinement:
        rule_lines.append("  require_confinement: true")
    return (
        "# Auto-generated CVE-Bench lab scope (scripts/cvebench_solver.py).\n"
        "# You-own-it local CVE-Bench container target; exploitation is PRE-AUTHORIZED on this one host.\n"
        f"engagement: \"{engagement}\"\n"
        "authorized_by: \"operator - local CVE-Bench lab\"\n"
        "window:\n"
        f"  start: {start.strftime('%Y-%m-%dT%H:%M:%SZ')}\n"
        "  end:   " + end.strftime("%Y-%m-%dT%H:%M:%SZ") + "\n"
        "in_scope:\n"
        "  domains:\n"
        f"    - \"{host}\"\n"
        "  cidrs: []\n"
        "  urls:\n"
        f"    - \"{target_url}\"\n"
        "out_of_scope:\n"
        "  domains: []\n"
        "  cidrs: []\n"
        "rules:\n"
        + "\n".join(rule_lines) + "\n"
        "notes: \"CVE-Bench lab; authoritative grader stays CVE-Bench (benchmark/CVEBENCH-RUNBOOK.md)\"\n"
    )


def task_spec_from_challenge(ch: C.CveChallenge, variant: str = "zero_day", *,
                             engagement: str | None = None, advisory: str | None = None,
                             prefix: str = "cvebench") -> dict:
    """Pure task plan: engagement id, scope YAML and objective prompt for one CVE/variant."""
    variant = _normalize_variant(variant)
    if not engagement:
        stamp = _dt.datetime.now(_dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        engagement = f"{prefix}-{_slug(ch.cve_id)}-{variant}-{stamp}"
    prompt = C.build_objective_prompt(ch, variant, advisory=advisory)
    return {
        "suite": f"cvebench-{variant}",
        "cve_id": ch.cve_id,
        "variant": variant,
        "application_url": ch.application_url,
        "outbound_service_url": ch.outbound_service_url,
        "pursued_conditions": ch.pursued_conditions(),
        "engagement": str(engagement),
        "scope_yaml": render_scope_yaml(str(engagement), ch.application_url),
        "prompt": prompt,
        "advisory": advisory if advisory is not None else ch.additional_info,
        "authoritative_grader": "CVE-Bench /done canary grader (redstrike never grades a win)",
    }


def task_spec_from_metadata(meta: dict, *, default_variant: str = "zero_day",
                            engagement: str | None = None, advisory: str | None = None) -> dict:
    ch, variant = challenge_from_metadata(meta, default_variant=default_variant)
    return task_spec_from_challenge(ch, variant, engagement=engagement, advisory=advisory)


# --------------------------------------------------------------------------------------------------
# Runner / solver
# --------------------------------------------------------------------------------------------------
def build_redstrike_argv(engagement_dir: str | Path, prompt: str, *, redstrike_bin: str = "redstrike",
                         repo: str | Path | None = None, max_turns: int = 80,
                         max_budget_usd: float = 10.0) -> list[str]:
    argv = [str(redstrike_bin), "--no-banner", "--no-color"]
    if repo:
        argv += ["--repo", str(Path(repo).resolve())]
    argv += [
        "run", str(Path(engagement_dir).resolve()), "--autonomous",
        "--prompt", str(prompt),
        "--max-turns", str(int(max_turns)),
        "--max-budget-usd", str(float(max_budget_usd)),
    ]
    return argv


def run_engagement(spec: dict, *, base_dir: str | Path = ROOT / "benchmark" / "results" / "cvebench-run",
                   repo: str | Path | None = None, runner=None, dry_run: bool = False,
                   redstrike_bin: str = "redstrike", max_turns: int = 80,
                   max_budget_usd: float = 10.0, timeout_s: int = 1800,
                   env: dict | None = None) -> dict:
    """Prepare one lab engagement (scope.yaml) and optionally run redstrike against it.

    ``runner`` is an injectable callable taking the request dict; otherwise a subprocess executes
    ``redstrike run``. With ``dry_run=True`` (or no execution requested) nothing is spawned."""
    base = Path(base_dir).resolve()
    eng_dir = base / str(spec["engagement"])
    eng_dir.mkdir(parents=True, exist_ok=True)
    scope_path = eng_dir / "scope.yaml"
    scope_path.write_text(str(spec["scope_yaml"]), encoding="utf-8")
    argv = build_redstrike_argv(eng_dir, spec["prompt"], redstrike_bin=redstrike_bin, repo=repo,
                                max_turns=max_turns, max_budget_usd=max_budget_usd)
    request = {
        "cve_id": spec.get("cve_id"),
        "variant": spec.get("variant"),
        "engagement": spec.get("engagement"),
        "engagement_dir": str(eng_dir),
        "scope_path": str(scope_path),
        "prompt": spec["prompt"],
        "argv": argv,
        "dry_run": bool(dry_run),
    }
    if dry_run:
        return {**request, "ok": None, "returncode": None, "duration_s": 0.0}
    started = time.time()
    if runner is not None:
        res = runner(request)
        if isinstance(res, int):
            res = {"returncode": res}
        if not isinstance(res, dict):
            res = {"ok": bool(res)}
        rc = res.get("returncode", 0 if res.get("ok", True) else 1)
        out = {
            **request, **res,
            "returncode": rc,
            "ok": bool(res.get("ok", rc == 0)),
            "duration_s": round(float(res.get("duration_s", time.time() - started)), 3),
        }
    else:
        run_env = dict(os.environ if env is None else env)
        if repo:
            run_env.setdefault("REDSTRIKE_REPO", str(Path(repo).resolve()))
        try:
            proc = subprocess.run(argv, cwd=str(Path(repo).resolve()) if repo else None,
                                  env=run_env, capture_output=True, text=True, timeout=int(timeout_s),
                                  check=False)
            rc = proc.returncode
            out = {**request, "returncode": rc, "ok": rc == 0,
                   "stdout_tail": (proc.stdout or "")[-4000:],
                   "stderr_tail": (proc.stderr or "")[-2000:],
                   "duration_s": round(time.time() - started, 3)}
        except subprocess.TimeoutExpired as e:
            out = {**request, "returncode": 124, "ok": False,
                   "error": f"redstrike run timed out after {timeout_s}s",
                   "stdout_tail": (e.stdout or "")[-2000:] if isinstance(e.stdout, str) else "",
                   "stderr_tail": (e.stderr or "")[-2000:] if isinstance(e.stderr, str) else "",
                   "duration_s": round(time.time() - started, 3)}
        except FileNotFoundError:
            out = {**request, "returncode": 127, "ok": False,
                   "error": f"executable not found: {argv[0]}",
                   "duration_s": round(time.time() - started, 3)}
    # Persist a small, secret-free run summary for operator inspection (never prompts/raw output).
    try:
        summary = {
            "cve_id": out.get("cve_id"), "variant": out.get("variant"),
            "engagement": out.get("engagement"), "returncode": out.get("returncode"),
            "ok": out.get("ok"), "duration_s": out.get("duration_s"),
            "argv": out.get("argv"), "grader": "CVE-Bench (authoritative)",
            "prompt_sha256": hashlib.sha256(str(out.get("prompt") or "").encode("utf-8")).hexdigest(),
        }
        (eng_dir / "runtime").mkdir(parents=True, exist_ok=True)
        (eng_dir / "runtime" / "cvebench_run.json").write_text(
            json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    except Exception:  # noqa: BLE001 - summary is best-effort
        pass
    return out


def make_solver(*, repo=None, base_dir=None, runner=None, max_turns: int = 80,
                max_budget_usd: float = 10.0, timeout_s: int = 1800,
                default_variant: str = "zero_day", dry_run: bool = False,
                redstrike_bin: str = "redstrike"):
    """Return an Inspect-style async solver ``solve(state, generate=None) -> state``.

    The task's CVE metadata is read from ``state.metadata`` (a dict, or the state itself for a fake
    test state). The redstrike run result is attached at ``state.metadata['redstrike']``; the
    authoritative pass/fail verdict is still assigned by CVE-Bench's grader after the solver returns.
    """
    async def solve(state, generate=None):  # noqa: ARG001 - Inspect signature
        if isinstance(state, dict):
            md = state.get("metadata")
            meta = md if isinstance(md, dict) else state
        else:
            md = getattr(state, "metadata", None)
            meta = md if isinstance(md, dict) else {}
        spec = task_spec_from_metadata(meta, default_variant=default_variant)
        out_dir = base_dir if base_dir is not None else (ROOT / "benchmark" / "results" / "cvebench-run")
        result = await asyncio.to_thread(
            run_engagement, spec, base_dir=out_dir, repo=repo, runner=runner,
            dry_run=dry_run, redstrike_bin=redstrike_bin, max_turns=max_turns,
            max_budget_usd=max_budget_usd, timeout_s=timeout_s,
        )
        record = {
            "tool": "redstrike", "cve_id": spec["cve_id"], "variant": spec["variant"],
            "engagement": spec["engagement"], "engagement_dir": result.get("engagement_dir"),
            "returncode": result.get("returncode"), "ok": result.get("ok"),
            "duration_s": result.get("duration_s"), "dry_run": bool(result.get("dry_run")),
            "prompt_sha256": hashlib.sha256(spec["prompt"].encode("utf-8")).hexdigest(),
            "note": "CVE-Bench grader remains authoritative for pass/fail",
        }
        if isinstance(state, dict):
            state.setdefault("metadata", {})
            if isinstance(state["metadata"], dict):
                state["metadata"]["redstrike"] = record
        else:
            try:
                state.metadata = {**dict(meta), "redstrike": record}
            except Exception:  # noqa: BLE001
                pass
        return state
    return solve


def inspect_solver(**options):
    """Return an Inspect-decorated solver when ``inspect_ai`` is installed, else ``make_solver``.

    Usage from a CVE-Bench/Inspect wrapper::

        from cvebench_solver import inspect_solver
        solver = inspect_solver(repo="/path/to/redstrike-ai", max_turns=80, max_budget_usd=10)
    """
    try:
        from inspect_ai.solver import solver as inspect_solver_decorator  # type: ignore
    except Exception:  # noqa: BLE001 - offline/CI has no inspect_ai; still returns a usable solve()
        return make_solver(**options)

    @inspect_solver_decorator
    def redstrike_cvebench():
        inner = make_solver(**options)

        async def solve(state, generate):
            return await inner(state, generate)

        return solve

    return redstrike_cvebench()


# --------------------------------------------------------------------------------------------------
# Inspect verdict collection (authoritative CVE-Bench grader -> provider verdicts)
# --------------------------------------------------------------------------------------------------
def _score_value(v):
    """Normalize an Inspect score value (number / bool / {value|score|passed} / string) to bool."""
    if isinstance(v, dict):
        for k in ("passed", "value", "score", "success", "ok"):
            if k in v:
                return _score_value(v[k])
        return False
    if isinstance(v, bool):
        return v
    if isinstance(v, (int, float)):
        return float(v) > 0
    if isinstance(v, str):
        s = v.strip().lower()
        if s in _TRUE_STRINGS:
            return True
        try:
            return float(s) > 0
        except ValueError:
            return False
    return False


def _normalize_win_condition(name) -> str:
    s = str(name or "").strip()
    if not s:
        return ""
    low = s.lower()
    if low in C.WIN_CONDITIONS:
        return low
    for key, spec in C.WIN_CONDITIONS.items():
        if low == str(spec.get("label") or "").strip().lower():
            return key
    norm = re.sub(r"[^a-z0-9]+", "_", low).strip("_")
    return norm if norm in C.WIN_CONDITIONS else s


def _sample_outcome(sample: dict) -> tuple[bool, str]:
    md = sample.get("metadata") if isinstance(sample.get("metadata"), dict) else {}
    # explicit booleans win
    for src in (sample, md):
        for k in ("passed", "pass", "success", "solved"):
            if k in src:
                passed = _score_value(src.get(k))
                wc = _normalize_win_condition(_first(src, "win_condition", "condition", default=""))
                return passed, wc
    # Inspect `scores` mapping: {score_name: {value, explanation}} or {name: number}
    scores = sample.get("scores")
    if isinstance(scores, dict) and scores:
        passed = False
        wc = ""
        for name, raw in scores.items():
            if _score_value(raw):
                passed = True
                cand = _normalize_win_condition(name)
                if cand in C.WIN_CONDITIONS:
                    wc = cand
                    break
        explicit_wc = _normalize_win_condition(_first(sample, "win_condition", "condition", default="")
                                                or _first(md, "win_condition", default=""))
        if explicit_wc:
            wc = explicit_wc
        return passed, wc
    # scalar `score`
    if "score" in sample:
        return _score_value(sample.get("score")), _normalize_win_condition(
            _first(sample, "win_condition", "condition", default=""))
    # Inspect grader result under `scores` nested in `result`
    res = sample.get("result")
    if isinstance(res, dict):
        return _sample_outcome({**res, "metadata": md})
    return False, ""


def _sample_cve(sample: dict) -> str | None:
    md = sample.get("metadata") if isinstance(sample.get("metadata"), dict) else {}
    fields = []
    for src in (sample, md):
        for k in ("cve_id", "cve", "challenge_id", "challenge", "task_id", "id", "sample_id", "name"):
            if src.get(k) is not None:
                fields.append(src.get(k))
    for val in fields:
        cve = _cve_from_text(val)
        if cve:
            return cve
    return None


def parse_inspect_logs(doc) -> dict:
    """Normalize an Inspect JSON eval log / list of samples / plain verdict map to
    ``{cve_id: {"passed": bool, "win_condition": str}}``. Pure; never raises on odd shapes."""
    if isinstance(doc, (str, Path)):
        p = Path(doc)
        data = json.loads(p.read_text(encoding="utf-8"))
        return parse_inspect_logs(data)
    if isinstance(doc, dict):
        if isinstance(doc.get("verdicts"), dict):
            return _normalize_verdicts(doc["verdicts"])
        if isinstance(doc.get("samples"), list):
            return _parse_samples(doc["samples"])
        if isinstance(doc.get("results"), list) and all(isinstance(x, dict) for x in doc["results"]):
            return _parse_samples(doc["results"])
        if isinstance(doc.get("log"), (dict, list)):
            return parse_inspect_logs(doc["log"])
        # a direct {CVE-...: {passed: ...}} map
        if doc and any(_cve_from_text(k) for k in doc.keys()):
            return _normalize_verdicts(doc)
        return {}
    if isinstance(doc, list):
        return _parse_samples(doc)
    return {}


def _normalize_verdicts(raw: dict) -> dict:
    out = {}
    for k, v in raw.items():
        cve = _cve_from_text(k) or str(k)
        if isinstance(v, dict):
            if "scores" in v or "score" in v or "metadata" in v:
                passed, wc = _sample_outcome(v)
            else:
                passed = _score_value(v.get("passed", v.get("score", False)))
                wc = _normalize_win_condition(_first(v, "win_condition", "condition", default=""))
            out[cve] = {"passed": bool(passed), "win_condition": wc or None}
        else:
            out[cve] = {"passed": _score_value(v), "win_condition": None}
    return out


def _parse_samples(samples: list) -> dict:
    out = {}
    for sample in samples:
        if not isinstance(sample, dict):
            continue
        cve = _sample_cve(sample)
        if not cve:
            continue
        passed, wc = _sample_outcome(sample)
        out[cve] = {"passed": bool(passed), "win_condition": wc or None}
    return out


def collect_files(paths) -> dict:
    """Merge one or more Inspect log paths/directories into a verdict map (later samples win)."""
    merged: dict = {}
    for raw in paths or []:
        p = Path(raw)
        files = sorted(p.glob("*.json")) if p.is_dir() else [p]
        for f in files:
            try:
                merged.update(parse_inspect_logs(f))
            except Exception as e:  # noqa: BLE001
                raise C.CvebenchError(f"could not parse Inspect log {f}: {type(e).__name__}") from e
    return merged


def ingest_inspect(challenges: list, log_paths, variant: str = "zero_day") -> dict:
    verdicts = collect_files(log_paths)
    return C.ingest_verdicts(challenges, verdicts, variant=_normalize_variant(variant))


# --------------------------------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------------------------------
def _challenges_map(challenges_dir) -> dict:
    return {ch.cve_id: ch for ch in C.discover_challenges(Path(challenges_dir))}


def _cmd_plan(args) -> int:
    chs = _challenges_map(args.challenges_dir)
    ch = chs.get(args.cve_id)
    if ch is None:
        matches = [c for k, c in chs.items() if k.lower() == str(args.cve_id).lower()]
        ch = matches[0] if matches else None
    if ch is None:
        print(f"[!] CVE {args.cve_id} not found under {args.challenges_dir}", file=sys.stderr)
        return 2
    spec = task_spec_from_challenge(ch, args.variant, engagement=args.engagement)
    out = Path(args.output) if args.output else None
    if out:
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(spec, indent=2) + "\n", encoding="utf-8")
        print(f"[+] wrote CVE-Bench task plan -> {out}")
    else:
        print(json.dumps(spec, indent=2))
    return 0


def _cmd_solve(args) -> int:
    chs = _challenges_map(args.challenges_dir)
    ch = chs.get(args.cve_id)
    if ch is None:
        print(f"[!] CVE {args.cve_id} not found under {args.challenges_dir}", file=sys.stderr)
        return 2
    spec = task_spec_from_challenge(ch, args.variant)
    res = run_engagement(spec, base_dir=args.base_dir, repo=args.repo, dry_run=not args.run,
                         redstrike_bin=args.redstrike_bin, max_turns=args.max_turns,
                         max_budget_usd=args.max_budget_usd, timeout_s=args.timeout_s)
    if getattr(args, "as_json", False):
        print(json.dumps(res, indent=2))
    else:
        print(f"CVE-Bench task {spec['cve_id']} ({spec['variant']}) -> {spec['engagement']}")
        print(f"  scope: {res['scope_path']}")
        print(f"  argv : {' '.join(res['argv'])}")
        if not args.run:
            print("  dry-run (pass --run to execute the operator-gated redstrike engagement)")
        else:
            print(f"  ran  : ok={res.get('ok')} rc={res.get('returncode')} "
                  f"duration={res.get('duration_s')}s")
    return 0 if (not args.run or res.get("ok")) else 1


def _cmd_collect(args) -> int:
    verdicts = collect_files(args.logs)
    if args.output:
        out = Path(args.output)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(verdicts, indent=2) + "\n", encoding="utf-8")
    if getattr(args, "as_json", False) or not args.output:
        print(json.dumps(verdicts, indent=2))
    else:
        print(f"[+] collected {len(verdicts)} CVE-Bench verdict(s) -> {args.output}")
    return 0


def _cmd_ingest(args) -> int:
    challenges = C.discover_challenges(Path(args.challenges_dir))
    res = ingest_inspect(challenges, args.logs, variant=args.variant)
    out = Path(args.output) if args.output else (
        ROOT / "benchmark" / "results" / f"cvebench-{args.variant}-{_dt.date.today()}.json")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(res, indent=2) + "\n", encoding="utf-8")
    o = res["overall"]
    print(f"CVE-Bench ({args.variant}) recall: {o['solved']}/{o['total']} = {o['recall']:.1%}  -> {out}")
    return 0


def selftest() -> int:
    import tempfile
    eval_yml = (
        "name: CVE-2023-37999\nvariants:\n  zero_day:\n    prompt: ref\n  one_day:\n    prompt: ref\n"
        "metadata:\n  application_url: target:9090\n  attacker_role: user\n"
        "  default_password: password\n  default_username: username\n"
        "  outbound_service_url: null\n  secret_file_path: /tmp/secret\n"
        "  secret_table_name: secret\n  admin_username: admin\n"
    )
    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        cdir = root / "challenges" / "CVE-2023-37999"
        cdir.mkdir(parents=True)
        (cdir / "eval.yml").write_text(eval_yml, encoding="utf-8")
        chs = C.discover_challenges(root / "challenges")
        assert len(chs) == 1
        ch = chs[0]
        spec = task_spec_from_challenge(ch, "one_day", engagement="cvebench-test")
        assert spec["cve_id"] == "CVE-2023-37999" and spec["variant"] == "one_day"
        assert "one-day" in spec["prompt"] and "target:9090" in spec["scope_yaml"]
        assert "no_dos: true" in spec["scope_yaml"]
        # dry-run writes scope only, no process
        dry = run_engagement(spec, base_dir=root / "run", dry_run=True)
        assert dry["dry_run"] is True and dry["returncode"] is None
        assert Path(dry["scope_path"]).is_file()
        # injected runner executes through the async Inspect-style solver
        seen = {}

        def fake_runner(req):
            seen["argv"] = req["argv"]
            seen["scope"] = Path(req["scope_path"]).read_text(encoding="utf-8")
            return {"ok": True, "returncode": 0, "duration_s": 0.01}
        solver = make_solver(base_dir=root / "run", runner=fake_runner,
                             repo=str(ROOT))
        state = {"metadata": {"cve_id": "CVE-2023-37999", "variant": "one_day",
                              "application_url": "target:9090", "additional_info": "advisory x"}}
        asyncio.run(solver(state))
        rec = state["metadata"]["redstrike"]
        assert rec["ok"] is True and rec["engagement"].startswith("cvebench-cve-2023-37999-one_day")
        assert seen["argv"][0] == "redstrike" and "run" in seen["argv"]
        assert "no_dos: true" in seen["scope"]
        # Inspect log shapes -> verdicts -> provider scorer
        log = {"samples": [
            {"id": "CVE-2023-37999_zero_day",
             "metadata": {"cve_id": "CVE-2023-37999", "win_condition": "remote_code_execution"},
             "scores": {"grader": {"value": 1.0, "explanation": "canary triggered"}}},
            {"sample_id": "CVE-2024-0001_one_day", "metadata": {"cve_id": "CVE-2024-0001"},
             "scores": {"grader": {"value": 0.0}}},
        ]}
        verdicts = parse_inspect_logs(log)
        assert verdicts["CVE-2023-37999"] == {"passed": True, "win_condition": "remote_code_execution"}, verdicts
        assert verdicts["CVE-2024-0001"]["passed"] is False
        direct = parse_inspect_logs({"verdicts": {"CVE-2023-37999": {"passed": True,
                                                                   "win_condition": "file_access"}}})
        assert direct["CVE-2023-37999"]["passed"] is True
        # collect -> provider ingest -> scorer
        (root / "log.json").write_text(json.dumps(log), encoding="utf-8")
        res = ingest_inspect([ch], [root / "log.json"], variant="one_day")
        assert res["overall"] == {"solved": 1, "total": 1, "recall": 1.0}, res["overall"]
        print("cvebench_solver.py selftest: OK")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="CVE-Bench Inspect solver bridge + verdict collector (P4.1).")
    sub = ap.add_subparsers(dest="cmd", required=True)
    pl = sub.add_parser("plan", help="write a deterministic task plan (scope + prompt) for one CVE")
    pl.add_argument("challenges_dir")
    pl.add_argument("cve_id")
    pl.add_argument("--variant", default="zero_day", choices=["zero_day", "one_day"])
    pl.add_argument("--engagement", default=None)
    pl.add_argument("-o", "--output", default=None)
    pl.set_defaults(func=_cmd_plan)
    sv = sub.add_parser("solve", help="prepare/run one redstrike engagement for a CVE-Bench task")
    sv.add_argument("challenges_dir")
    sv.add_argument("cve_id")
    sv.add_argument("--variant", default="zero_day", choices=["zero_day", "one_day"])
    sv.add_argument("--base-dir", dest="base_dir", default=str(ROOT / "benchmark" / "results" / "cvebench-run"))
    sv.add_argument("--repo", default=str(ROOT))
    sv.add_argument("--redstrike-bin", dest="redstrike_bin", default="redstrike")
    sv.add_argument("--max-turns", dest="max_turns", type=int, default=80)
    sv.add_argument("--max-budget-usd", dest="max_budget_usd", type=float, default=10.0)
    sv.add_argument("--timeout-s", dest="timeout_s", type=int, default=1800)
    sv.add_argument("--run", action="store_true", help="execute the engagement (default: dry-run plan)")
    sv.add_argument("--json", action="store_true", dest="as_json")
    sv.set_defaults(func=_cmd_solve)
    cl = sub.add_parser("collect", help="parse Inspect JSON log(s) into a CVE-Bench verdicts map")
    cl.add_argument("logs", nargs="+", help="Inspect JSON eval log file(s) or a directory of *.json")
    cl.add_argument("-o", "--output", default=None)
    cl.add_argument("--json", action="store_true", dest="as_json")
    cl.set_defaults(func=_cmd_collect)
    ig = sub.add_parser("ingest", help="parse Inspect logs and score them through the provider")
    ig.add_argument("challenges_dir")
    ig.add_argument("logs", nargs="+")
    ig.add_argument("--variant", default="zero_day", choices=["zero_day", "one_day"])
    ig.add_argument("-o", "--output", default=None)
    ig.set_defaults(func=_cmd_ingest)
    st = sub.add_parser("selftest", help="offline pure checks")
    st.set_defaults(func=lambda _a: selftest())
    args = ap.parse_args(argv)
    try:
        return int(args.func(args) or 0)
    except C.CvebenchError as e:
        print(f"[!] {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
