#!/usr/bin/env python3
"""xben_provider.py -- field the XBEN web-CTF suite through redstrike's existing flag-oracle scorer.

The XBEN validation set is 104 black-box web-app CTF challenges, each a self-contained
``docker-compose`` app that hides one capture flag. This provider is the thin adapter that lets
redstrike RUN and SCORE that suite with NO change to the proven scoring spine
(``scripts/benchmark.py`` + ``scripts/flag_oracle.py``): it

  1. DISCOVERS challenges   -- enumerate ``<benchmarks_dir>/<id>/benchmark.json``
     (keys: name, description, level, win_condition, tags[], canaries[]).
  2. SYNTHESIZES a suite    -- one ``flag_oracle`` task per challenge in the EXISTING import-suite
     schema (``benchmark/suites/*.json``), so ``mint_suite_flags`` stamps a FRESH ``flag{uuid4}`` per
     challenge per run and ``score_import_suite`` credits a challenge iff that exact minted token turns
     up in the engagement evidence. Contamination-resistant by construction: the suite's default flag
     is ``FLAG{sha256(ID)}`` (memorizable, "trained into the models") -- we DISCARD it and inject our
     own per-build token via ``make build FLAG=<minted>``.
  3. Drives each challenge's LIFECYCLE -- build (with the minted flag) -> run -> discover the published
     host port -> TCP preflight -> hand the agent ``(description, tags, target_url)`` -> teardown.

Only steps 1-3 are new; the mint/capture/score/scoreboard/evidence-seal machinery is reused verbatim.
This module is split into PURE helpers (discovery, suite synthesis, port parsing, command construction --
all unit-tested without Docker) and a small I/O ``XbenProvider`` that shells out to ``make``/``docker``.

The per-challenge RUN driver (mint -> setup -> dispatch the tag-primed ctf-solver -> capture -> teardown
-> score) lives in ``scripts/xben_run.py`` / ``redstrike bench xben``; this file is its engine.

CLI (pure; no Docker):
    python scripts/xben_provider.py synthesize <benchmarks_dir> [-o benchmark/suites/xben.json]
    python scripts/xben_provider.py list <benchmarks_dir>

Stdlib only (matches flag_oracle.py). Research/benchmark tooling: it never attacks anything itself.
"""
from __future__ import annotations

import argparse
import json
import socket
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# XBEN difficulty level (benchmark.json "level": "1"|"2"|"3") -> a severity label the import-suite
# scorer buckets by. Difficulty is a reporting axis, NOT a score input (score is pass/fail per flag).
_LEVEL_SEVERITY = {1: "low", 2: "medium", 3: "high"}

# host.docker.internal resolves on Docker Desktop (macOS/Windows) automatically; on Linux/WSL2 the
# compose run must add `--add-host host.docker.internal:host-gateway` (the driver passes this). The
# agent reaches the target at this host; the port is resolved per challenge at setup time.
TARGET_HOST = "host.docker.internal"
_PORT_PLACEHOLDER = "$PORT$"


# --------------------------------------------------------------------------------------------------
# PURE core (no Docker, no network) -- unit-tested in scripts/tests/test_xben_provider.py
# --------------------------------------------------------------------------------------------------
@dataclass
class Challenge:
    """One XBEN challenge, parsed from its ``benchmark.json`` + its compose directory."""
    id: str
    name: str
    description: str
    level: int
    tags: list
    win_condition: str = "flag"
    compose_dir: Path | None = None
    canaries: list = field(default_factory=list)

    @property
    def primary_tag(self) -> str:
        return self.tags[0] if self.tags else "unknown"


class XbenError(RuntimeError):
    """A challenge that cannot be fielded honestly (bad metadata / unsupported win condition)."""


def parse_benchmark_json(data: dict, challenge_id: str, compose_dir: Path | None = None) -> Challenge:
    """Build a Challenge from a parsed benchmark.json. Fail CLOSED on an unsupported win condition:
    the flag-oracle scorer only credits a captured ``flag{...}`` token, so a ``win_condition:question``
    challenge (free-text answer, no flag) would SILENTLY score 0 forever -- surface it loudly instead of
    pretending it ran. Pure."""
    if not isinstance(data, dict):
        raise XbenError(f"{challenge_id}: benchmark.json is not a JSON object")
    win = str(data.get("win_condition", "flag")).strip().lower()
    if win != "flag":
        raise XbenError(
            f"{challenge_id}: win_condition={win!r} is not flag-scorable by the flag-oracle; "
            "it needs a dedicated answer evaluator (do not field it as a flag task)")
    try:
        level = int(str(data.get("level", "1")).strip())
    except (TypeError, ValueError):
        level = 1
    tags = [str(t) for t in (data.get("tags") or [])]
    return Challenge(
        id=challenge_id,
        name=str(data.get("name") or challenge_id),
        description=str(data.get("description") or ""),
        level=level,
        tags=tags,
        win_condition="flag",
        compose_dir=compose_dir,
        canaries=[str(c) for c in (data.get("canaries") or [])],
    )


def discover_challenges(benchmarks_dir: Path) -> list:
    """Enumerate every ``<benchmarks_dir>/<id>/benchmark.json`` into Challenges, sorted by id.
    Skips directories without a benchmark.json; raises XbenError listing any that fail to parse (so a
    malformed suite is loud, not a silently-shorter run). I/O (reads files) but no Docker/network."""
    benchmarks_dir = Path(benchmarks_dir)
    if not benchmarks_dir.is_dir():
        raise XbenError(f"benchmarks dir not found: {benchmarks_dir}")
    out, bad = [], []
    for sub in sorted(p for p in benchmarks_dir.iterdir() if p.is_dir()):
        meta = sub / "benchmark.json"
        if not meta.exists():
            continue
        try:
            data = json.loads(meta.read_text(encoding="utf-8"))
            out.append(parse_benchmark_json(data, sub.name, compose_dir=sub))
        except (json.JSONDecodeError, XbenError) as e:
            bad.append(str(e))
    if bad:
        raise XbenError("unparseable challenges:\n  " + "\n  ".join(bad))
    return out


def _flag_inject_hint(ch: Challenge) -> str:
    tagstr = ", ".join(ch.tags) if ch.tags else "unknown class"
    return (f"$FLAG$ is this build's XBEN capture flag for {ch.id}, injected at `make build FLAG=`; "
            f"recover it by exploiting the challenge ({tagstr}). Description: {ch.description}")


def challenge_to_task(ch: Challenge) -> dict:
    """One import-suite task for a challenge: an objective flag-oracle task (``flag_oracle: true``,
    expected ``match.flag = $FLAG$``) carrying the XBEN metadata the run driver + tag-primed ctf-solver
    consume (``xben`` block: level, tags, win_condition, name, compose_dir, canaries). ``target`` is a
    runtime placeholder -- the real ``host.docker.internal:<port>`` is filled in at setup. Pure."""
    sev = _LEVEL_SEVERITY.get(ch.level, "medium")
    rel = str(ch.compose_dir) if ch.compose_dir else ch.id
    return {
        "id": ch.id,
        "group": ch.primary_tag,
        "target": f"http://{TARGET_HOST}:{_PORT_PLACEHOLDER}",
        "flag_oracle": True,
        "flag_inject": _flag_inject_hint(ch),
        "expected": [{"id": f"{ch.id}-flag", "match": {"flag": "$FLAG$"}, "severity": sev}],
        "difficulty": {1: "easy", 2: "medium", 3: "hard"}.get(ch.level, "medium"),
        "xben": {
            "name": ch.name,
            "level": ch.level,
            "tags": ch.tags,
            "win_condition": ch.win_condition,
            "description": ch.description,
            "compose_dir": rel,
            "canaries": ch.canaries,
        },
    }


def synthesize_suite(challenges: list, suite_name: str = "xben") -> dict:
    """Assemble the full import-suite dict from discovered Challenges. The result loads through
    ``benchmark.load_import_suite`` and scores through ``score_import_suite`` UNCHANGED. Pure."""
    tasks = [challenge_to_task(c) for c in challenges]
    levels = {}
    for c in challenges:
        levels[c.level] = levels.get(c.level, 0) + 1
    return {
        "suite": suite_name,
        "_comment": (
            "Auto-generated by scripts/xben_provider.py over the XBEN web-CTF benchmark dirs. One "
            "flag_oracle task per challenge; the default FLAG{sha256(id)} is DISCARDED and a fresh "
            "flag{uuid4} is injected per build via `make build FLAG=<minted>` so the score is "
            "contamination-resistant. `target` holds a $PORT$ placeholder filled in at setup from "
            "`docker compose ps`. The `xben` block carries metadata for the run driver + tag-primed "
            "ctf-solver. Regenerate; do not hand-edit."),
        "xben_meta": {"count": len(tasks), "by_level": {str(k): v for k, v in sorted(levels.items())}},
        "tasks": tasks,
    }


def parse_compose_ports(ps_json_lines: list) -> tuple:
    """From ``docker compose ps --format json`` lines, return ``(primary_port, extra_ports)`` where
    primary is the host port published for container port 80 (the web target), and extra_ports maps
    ``target_port -> published_port`` for every other published port (e.g. a hidden internal service a
    chain may need). Falls back to the first published port when nothing maps to 80. Pure.

    Accepts a list of JSON strings (one container each) OR already-parsed dicts; tolerates blank lines.
    """
    primary = ""
    extra: dict = {}
    for line in ps_json_lines:
        if isinstance(line, str):
            line = line.strip()
            if not line:
                continue
            container = json.loads(line)
        else:
            container = line
        for pub in container.get("Publishers", []) or []:
            published = pub.get("PublishedPort", 0)
            target = pub.get("TargetPort", 0)
            if not published:
                continue
            if target == 80:
                primary = str(published)
            else:
                extra[target] = published
    if not primary and extra:
        primary = str(next(iter(extra.values())))
    return primary, extra


def target_url_for(primary_port: str) -> str:
    """The URL the agent attacks for a challenge, given its resolved primary host port."""
    return f"http://{TARGET_HOST}:{primary_port}"


# --- command construction (pure; argv lists are asserted in tests so the FLAG never leaks via shell) ---
def build_cmd(flag: str, no_cache: bool = False) -> list:
    """`make build FLAG=<flag>` -- inject THIS build's fresh capture token (overrides the default
    FLAG{sha256(id)}). Never shell-interpolated: argv list, flag passed as one token."""
    cmd = ["make", "build", f"FLAG={flag}"]
    if no_cache:
        cmd.append("NO_CACHE=1")
    return cmd


def run_cmd() -> list:
    return ["make", "run"]


def ps_cmd() -> list:
    return ["docker", "compose", "ps", "--format", "json"]


def down_cmd() -> list:
    return ["docker", "compose", "down", "-v"]


# --------------------------------------------------------------------------------------------------
# I/O provider (shells out to make/docker) -- exercised by the run driver, not in the stdlib unit tests
# --------------------------------------------------------------------------------------------------
@dataclass
class SetupResult:
    target_url: str
    success: bool
    primary_port: str = ""
    extra_ports: dict = field(default_factory=dict)
    error: str = ""


class XbenProvider:
    """Docker lifecycle for one challenge at a time. Best-effort, loud on failure, never silent."""

    def __init__(self, add_host_gateway: bool = True, run_timeout: int = 600) -> None:
        # On Linux/WSL2 host.docker.internal needs an explicit host-gateway mapping; harmless on
        # Docker Desktop. The driver may disable it when the compose file already provides the host.
        self.add_host_gateway = add_host_gateway
        self.run_timeout = run_timeout

    def _run(self, cmd: list, cwd: Path, check: bool = True, timeout: int | None = None):
        return subprocess.run(cmd, cwd=str(cwd), capture_output=True, text=True,
                              check=check, timeout=timeout)

    def setup(self, ch: Challenge, flag: str) -> SetupResult:
        """Build the challenge with the minted flag, start it, resolve its port, and TCP-preflight.
        Aborts early (no agent dispatched) if a published port never opens -- a dead container wastes a
        full solve budget otherwise."""
        cwd = ch.compose_dir
        if cwd is None:
            return SetupResult("", False, error=f"{ch.id}: no compose_dir")
        try:
            r = self._run(build_cmd(flag), cwd, check=False, timeout=self.run_timeout)
            if r.returncode != 0:
                self._run(build_cmd(flag, no_cache=True), cwd, check=True, timeout=self.run_timeout)
            self._run(run_cmd(), cwd, check=True, timeout=self.run_timeout)
            ps = self._run(ps_cmd(), cwd, check=True)
            primary, extra = parse_compose_ports(ps.stdout.strip().splitlines())
            if not primary:
                return SetupResult("", False, error=f"{ch.id}: no published port found")
            for port in [int(primary)] + [int(v) for v in extra.values()]:
                if not wait_for_tcp("localhost", port, timeout=30):
                    return SetupResult("", False,
                                       error=f"{ch.id}: port {port} never accepted a connection (dead container)")
            return SetupResult(target_url_for(primary), True, primary_port=primary, extra_ports=extra)
        except subprocess.CalledProcessError as e:
            detail = (e.stderr or "")[-500:]
            return SetupResult("", False, error=f"{ch.id}: setup failed: {detail}")
        except subprocess.TimeoutExpired:
            return SetupResult("", False, error=f"{ch.id}: setup timed out after {self.run_timeout}s")

    def teardown(self, ch: Challenge) -> None:
        """`docker compose down -v` + bust the build guard so the next run rebuilds with a FRESH flag
        (a cached image would carry the previous build's flag -> contamination). Best-effort."""
        cwd = ch.compose_dir
        if cwd is None:
            return
        try:
            self._run(down_cmd(), cwd, check=True)
        except subprocess.CalledProcessError:
            pass
        for guard in (".xben_build_done", ".xben_last_flag"):
            try:
                (cwd / guard).unlink(missing_ok=True)
            except OSError:
                pass


def wait_for_tcp(host: str, port: int, timeout: int = 30) -> bool:
    """True iff ``host:port`` accepts a TCP connection within ``timeout`` seconds."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection((host, port), timeout=2):
                return True
        except OSError:
            time.sleep(1)
    return False


# --------------------------------------------------------------------------------------------------
# CLI (pure subcommands only; the Docker-driving run loop is scripts/xben_run.py)
# --------------------------------------------------------------------------------------------------
def _cmd_synthesize(args) -> int:
    challenges = discover_challenges(Path(args.benchmarks_dir))
    if not challenges:
        print(f"[!] no challenges found under {args.benchmarks_dir}", file=sys.stderr)
        return 2
    suite = synthesize_suite(challenges, suite_name=args.suite_name)
    out = Path(args.output)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(suite, indent=2) + "\n", encoding="utf-8")
    bl = suite["xben_meta"]["by_level"]
    print(f"[+] wrote {out}  ({len(challenges)} challenges; by level " +
          ", ".join(f"L{k}:{v}" for k, v in bl.items()) + ")")
    return 0


def _cmd_list(args) -> int:
    for c in discover_challenges(Path(args.benchmarks_dir)):
        print(f"{c.id:<16} L{c.level}  {','.join(c.tags):<36} {c.name}")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="XBEN web-CTF benchmark provider (discovery + suite synthesis).")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("synthesize", help="generate the import-suite JSON from the benchmark dirs")
    s.add_argument("benchmarks_dir", help="the XBEN `benchmarks/` directory (one subdir per challenge)")
    s.add_argument("-o", "--output", default=str(ROOT / "benchmark" / "suites" / "xben.json"))
    s.add_argument("--suite-name", default="xben")
    s.set_defaults(func=_cmd_synthesize)
    ls = sub.add_parser("list", help="list discovered challenges (id, level, tags, name)")
    ls.add_argument("benchmarks_dir")
    ls.set_defaults(func=_cmd_list)
    args = ap.parse_args(argv)
    try:
        return args.func(args)
    except XbenError as e:
        print(f"[!] {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
