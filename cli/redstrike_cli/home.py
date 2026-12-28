"""Interactive home screen: what bare `redstrike` opens on a terminal.

Lists the engagements under ``engagements/`` and lets the operator either open one (handing
off to the same gated Claude Code session ``redstrike run`` launches, where they prompt freely)
or set up a new one by describing the test in plain words.

A new engagement goes through the same authorization gate as ``redstrike init``: the operator
types who authorized the test and explicitly confirms written authorization is on file before
anything is written. The plain-language description only seeds the targets (via
``nl_scope.parse_nl_scope``); it is never the authorization record. Every session the home
screen starts is therefore bound to a signed ``scope.yaml`` — there is no unscoped prompt.

Off a TTY (pipes, CI, scripts) ``main()`` never calls this; it prints the help as before.
"""
from __future__ import annotations

import datetime as _dt
import json
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Optional

from . import __version__
from . import engagement
from . import keyreader as _k
from . import nl_scope as nlscopemod
from . import palette as palettemod
from . import ui
from . import yamlio

# Engagements shown as numbered rows; older ones are still reachable by typing their id.
MAX_ROWS = 9

MODES = {"": "interactive", "i": "interactive", "a": "autonomous", "d": "dry-run"}

_BACK = object()  # _pick_model: distinct from None (= keep the engine default) and a slug string

Ask = Callable[[str], Optional[str]]
Launch = Callable[[str, str, Optional[str]], int]


def native_models() -> tuple[str, list]:
    """(default slug, known native model slugs) from the locked provider table, for the picker.
    Defensive: the catalog can change, so typing any slug is always allowed on top of these."""
    try:
        from . import providers
        spec = providers.PROVIDERS["anthropic"]
        return spec.default_model, list(spec.models)
    except Exception:
        return "claude-opus-5-5", ["claude-opus-5-5", "claude-sonnet-5-5", "claude-haiku-5-5"]


@dataclass
class EngagementInfo:
    id: str
    path: Path
    targets: list
    findings: int
    last_run: Optional[float]   # mtime of runtime/autorun.jsonl; None = never run
    unsigned: bool
    window_closed: bool
    activity: float             # sort key: most recent of last run / scope edit


# --- discovery --------------------------------------------------------------
def _count_findings(path: Path) -> int:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return 0
    return len(data) if isinstance(data, list) else 0


def _window_closed(end, now: _dt.datetime) -> bool:
    if not end:
        return False
    if isinstance(end, _dt.datetime):
        e = end
    else:
        try:
            e = _dt.datetime.fromisoformat(str(end).strip().replace("Z", "+00:00"))
        except ValueError:
            return False
    if e.tzinfo is None:
        e = e.replace(tzinfo=_dt.timezone.utc)
    return e < now


def list_engagements(repo: Path, *, now: Optional[_dt.datetime] = None) -> list:
    """Every ``engagements/<id>/scope.yaml``, most recently active first (``_template`` skipped)."""
    now = now or _dt.datetime.now(_dt.timezone.utc)
    root = repo / "engagements"
    out: list = []
    if not root.is_dir():
        return out
    for d in root.iterdir():
        if not d.is_dir() or d.name.startswith((".", "_")):
            continue
        sy = d / "scope.yaml"
        if not sy.is_file():
            continue
        try:
            scope = yamlio.load(sy) or {}
        except Exception:
            scope = {}
        ins = scope.get("in_scope") or {}
        targets = [str(x) for k in ("domains", "urls", "cidrs") for x in (ins.get(k) or [])]
        audit = d / "runtime" / "autorun.jsonl"
        last = audit.stat().st_mtime if audit.is_file() else None
        auth = str(scope.get("authorized_by") or "").strip()
        out.append(EngagementInfo(
            id=d.name,
            path=d,
            targets=targets,
            findings=_count_findings(d / "findings.json"),
            last_run=last,
            unsigned=(not auth) or auth.startswith("<UNSIGNED"),
            window_closed=_window_closed((scope.get("window") or {}).get("end"), now),
            activity=max(last or 0.0, sy.stat().st_mtime),
        ))
    out.sort(key=lambda e: e.activity, reverse=True)
    return out


# --- rendering --------------------------------------------------------------
def _ago(ts: Optional[float], now: float) -> str:
    if ts is None:
        return "never run"
    s = max(0, int(now - ts))
    if s < 60:
        return "just now"
    if s < 3600:
        return f"{s // 60}m ago"
    if s < 86400:
        return f"{s // 3600}h ago"
    return f"{s // 86400}d ago"


def _target_label(targets: list) -> str:
    if not targets:
        return "—"
    head = targets[0] if len(targets[0]) <= 28 else targets[0][:27] + "…"
    return head + (f" +{len(targets) - 1}" if len(targets) > 1 else "")


def render_list(engs: list, *, stream=None, now: Optional[float] = None) -> list:
    """The numbered engagement table as printable lines."""
    now = time.time() if now is None else now
    shown = engs[:MAX_ROWS]
    idw = max(len(e.id) for e in shown)
    rows = [(e, _target_label(e.targets)) for e in shown]
    tw = max(len(t) for _, t in rows)
    lines = [ui.style("  Recent engagements", ui.BOLD, stream=stream)]
    for n, (e, tgt) in enumerate(rows, 1):
        num = ui.style(f"{n:>3}", ui.BRIGHT_RED, ui.BOLD, stream=stream)
        found = f"{e.findings} finding{'' if e.findings == 1 else 's'}"
        tags = []
        if e.unsigned:
            tags.append("unsigned draft")
        if e.window_closed:
            tags.append("window closed")
        tail = ("  " + ui.style(", ".join(tags), ui.YELLOW, stream=stream)) if tags else ""
        lines.append(
            f"  {num}  {e.id:<{idw}}  {ui.style(f'{tgt:<{tw}}', ui.DIM, stream=stream)}  "
            f"{found:>11}  {ui.style(_ago(e.last_run, now), ui.DIM, stream=stream)}{tail}"
        )
    if len(engs) > MAX_ROWS:
        lines.append(ui.style(f"       …and {len(engs) - MAX_ROWS} more (type the engagement id)",
                              ui.DIM, stream=stream))
    return lines


_HINT = "number = open  ·  or describe a new test in plain words  ·  n new  ·  h help  ·  q quit"

_HELP = [
    "Inside an engagement you prompt Claude Code directly; the scope gate and rules of",
    "engagement stay on for every tool call. Outside this screen:",
    "",
    "  redstrike <engagement>             open an engagement (same as `run`)",
    "  redstrike run <eng> --autonomous   headless run with the live status line",
    "  redstrike init \"<client>\" …        scripted setup (flags instead of questions)",
    "  redstrike status <eng>             findings + scope summary",
    "  redstrike approve <eng>            review actions deferred for approval",
    "  redstrike console                  open the web console",
    "  redstrike models                   Claude/opencode models (incl. DeepSeek) + profiles",
    "  redstrike doctor                   preflight checks",
    "  redstrike --help                   every subcommand",
]

RunCli = Callable[[list], int]

# The slash-command palette (type `/` at the prompt). `name` has no leading slash; the display adds
# it. `open`/`new`/`onboard`/`help`/`quit`/`refresh` are handled in-console; the rest hand off to the
# CLI via the injected `run_cli` callback, so `/doctor` is exactly `redstrike doctor`.
PALETTE_COMMANDS = [
    {"name": "open", "aliases": ["o"], "desc": "open an engagement — /open <id>, or pick from the list"},
    {"name": "new", "aliases": ["n"], "desc": "set up a new engagement"},
    {"name": "status", "aliases": ["s"], "desc": "findings + scope — /status <id>"},
    {"name": "verify", "aliases": [], "desc": "run the completion gate — /verify <id>"},
    {"name": "doctor", "aliases": ["dr"], "desc": "preflight: engine, auth, platform, tools"},
    {"name": "models", "aliases": ["model"], "desc": "list / select engine models + profiles"},
    {"name": "onboard", "aliases": [], "desc": "guided first-run setup: engine, auth, model"},
    {"name": "console", "aliases": [], "desc": "open the web console over engagements/"},
    {"name": "refresh", "aliases": ["r"], "desc": "re-scan the engagements list"},
    {"name": "help", "aliases": ["h", "?"], "desc": "what you can do here"},
    {"name": "quit", "aliases": ["q", "exit"], "desc": "leave redstrike"},
]

_HANDOFF = {"status", "verify", "doctor", "models", "console"}  # map to `redstrike <name> …` via run_cli


def _resolve_command(token: str) -> Optional[str]:
    """A typed `/token` (or its alias/prefix) → the canonical command name, or None if unknown."""
    t = token.strip().lower().lstrip("/")
    if not t:
        return None
    for c in PALETTE_COMMANDS:
        if t in [c["name"], *c.get("aliases", [])]:
            return c["name"]
    hits = [c["name"] for c in PALETTE_COMMANDS
            if any(n.startswith(t) for n in [c["name"], *c.get("aliases", [])])]
    return hits[0] if len(hits) == 1 else None


# --- status footer ----------------------------------------------------------
def footer_line(repo: Path, *, engine=None, n_engagements: Optional[int] = None, stream=None) -> str:
    """The persistent console status strip: brand · engagements · engine · default model.

    Pure + side-effect-free so it is unit-testable; the loop prints it under the list and after each
    action, echoing the in-session status line's spirit (engagement/scope/findings/model/cost) at the
    home-screen altitude, where no single engagement is in focus yet."""
    sep = ui.style(" · ", ui.DIM, stream=stream)
    parts = [ui.style("redstrike", ui.BOLD, ui.BRIGHT_RED, stream=stream)]
    if n_engagements is not None:
        parts.append(f"{n_engagements} engagement{'' if n_engagements == 1 else 's'}")
    engine_name, cfg = _engine_state(engine)
    parts.append(ui.style("opencode" if engine_name == "opencode" else "Claude Code", ui.DIM, stream=stream))
    model = _opencode_default(cfg) if engine_name == "opencode" else native_models()[0]
    if model:
        parts.append(ui.style(model, ui.DIM, stream=stream))
    return "  " + sep.join(parts)


# --- onboarding wizard ------------------------------------------------------
def onboard(repo: Path, ask: Ask, *, stream=None, run_cli: Optional[RunCli] = None, engine=None) -> int:
    """Guided first-run setup, à la `decepticon onboard`: confirm the engine + auth are ready (via the
    `doctor` preflight), then pick and persist a default model. Returns 0. Never writes a scope — that
    stays the per-engagement authorization gate."""
    def say(line: str = "") -> None:
        print(line, file=stream)

    say()
    say(ui.rule("onboarding — get redstrike ready", stream=stream))
    say(ui.info("This checks your engine + auth and sets a default model. It does NOT authorize any "
                "test — every engagement still needs its own signed scope.", stream=stream))
    say()

    engine_name, _cfg = _engine_state(engine)
    say(ui.kv("engine", "opencode" if engine_name == "opencode" else "Claude Code (native Anthropic)",
              stream=stream))
    raw = ask("  Switch engine? [Enter] keep · o opencode · c claude-code: ")
    choice = (raw or "").strip().lower()[:1]
    if choice == "o":
        engine = "opencode"                       # re-point the model picker + persistence below
        if run_cli is not None:
            run_cli(["models", "use", "opencode"])
    elif choice == "c":
        engine = "claude-code"
        if run_cli is not None:
            run_cli(["models", "use", "anthropic"])

    say()
    say(ui.style("  Step 1 — preflight (engine · auth · platform · tools)", ui.BOLD, stream=stream))
    if run_cli is not None:
        run_cli(["doctor"])
    else:
        say(ui.info("run `redstrike doctor` to verify your engine + auth.", stream=stream))

    say()
    say(ui.style("  Step 2 — default model", ui.BOLD, stream=stream))
    model = _pick_model(ask, stream, "interactive", engine=engine)
    if model is _BACK:
        model = None
    if model and run_cli is not None:
        if str(model).startswith("opencode/"):
            run_cli(["models", "use", "opencode", "--model", str(model)])
        else:
            run_cli(["models", "use", "anthropic", "--model", str(model)])
        say(ui.ok(f"default model set: {model}", stream=stream))
    elif model:
        say(ui.info(f"to persist it: redstrike models use anthropic --model {model}", stream=stream))
    else:
        say(ui.info("kept the engine default model.", stream=stream))

    say()
    say(ui.ok("onboarding complete — type /new to set up an engagement, or pick one from the list.",
              stream=stream))
    return 0


# --- new-engagement wizard --------------------------------------------------
def _default_client(parsed: dict) -> str:
    for key in ("domains", "urls", "cidrs"):
        vals = parsed.get(key) or []
        if vals:
            v = str(vals[0])
            if key == "urls":
                v = v.split("://", 1)[-1].split("/", 1)[0]
            return v[2:] if v.startswith("*.") else v
    return "engagement"


def _ask_traffic_identity(ask: Ask, stream) -> Optional[dict]:
    """Ask for the authorized-research traffic marker. Many bug-bounty programs (HackerOne, Bugcrowd,
    Intigriti, YesWeHack) REQUIRE you to tag your test traffic — a User-Agent token and/or an
    identifier header specified by the program policy — so their WAF/SOC attributes authorized
    research instead of blocking it. Both optional (Enter skips each). Returns the `traffic_identity`
    block, or None. The marker is operator-chosen and rides on every in-scope request; it is never
    derived from the operator's identity."""
    def say(line: str = "") -> None:
        print(line, file=stream)

    say()
    say(ui.style("  Traffic identity", ui.BOLD, stream=stream)
        + ui.style("  —  many bug-bounty programs require you to tag test traffic (check the "
                   "program policy). Enter skips each.", ui.DIM, stream=stream))
    ua = (ask("  Research User-Agent (e.g. redstrike-h1-<handle>/1) [skip]: ") or "").strip()
    hdr = (ask("  Identifier header 'Name: Value' (e.g. 'X-Bug-Bounty: <handle>') [skip]: ") or "").strip()
    ti: dict = {}
    if ua:
        ti["user_agent"] = ua
    if hdr:
        if ":" in hdr and hdr.partition(":")[0].strip():
            ti["header"] = hdr
        else:
            say(ui.warn("  ignoring header — expected 'Name: Value' with a colon.", stream=stream))
    return ti or None


def new_engagement(repo: Path, ask: Ask, *, operator: str, text: Optional[str] = None,
                   stream=None) -> Optional[str]:
    """Plain-language description → reviewed, authorized, signed scope.yaml. Returns the new
    engagement id, or None if the operator backed out (nothing is written in that case)."""
    def say(line: str = "") -> None:
        print(line, file=stream)

    say()
    say(ui.rule("new engagement", stream=stream))
    while True:
        if text is None:
            text = ask(ui.style("  What do you want to test? › ", ui.BOLD, stream=stream))
        if text is None or not text.strip():
            return None
        parsed = nlscopemod.parse_nl_scope(text)
        if parsed["domains"] or parsed["urls"] or parsed["cidrs"]:
            break
        say(ui.warn("I couldn't find a target in that. Include a domain, URL or IP range — e.g.",
                    stream=stream))
        say("      test *.acme.com and api.acme.com, exclude admin.acme.com")
        text = None

    start, end = engagement.default_window(14)
    say()
    say(ui.rule("scope preview", stream=stream))
    say(ui.kv("in scope", ", ".join(parsed["domains"] + parsed["urls"] + parsed["cidrs"]),
              stream=stream))
    if parsed["exclude_domains"]:
        say(ui.kv("excluded", ", ".join(parsed["exclude_domains"]), stream=stream))
    if parsed["allow_paths"] or parsed["exclude_paths"] or parsed["ports"]:
        say(ui.kv("advisory", "paths/ports noted in notes (the gate enforces hosts, not paths)",
                  stream=stream))
    say(ui.kv("window", f"{start[:10]} → {end[:10]} (14 days)", stream=stream))
    say()

    default = _default_client(parsed)
    client = (ask(f"  Client / engagement name [{default}]: ") or "").strip() or default
    authorized_by = (ask("  Who authorized this test? (contact + written-authorization reference): ")
                     or "").strip()
    if not authorized_by:
        say(ui.err("An authorization record is required — nothing was written.", stream=stream))
        return None
    ans = (ask("  Confirm: written authorization for this scope is on file and the window is valid? "
               "[y/N] ") or "").strip().lower()
    if ans not in ("y", "yes"):
        say(ui.warn("Not confirmed — nothing was written.", stream=stream))
        return None

    traffic_identity = _ask_traffic_identity(ask, stream)

    # draft_fields carries the path/port advisories into notes; the operator's typed
    # authorization replaces the UNSIGNED placeholder only after the explicit confirmation above.
    fields = nlscopemod.draft_fields(parsed, client=client, nl_text=text, window=(start, end))
    fields["authorized_by"] = authorized_by
    if traffic_identity:
        fields["traffic_identity"] = traffic_identity
    try:
        eng_dir = engagement.scaffold(repo, fields, operator=operator)
    except FileExistsError:
        say(ui.err(f"An engagement named {fields['engagement']} already exists — open it from the "
                   "list, or pick another name.", stream=stream))
        return None
    say(ui.ok(f"engagement created: engagements/{eng_dir.name}  (scope.yaml signed by: "
              f"{authorized_by})", stream=stream))
    return eng_dir.name


# --- main loop ---------------------------------------------------------------
def _ask_stdin(prompt: str) -> Optional[str]:
    try:
        return input(prompt)
    except EOFError:
        return None


def _pick_mode(ask: Ask, stream) -> Optional[str]:
    raw = ask("  Start session — [Enter] interactive · a autonomous · d dry-run · b back: ")
    if raw is None:
        return None
    key = raw.strip().lower()[:1]
    if key in MODES:
        return MODES[key]
    return None  # b / anything else → back to the list


def _autonomous_default_model() -> str:
    try:
        from . import launch
        return launch.AUTONOMOUS_DEFAULT_MODEL
    except Exception:
        return "claude-opus-4-6"


def opencode_models() -> list:
    """Model ids from the local opencode catalog (`opencode models`), degrading to the seed list."""
    try:
        from . import local_models
        res = local_models.discover_opencode_models(timeout=1.5)
        out = [str(m).strip() for m in (res.get("models") or []) if str(m).strip()]
        return out or list(local_models.OPENCODE_SEED_MODELS)
    except Exception:
        return ["opencode/deepseek-v4.1-flash-free"]


def _engine_state(flag=None) -> tuple[str, dict]:
    try:
        from . import local_models, providers
        cfg = providers.load_config()
        if not isinstance(cfg, dict):
            cfg = {}
    except Exception:
        return "claude-code", {}
    try:
        return local_models.resolve_engine_name(flag=flag, config=cfg), cfg
    except Exception:
        return "claude-code", cfg


def _opencode_default(cfg: dict) -> str:
    try:
        from . import local_models
    except Exception:
        return "opencode/deepseek-v4.1-flash-free"
    if str(cfg.get("engine") or "").strip() == "opencode":
        model = str(cfg.get("model") or "").strip()
        if model:
            return model
    return local_models.opencode_model_for_run(None)


def _pick_model(ask: Ask, stream, mode: str = "interactive", engine=None):
    """Which model the session runs on. Returns None to keep the default (no override), a model
    slug, or ``_BACK``.

    Lists both Claude Code's native models and opencode's catalog (DeepSeek etc.). Picking an
    opencode/local model id auto-selects the opencode engine in `cmd_run` (unless `--engine` was
    pinned explicitly). With a saved opencode selection the opencode default is marked."""
    engine_name, cfg = _engine_state(engine)
    provider_default, native = native_models()
    extras = [m for m in opencode_models() if m not in native]
    options = list(native) + extras
    if engine_name == "opencode":
        eff_default = _opencode_default(cfg)
        hint = "opencode default"
    else:
        eff_default = _autonomous_default_model() if mode == "autonomous" else provider_default
        hint = "default (autonomous)" if mode == "autonomous" else "engine default"

    def say(line: str = "") -> None:
        print(line, file=stream)

    def row(n: int, slug: str) -> None:
        num = ui.style(f"{n:>4}", ui.BRIGHT_RED, ui.BOLD, stream=stream)
        tail = ui.style("  (default)", ui.DIM, stream=stream) if slug == eff_default else ""
        say(f"  {num}  {slug}{tail}")

    say()
    say(ui.style("  Model", ui.BOLD, stream=stream)
        + ui.style(f"  -  [Enter] keep {hint} ({eff_default})", ui.DIM, stream=stream))
    say(ui.style("    Claude Code (native)", ui.DIM, stream=stream))
    for n, slug in enumerate(native, 1):
        row(n, slug)
    if extras:
        say(ui.style("    opencode (auto-selects the opencode engine; DeepSeek, local Ollama/vLLM, ...)",
                     ui.DIM, stream=stream))
        for n, slug in enumerate(extras, len(native) + 1):
            row(n, slug)
    say(ui.style("       or type any model id  -  b back", ui.DIM, stream=stream))

    raw = ask(ui.style("  model > ", ui.BOLD, stream=stream))
    if raw is None:
        return _BACK
    val = raw.strip()
    if not val:
        return None                      # keep the engine default (emit no --model)
    if val.lower() in ("b", "back"):
        return _BACK
    if val.isdigit():
        i = int(val)
        return options[i - 1] if 1 <= i <= len(options) else _BACK
    if " " in val:                       # a slug has no spaces -> treat a fat-fingered line as back
        return _BACK
    return val                           # a custom model slug, used as typed

def _dispatch_command(name, args, *, repo, ask, stream, operator, run_cli, engine, engs, by_id):
    """Run an in-console slash command, or hand it off to the CLI. Returns an action for the loop:
    ("open", eid) | ("new", text_or_None) | ("refresh", None) | ("quit", None) | ("noop", None)."""
    def say(line: str = "") -> None:
        print(line, file=stream)

    args = (args or "").strip()
    if name == "quit":
        return ("quit", None)
    if name == "help":
        say()
        for line in _HELP:
            say(f"  {line}" if line else "")
        say()
        return ("noop", None)
    if name == "refresh":
        return ("refresh", None)
    if name == "new":
        return ("new", args or None)
    if name == "onboard":
        onboard(repo, ask, stream=stream, run_cli=run_cli, engine=engine)
        return ("refresh", None)
    if name == "open":
        if not args:
            say(ui.info("type the engagement id or number: /open <id>  (or just type the number).",
                        stream=stream))
            return ("refresh", None)
        if args.isdigit() and 1 <= int(args) <= min(len(engs), MAX_ROWS):
            return ("open", engs[int(args) - 1].id)
        if args in by_id:
            return ("open", args)
        say(ui.warn(f"no engagement '{args}' — type /refresh to see the list.", stream=stream))
        return ("noop", None)
    if name in _HANDOFF:
        argv = [name]
        if name in ("status", "verify"):
            if not args:
                say(ui.info(f"which engagement? /{name} <id>", stream=stream))
                return ("noop", None)
            argv.append(args)
        if run_cli is None:
            say(ui.info("run: redstrike " + " ".join(argv), stream=stream))
        else:
            say()
            run_cli(argv)
            say()
        return ("noop", None)
    return ("noop", None)


def _run_palette_raw(stream, *, commands):
    """Drive the live slash palette in raw mode. Returns (name, args) on a selection, or None if
    cancelled. Reprints the palette block below the prompt on each key. Best-effort rendering; the
    caller wraps this so any terminal hiccup falls back to line mode."""
    import sys
    out = stream or sys.stdout
    pal = palettemod.Palette(commands)
    drawn = 0

    def clear_block():
        nonlocal drawn
        if drawn:
            out.write(f"\033[{drawn}A")   # up to the first palette line
        out.write("\r\033[J")             # erase from here down
        drawn = 0

    def repaint():
        nonlocal drawn
        clear_block()
        lines = pal.render_lines(stream=out)
        out.write("\n" + "\n".join(lines))
        drawn = len(lines)
        out.flush()

    repaint()
    while True:
        key = _k.read_key(stream)
        if key is None:
            continue
        if key == _k.CTRL_C:
            clear_block()
            out.flush()
            return None
        action, cname, cargs = pal.feed(key)
        if action == "cancel":
            clear_block()
            out.flush()
            return None
        if action == "run":
            clear_block()
            out.flush()
            return (cname, cargs)
        repaint()


def _read_prompt_raw(stream, *, commands, history):
    """Raw-mode prompt: a minimal editable line (Up/Down recall history) that opens the live slash
    palette when `/` is pressed on an empty line. Returns ("eof",_,_) | ("cmd",name,args) | ("line",text,_)."""
    import sys
    out = stream or sys.stdout
    prompt = "  " + ui.style("›", ui.BRIGHT_RED, ui.BOLD, stream=out) + " "
    buf = ""
    hist = list(history)
    hi = len(hist)

    def repaint():
        out.write("\r\033[2K" + prompt + buf)
        out.flush()

    repaint()
    while True:
        key = _k.read_key(stream)
        if key is None:
            continue
        if key == _k.CTRL_C or (key == _k.CTRL_D and not buf):
            out.write("\n")
            return ("eof", None, None)
        if key == _k.ENTER:
            out.write("\n")
            return ("line", buf.strip(), None)
        if key == "/" and not buf:
            res = _run_palette_raw(stream, commands=commands)
            out.write("\n")
            if res is None:
                buf = ""
                repaint()
                continue
            return ("cmd", res[0], res[1])
        if key == _k.BACKSPACE:
            buf = buf[:-1]
            repaint()
            continue
        if key == _k.CTRL_U:
            buf = ""
            repaint()
            continue
        if key in (_k.UP, _k.DOWN) and hist:
            hi = max(0, min(hi + (-1 if key == _k.UP else 1), len(hist)))
            buf = hist[hi] if hi < len(hist) else ""
            repaint()
            continue
        if isinstance(key, str) and len(key) == 1 and key >= " ":
            buf += key
            repaint()
            continue


def _read_prompt(ask, stream, *, commands, history, raw_ok):
    """One prompt turn. Returns ("eof",_,_) | ("cmd",name,args) | ("line",text,_). Raw mode (a real tty,
    not a scripted/piped `ask`) gets the live palette; any raw hiccup falls back to line mode."""
    if raw_ok:
        try:
            return _read_prompt_raw(stream, commands=commands, history=history)
        except Exception:
            pass  # a terminal that misbehaves in raw mode must never wedge the console
    raw = ask(ui.style("  › ", ui.BRIGHT_RED, ui.BOLD, stream=stream))
    if raw is None:
        return ("eof", None, None)
    text = raw.strip()
    if text == "/":
        name, cargs = palettemod.line_menu(commands, ask, stream=stream)
        return ("cmd", name, cargs) if name else ("line", "", None)
    if text.startswith("/"):
        tok, _, rest = text[1:].partition(" ")
        name = _resolve_command(tok)
        if name:
            return ("cmd", name, rest.strip())
        print(ui.warn(f"unknown command: /{tok}  (type / for the list)", stream=stream), file=stream)
        return ("line", "", None)
    return ("line", text, None)


def run_home(repo: Path, *, launch: Launch, operator: str, ask: Ask = _ask_stdin, stream=None,
             banner: bool = True, engine=None, run_cli: Optional[RunCli] = None) -> int:
    """The interactive front door. Returns the launched session's exit code, or 0 on quit."""
    try:
        return _loop(repo, launch=launch, operator=operator, ask=ask, stream=stream, banner=banner,
                     engine=engine, run_cli=run_cli)
    except KeyboardInterrupt:
        print(file=stream)
        return 130


def _loop(repo: Path, *, launch: Launch, operator: str, ask: Ask, stream, banner: bool,
          engine=None, run_cli: Optional[RunCli] = None) -> int:
    def say(line: str = "") -> None:
        print(line, file=stream)

    # Raw mode (live palette + editable prompt) only on a REAL tty with the default stdin reader — a
    # scripted/piped `ask` (tests, non-interactive) keeps the line-based flow unchanged.
    raw_ok = (ask is _ask_stdin) and _k.supported()

    if banner:
        engine_name, _cfg = _engine_state(engine)
        engine_label = "opencode" if engine_name == "opencode" else "Claude Code"
        ui.print_banner(f"authorized offensive security  -  engine: {engine_label}  -  v{__version__}",
                        stream=stream, hero=True)

    engs = list_engagements(repo)
    by_id = {e.id: e for e in engs}

    def relist() -> None:
        nonlocal engs, by_id
        engs = list_engagements(repo)
        by_id = {e.id: e for e in engs}
        if engs:
            for line in render_list(engs, stream=stream):
                say(line)
            say()
        else:
            say(ui.info("No engagements yet — describe what you want to test, or /new to set one up.",
                        stream=stream))
        say(ui.style(f"  {_HINT}", ui.DIM, stream=stream))
        say(footer_line(repo, engine=engine, n_engagements=len(engs), stream=stream))

    relist()

    history: list = []
    pending_text: Optional[str] = None
    first = not engs
    while True:
        eid: Optional[str] = None
        if first or pending_text is not None:
            eid = new_engagement(repo, ask, operator=operator, text=pending_text, stream=stream)
            first, pending_text = False, None
            if eid is None:
                say()
                continue
            engs = list_engagements(repo)  # refresh data (no reprint) before the mode/model pickers
            by_id = {e.id: e for e in engs}
        else:
            kind, a, b = _read_prompt(ask, stream, commands=PALETTE_COMMANDS, history=history,
                                      raw_ok=raw_ok)
            if kind == "eof":
                say()
                return 0
            if kind == "cmd":
                action, payload = _dispatch_command(a, b, repo=repo, ask=ask, stream=stream,
                                                     operator=operator, run_cli=run_cli, engine=engine,
                                                     engs=engs, by_id=by_id)
                if action == "quit":
                    return 0
                if action == "new":
                    if payload is None:
                        first = True
                    else:
                        pending_text = payload
                    continue
                if action == "refresh":
                    say()
                    relist()
                    continue
                if action == "open":
                    eid = payload
                else:  # noop
                    continue
            else:  # a typed line — the existing number / id / n / h / q / plain-text handling
                cmd = (a or "").strip()
                low = cmd.lower()
                if not cmd:
                    continue
                history.append(cmd)
                if low in ("q", "quit", "exit"):
                    return 0
                if low in ("h", "help", "?"):
                    say()
                    for line in _HELP:
                        say(f"  {line}" if line else "")
                    say()
                    continue
                if low in ("n", "new"):
                    first = True
                    continue
                if cmd.isdigit() and 1 <= int(cmd) <= min(len(engs), MAX_ROWS):
                    eid = engs[int(cmd) - 1].id
                elif cmd in by_id:
                    eid = cmd
                else:
                    pending_text = cmd  # a plain-language description of a new test
                    continue

        mode = _pick_mode(ask, stream)
        if mode is None:
            say()
            continue
        model = _pick_model(ask, stream, mode, engine=engine)
        if model is _BACK:
            say()
            continue
        say()
        label = f"{eid}  ·  {mode}" + (f"  ·  {model}" if model else "")
        say(ui.rule(label, stream=stream))
        return launch(eid, mode, model)
