"""`redstrike` argument parser. Kept out of the command modules (and off the lazy
aliases) because build_parser() runs on EVERY invocation: it must touch only stdlib,
__version__, and accounts.STATUSES (an eager, stdlib-light module). The fleet /
source-audit defaults are inlined literals, guarded against drift by
tests/test_lazy_imports.py.
"""
from __future__ import annotations

import argparse

from . import __version__, accounts
from ._common import _DEFAULT_REPO_URL


_COMMANDS_BY_AREA = """\
commands by area:
  setup & scope    onboard  init  audit  scope  program-intel  doctor  install  bootstrap  accounts
  run & steer      run  approve  preauth  steer  retest  session  fleet
  engine & models  models  config
  governance       verify  status  digest  dag  kill-chain  workflow  mcp  state
  evidence         proxy  browser  shell  scan  poc-capture
  infra            container  egress  isolated-net  range
  console & dev    console  demo  skill  ci  completion  version"""


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="redstrike",
        description="Run Claude Code as a scoped pentest engine.\n\n" + _COMMANDS_BY_AREA,
        epilog="run `redstrike <command> -h` for a command's options.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    ap.add_argument("--repo", help="path to the redstrike-ai repo (default: autodetect / $REDSTRIKE_REPO)")
    ap.add_argument("--engine", help="engine backend id: claude-code (default) or opencode "
                                     "(default: $REDSTRIKE_ENGINE, saved config, or an opencode model id)")
    ap.add_argument("--no-color", action="store_true", help="disable ANSI colour")
    ap.add_argument("--no-banner", action="store_true", help="suppress the REDSTRIKE banner")
    ap.add_argument("--version", "-V", action="version", version=f"redstrike {__version__}",
                    help="show the launcher version and exit")
    ap.add_argument("--debug", action="store_true",
                    help="on an unexpected error, print the full traceback instead of a one-line message "
                         "(or set REDSTRIKE_DEBUG=1)")
    # metavar collapses the otherwise-unreadable {version,doctor,…,retest} brace dump in usage + the
    # positional header; the per-command list (with help) still renders, and the epilog groups them by area.
    sub = ap.add_subparsers(dest="command", title="commands", metavar="<command>")

    sub.add_parser("version", help="show versions")

    d = sub.add_parser("doctor", help="preflight: engine, auth, platform, tool roster")
    d.add_argument("--env", action="store_true", help="only the runtime-environment preflight")
    d.add_argument("--core", action="store_true", help="core tool categories only")
    d.add_argument("--all", action="store_true", dest="all_cats", help="all tool categories")
    d.add_argument("--missing", action="store_true", help="list only missing tools")
    d.add_argument("--json", action="store_true",
                   help="emit the recon/web toolchain capability snapshot as JSON (probes WSL on Windows); "
                        "with --security: emit the security audit JSON")
    d.add_argument("--security", action="store_true",
                   help="run the security-boundary posture audit (host sandbox, container posture, "
                        "bind addresses, secret exposure, plus optional engagement pins/provenance/MCP)")
    d.add_argument("--engagement", metavar="ENG",
                   help="with --json: also write this engagement's runtime/tooling.json; with --security: "
                        "audit this engagement's pins/provenance/MCP state")
    d.add_argument("categories", nargs="*", help="specific tool categories (e.g. web recon ad)")

    bs = sub.add_parser("bootstrap",
                        help="fetch the skills payload (git clone to ~/.redstrike/repo) for a pipx/PyPI install")
    bs.add_argument("--repo-url", help=f"repo to clone (default: $REDSTRIKE_REPO_URL or {_DEFAULT_REPO_URL})")
    bs.add_argument("--ref", help="branch or tag to clone (default: the repo's default branch)")
    bs.add_argument("--force", action="store_true", help="re-clone even if a cached clone already exists")

    ins = sub.add_parser("install", help="install the offensive tool roster (wraps scripts/install.sh)")
    ins.add_argument("--core", action="store_true", help="core set: glue+recon+web+password+intercept (default)")
    ins.add_argument("--all", action="store_true", dest="all_cats", help="every category (large)")
    ins.add_argument("--dry-run", action="store_true", help="print the plan; change nothing")
    ins.add_argument("--yes", action="store_true", help="assume yes / non-interactive")
    ins.add_argument("categories", nargs="*", help="specific categories (e.g. web recon ad cloud)")

    i = sub.add_parser("init", help="scaffold a new engagement + scope.yaml")
    i.add_argument("client")
    i.add_argument("--authorized-by")
    i.add_argument("--domain", action="append", metavar="DOMAIN")
    i.add_argument("--cidr", action="append", metavar="CIDR")
    i.add_argument("--url", action="append", metavar="URL")
    i.add_argument("--exclude-domain", action="append", metavar="DOMAIN")
    i.add_argument("--exclude-cidr", action="append", metavar="CIDR")
    i.add_argument("--window-days", type=int, default=14)
    i.add_argument("--rate-limit", type=int, default=20)
    i.add_argument("--oob", help="OOB collaborator host")
    i.add_argument("--notes")
    i.add_argument("--user-agent", dest="user_agent", metavar="UA",
                   help="authorized-research User-Agent stamped on in-scope traffic (bug-bounty / "
                        "pentest ToS); persisted to scope.yaml traffic_identity. Interactive init asks "
                        "for this when the flag is omitted.")
    i.add_argument("--id-header", dest="id_header", metavar="NAME:VALUE",
                   help="authorized-research identifier header (e.g. 'X-Bug-Bounty: myhandle'); "
                        "persisted to scope.yaml traffic_identity. Interactive init asks for this when "
                        "the flag is omitted.")
    i.add_argument("--i-confirm-authorization", action="store_true",
                   help="assert written authorization is on file (required non-interactively)")
    i.add_argument("--force", action="store_true", help="overwrite an existing scope.yaml")

    au = sub.add_parser("audit",
                        help="clone a repo URL into a white-box source-audit engagement, then launch it")
    au.add_argument("repo_url", help="http(s):// or git:// repository URL to audit")
    au.add_argument("--client", help="engagement client/name (default: derived from the repo URL)")
    au.add_argument("--authorized-by", help="who authorized this source audit (contact + written-auth ref)")
    au.add_argument("--branch", help="branch/tag to check out (default: the repo's default branch)")
    au.add_argument("--window-days", type=int, default=14)
    au.add_argument("--clone-timeout", type=int, default=300,  # == source_audit.DEFAULT_TIMEOUT (tests/test_lazy_imports.py guards drift)
                    help="abort the clone after N seconds (default 300)")
    au.add_argument("--i-confirm-authorization", action="store_true",
                    help="assert written authorization is on file (required non-interactively)")
    au.add_argument("--force", action="store_true", help="overwrite an existing engagement of the same id")
    au.add_argument("--no-launch", action="store_true",
                    help="clone + scaffold only; do not launch the run (print the `run` command instead)")
    # run-forwarding flags (audit delegates to the run path after scaffolding — mirror `run`)
    au.add_argument("--dry-run", action="store_true", help="prepare + print the argv; do not launch")
    au.add_argument("--permission-mode", default="default", choices=["default", "plan", "acceptEdits"])
    au.add_argument("--prompt", help="override the initial prompt")
    au.add_argument("--autonomous", "-n", action="store_true",
                    help="headless unattended run (claude -p, dontAsk + allowlist, budget/turn capped)")
    au.add_argument("--allow", action="append", metavar="RULE",
                    help="autonomous: add an allowlist entry, e.g. --allow 'Bash(grep *)' or --allow Bash")
    au.add_argument("--max-turns", type=int, default=200, help="autonomous: hard turn cap (default 200)")
    au.add_argument("--max-budget-usd", type=float, default=20.0, help="autonomous: USD budget cap (default 20)")
    au.add_argument("--resume", action="store_true", help="autonomous: resume the engagement's stored session")
    au.add_argument("--auto-resume", dest="auto_resume", action="store_const", const=True, default=None,
                    help="autonomous: operator-less supervisor — auto-drain approvals + auto-resume resumable "
                         "partials (max-invocations/wall-clock with work left, transport block after cool-off), "
                         "bounded by REDSTRIKE_MAX_RESUMES, without the fleet. DEFAULT ON for --autonomous")
    au.add_argument("--no-auto-resume", dest="auto_resume", action="store_const", const=False,
                    help="autonomous: opt OUT of the default auto-resume supervisor — run a single drive() leg "
                         "and stop at the first ceiling/partial (the one-shot legacy behaviour)")
    au.add_argument("--allow-no-sandbox", action="store_true",
                    help="autonomous: record an explicit override when required OS network confinement is absent")
    au.add_argument("--model", metavar="MODEL",
                    help="engine model for this run (default: the global ANTHROPIC_MODEL). "
                         "Route reasoning-heavy work to opus; mechanical/reviewer/recon can run cheaper.")
    au.add_argument("--provider", metavar="PROVIDER",
                    help="engine provider (Shape A): anthropic (native, default) · openrouter · deepseek. "
                         "A non-native provider is lab-only + needs --allow-unproven-model.")
    au.add_argument("--profile", metavar="PROFILE",
                    help="provider/role profile: max-trust (native default) · balanced · cheap.")
    au.add_argument("--allow-unproven-model", dest="allow_unproven_model", action="store_true",
                    help="explicit opt-in to run on an UNPROVEN third-party provider/model "
                         "(authorized lab / non-production targets only — data egresses to the endpoint).")
    au.add_argument("--shard-models", dest="shard_models", metavar="A,B,...",
                    help="comma-separated per-shard models; >1 runs the CONCURRENT multi-process hunt pool "
                         "(one shard per model at once = a cheap diversity pass that raises recall)")
    au.add_argument("--console", action="store_true",
                    help="when the run finishes, bring up the web console over engagements/")
    au.add_argument("--console-port", type=int, default=8787, help="port for --console (default 8787)")

    r = sub.add_parser("run", help="launch the engagement (interactive gated, or --autonomous)")
    r.add_argument("engagement", help="engagement id or path")
    r.add_argument("--dry-run", action="store_true", help="prepare + print the argv; do not launch")
    r.add_argument("--permission-mode", default="default", choices=["default", "plan", "acceptEdits"])
    r.add_argument("--prompt", help="override the initial prompt")
    r.add_argument("--autonomous", "-n", action="store_true",
                   help="headless unattended run (claude -p, dontAsk + allowlist, budget/turn capped)")
    r.add_argument("--allow", action="append", metavar="RULE",
                   help="autonomous: add an allowlist entry, e.g. --allow 'Bash(nmap *)' or --allow Bash")
    r.add_argument("--max-turns", type=int, default=200, help="autonomous: hard turn cap (default 200)")
    r.add_argument("--max-budget-usd", type=float, default=20.0, help="autonomous: USD budget cap (default 20)")
    r.add_argument("--resume", action="store_true", help="autonomous: resume the engagement's stored session")
    r.add_argument("--auto-resume", dest="auto_resume", action="store_const", const=True, default=None,
                   help="autonomous: operator-less supervisor — auto-drain approvals + auto-resume resumable "
                        "partials (max-invocations/wall-clock with work left, transport block after cool-off), "
                        "bounded by REDSTRIKE_MAX_RESUMES, without the fleet. DEFAULT ON for --autonomous")
    r.add_argument("--no-auto-resume", dest="auto_resume", action="store_const", const=False,
                   help="autonomous: opt OUT of the default auto-resume supervisor — run a single drive() leg "
                        "and stop at the first ceiling/partial (the one-shot legacy behaviour)")
    r.add_argument("--allow-no-sandbox", action="store_true",
                   help="autonomous: record an explicit, audited override to proceed when OS network "
                        "confinement is REQUIRED (require_confinement) but not live on this host")
    r.add_argument("--no-container", action="store_true",
                   help="autonomous: do NOT auto-route into the hardened Kali Docker container when there "
                        "is no OS sandbox on a non-Linux host — run locally, UNCONFINED (scope gate only)")
    r.add_argument("--container-env-file", metavar="PATH", default="",
                   help="autonomous: env-file passed to the auto-routed Docker container for engine auth "
                        "(default: docker/.env if present; see docker/README.md)")
    r.add_argument("--model", metavar="MODEL",
                   help="engine model for this run: a Claude slug, or an opencode model id such as "
                        "opencode/deepseek-v4.1-flash-free (opencode ids auto-select the opencode engine). "
                        "Default: the global ANTHROPIC_MODEL / saved selection / engine default.")
    r.add_argument("--provider", metavar="PROVIDER",
                   help="engine provider (Shape A): anthropic (native, default) · openrouter · deepseek. "
                        "A non-native provider is lab-only + needs --allow-unproven-model.")
    r.add_argument("--profile", metavar="PROFILE",
                   help="provider/role profile: max-trust (native default) · balanced · cheap "
                        "(see `redstrike models profiles`).")
    r.add_argument("--allow-unproven-model", dest="allow_unproven_model", action="store_true",
                   help="explicit opt-in to run on an UNPROVEN third-party provider/model "
                        "(authorized lab / non-production targets only — data egresses to the endpoint).")
    r.add_argument("--shard-models", dest="shard_models", metavar="A,B,...",
                   help="comma-separated per-shard models; >1 runs the CONCURRENT multi-process hunt pool "
                        "(one shard per model at once = a cheap diversity pass that raises recall)")
    r.add_argument("--coverage-profile", dest="coverage_profile", choices=["full", "ctf"], default=None,
                   help="adaptive coverage profile for this run (overrides scope.yaml coverage_profile): "
                        "full (default, complete breadth) or ctf (single-objective CTF mode: breadth gate "
                        "disabled + ctf-solver mission prompt)")
    r.add_argument("--task-budget-usd", dest="task_budget_usd", type=float, default=None, metavar="USD",
                   help="per-leg/per-shard budget cap (opt-in). The loop keeps the reserve protected and "
                        "caps each task; default: legacy remaining-global-budget behavior")
    r.add_argument("--reserve-usd", dest="reserve_usd", type=float, default=None, metavar="USD",
                   help="USD reserve protected for the final FORCED WRAP-UP leg (opt-in; enables "
                        "reserve-aware task caps). Default: legacy reserve band for the BUDGET-WALL clause")
    r.add_argument("--model-pool", dest="model_pool", metavar="P=M,P=M,...", default=None,
                   help="ordered provider/model failover pool, e.g. "
                        "'anthropic=claude-opus-5-5,openrouter=deepseek/deepseek-v4.1-flash'. A crashed "
                        "entry gets an exponential cooldown (runtime/llm_pool_state.json); the next healthy "
                        "entry takes over")
    r.add_argument("--prefer-cheap-model", dest="prefer_cheap_model", action="store_true",
                   help="with --model-pool: prefer entries with a lower #cost_rank suffix, e.g. "
                        "provider=model#3 (cost-aware routing)")
    r.add_argument("--context-mode", dest="context_mode", choices=["resume", "fresh", "auto"], default=None,
                   help="fresh-context dispatch policy: resume (default, reuse session), fresh (new session "
                        "per leg seeded from runtime/handoff.json/md) or auto (reseed at the token/leg "
                        "thresholds). Env: REDSTRIKE_CONTEXT_MODE")
    r.add_argument("--context-token-threshold", dest="context_token_threshold", type=int, default=None,
                   metavar="N", help="auto context mode: cumulative session tokens that trigger a fresh "
                                     "session (default 250000; env REDSTRIKE_CONTEXT_TOKEN_THRESHOLD)")
    r.add_argument("--context-reset-every", dest="context_reset_every", type=int, default=None,
                   metavar="LEGS", help="auto context mode: legs on one session before a fresh session "
                                        "(0 = off; env REDSTRIKE_CONTEXT_RESET_EVERY)")
    r.add_argument("--state-db", dest="state_db", default=None, metavar="PATH",
                   help="optional shared SQLite cross-engagement target-knowledge store (syncs at leg/close; "
                        "prior findings for in-scope hosts appear in the handoff). Env: REDSTRIKE_STATE_DB")
    r.add_argument("--console", action="store_true",
                   help="when the run finishes, bring up the web console over engagements/ (or set REDSTRIKE_CONSOLE=1)")
    r.add_argument("--console-port", type=int, default=8787, help="port for --console (default 8787)")
    r.add_argument("--user-agent", dest="user_agent", metavar="UA",
                   help="authorized-research User-Agent stamped on every in-scope request (bug-bounty / "
                        "pentest ToS). Overrides scope.yaml traffic_identity and $RS_USER_AGENT.")
    r.add_argument("--id-header", dest="id_header", metavar="NAME:VALUE",
                   help="authorized-research identifier header 'Name: Value' (e.g. 'X-Bug-Bounty: handle'). "
                        "Overrides scope.yaml traffic_identity and $RS_ID_HEADER.")

    mo = sub.add_parser(
        "models",
        help="list/select engine providers, profiles, and opencode models (Claude Code Shape-A providers, "
             "or opencode + DeepSeek/local models). Native Anthropic is the default trust anchor.")
    mo.add_argument("action", nargs="?", choices=["list", "providers", "profiles", "use", "key", "local"],
                    default="list",
                    help="list (default) / providers / profiles / use <profile|provider|opencode|model-id> / "
                         "key <provider> / local (local endpoints + opencode catalog)")
    mo.add_argument("target", nargs="?",
                    help="for `use`: a profile/provider key, `opencode`, or an opencode/<id> model id; "
                         "for `key`: a provider key")
    mo.add_argument("--model", metavar="SLUG",
                    help="with `use`: pin the model slug (Claude slug for Shape-A; opencode model id with `opencode`)")
    mo.add_argument("--clear", action="store_true", help="with `key`: remove the stored api key")
    mo.add_argument("--json", action="store_true", dest="as_json",
                    help="with `local`: emit local endpoints + discovered models as JSON")

    cfg = sub.add_parser(
        "config",
        help="get/set/show the path of the global provider config (~/.redstrike/config.json)")
    cfg.add_argument("action", choices=["get", "set", "path"])
    cfg.add_argument("key", nargs="?", help="config key: profile | provider | model")
    cfg.add_argument("value", nargs="?", help="with `set`: the value")

    c = sub.add_parser("console", help="open the web console over your engagements")
    c.add_argument("engagement", nargs="?", help="limit to a single engagement (default: all engagements/)")
    c.add_argument("--port", type=int, default=8787)
    c.add_argument("--background", action="store_true", help="detach and return instead of blocking")
    c.add_argument("--no-open", action="store_true", help="do not open a browser")
    c.add_argument("--dry-run", action="store_true", help="print the command and exit")

    v = sub.add_parser("verify", help="run the mechanical gate (verify_completion.py)")
    v.add_argument("engagement")
    v.add_argument("--skill", help="per-skill mode: verify skills/<skill> against <engagement>/<skill>")
    v.add_argument("--json", action="store_true")

    s = sub.add_parser("status", help="summarize findings + scope")
    s.add_argument("engagement")
    s.add_argument("--json", action="store_true", dest="as_json",
                   help="emit the scope + findings summary as JSON")

    stt = sub.add_parser("state",
                         help="optional shared SQLite cross-engagement target-knowledge store: "
                              "sync an engagement or look up prior knowledge for a host")
    stt.add_argument("action", choices=["sync", "lookup"],
                     help="sync: upsert an engagement's non-secret summary -> lookup: prior targets/findings "
                          "recorded for a host")
    stt.add_argument("target", help="engagement id/path (sync) or host (lookup)")
    stt.add_argument("--db", dest="db", default=None,
                     help="SQLite path (default: REDSTRIKE_STATE_DB or ~/.redstrike/state/redstrike.sqlite3)")
    stt.add_argument("--json", action="store_true", dest="as_json")

    sc = sub.add_parser(
        "scope",
        help="seed a DRAFT scope.yaml from natural language (a convenience — review + SIGN before use; "
             "the NL text is NOT the authorization-of-record)")
    sc.add_argument("--from-nl", dest="from_nl", metavar="TEXT", required=True,
                    help="natural-language scope, e.g. \"only /api/* no /logout host x.com\"")
    sc.add_argument("--client", help="engagement client/name for the draft id (default: first host, else 'draft')")
    sc.add_argument("--out", metavar="PATH", help="write the draft to PATH (default: print to stdout)")
    sc.add_argument("--force", action="store_true", help="overwrite --out if it already exists")

    pi_ = sub.add_parser(
        "program-intel",
        help="pull a bug-bounty program's PUBLIC scope/policy/disclosed-report intel into an "
             "engagement (read-only; merges exact in-scope into scope.yaml, never submits)")
    pi_.add_argument("platform", help="program platform (hackerone | bugcrowd | intigriti | yeswehack | generic)")
    pi_.add_argument("handle", help="program handle/identifier on that platform")
    pi_.add_argument("engagement", help="engagement id or path to write the intel + scope merge into")
    pi_.add_argument("--source", help="a LOCAL public-program dump the operator downloaded, or an "
                                      "explicit public URL (default: the platform's public program URL)")
    pi_.add_argument("--scope-url", help="(generic platform) JSON endpoint for the program scope")
    pi_.add_argument("--policy-url", help="(generic platform) JSON endpoint for the program policy")
    pi_.add_argument("--hacktivity-url", help="(generic platform) JSON endpoint for disclosed reports")
    pi_.add_argument("--no-merge", action="store_true", help="write intel only; do NOT merge into scope.yaml")
    pi_.add_argument("--dry-run", action="store_true", help="read-only surface preview; write nothing")

    ap_ = sub.add_parser("approve", help="review/approve autonomous deferrals, then --resume")
    ap_.add_argument("engagement")
    ap_.add_argument("--list", action="store_true", help="just list pending deferrals")
    ap_.add_argument("--all", action="store_true", help="approve all pending")
    ap_.add_argument("--id", action="append", metavar="FP", help="approve by fingerprint (prefix ok)")

    fl = sub.add_parser(
        "fleet",
        help="run K engagements CONCURRENTLY, fire-and-forget, under one GLOBAL budget + egress governor "
             "(the N-engagement supervisor over the single-engagement loop)")
    fl.add_argument("engagements", nargs="+", help="the engagement ids to run concurrently")
    fl.add_argument("--max-budget-usd", type=float, default=40.0,
                    help="GLOBAL USD budget across the whole fleet, partitioned across engagements (default 40)")
    fl.add_argument("--max-concurrency", type=int, default=2,  # == fleet.DEFAULT_MAX_CONCURRENCY (tests/test_lazy_imports.py guards drift)
                    help="how many engagements run AT ONCE (default 2) — the "
                         "first WAF-egress lever")
    fl.add_argument("--global-rps", type=float, default=0.0,  # == fleet.DEFAULT_GLOBAL_RPS (tests/test_lazy_imports.py guards drift)
                    help="GLOBAL egress governor: the fleet's total requests/sec ceiling, split across the "
                         "concurrent runs (0 = no fleet ceiling; each run still paces by its scope rps)")
    fl.add_argument("--allow", action="append", metavar="RULE",
                    help="autonomous allowlist entry forwarded to every worker (e.g. --allow 'Bash(nmap *)')")
    fl.add_argument("--shard-models", dest="shard_models", metavar="A,B,...",
                    help="per-run concurrent hunt-pool shard models forwarded to every worker")
    fl.add_argument("--provider", metavar="PROVIDER",
                    help="engine provider (Shape A) forwarded to every worker: anthropic (native, default) · "
                         "openrouter · deepseek. A non-native provider is lab-only + needs --allow-unproven-model.")
    fl.add_argument("--profile", metavar="PROFILE",
                    help="provider/role profile forwarded to every worker: max-trust (native default) · "
                         "balanced · cheap (see `redstrike models profiles`).")
    fl.add_argument("--allow-unproven-model", dest="allow_unproven_model", action="store_true",
                    help="explicit opt-in so every worker may run on an UNPROVEN third-party provider/model "
                         "(authorized lab / non-production only — each worker egresses to the endpoint). "
                         "Without it a fleet on a non-native active engine fails closed.")
    fl.add_argument("--max-turns", type=int, default=200,  # == fleet.DEFAULT_MAX_TURNS (tests/test_lazy_imports.py guards drift)
                    help="per-worker per-invocation turn cap (default 200)")
    fl.add_argument("--max-resumes", type=int, default=8,  # == fleet.DEFAULT_MAX_RESUMES (tests/test_lazy_imports.py guards drift)
                    help="max AUTO-RESUMES per engagement after an approval (default 8)")
    fl.add_argument("--poll-seconds", type=float, default=2.0,  # == fleet.DEFAULT_POLL_SECONDS (tests/test_lazy_imports.py guards drift)
                    help="supervisor tick cadence in seconds (default 2)")
    fl.add_argument("--max-seconds", type=float, default=0.0,
                    help="wall-clock backstop for the whole supervisor (0 = none; blocked targets resume on relaunch)")
    fl.add_argument("--pre-auth", dest="pre_auth_class", action="append", metavar="CLASS",
                    help="standing pre-authorization of a BENIGN class for every target, e.g. --pre-auth csrf "
                         "(repeatable / comma-list). Destructive classes are HARD-refused.")
    fl.add_argument("--path", action="append", metavar="PREFIX",
                    help="path prefix the standing pre-auth covers, e.g. --path /api (default: host-root only)")
    fl.add_argument("--authorized-by", help="grantor recorded on any standing pre-auth (default: operator)")
    fl.add_argument("--dry-run", action="store_true", help="print the fleet plan + a sample worker argv; launch nothing")

    pa = sub.add_parser(
        "preauth",
        help="record a STANDING RoE-bounded pre-authorization for BENIGN exploit classes (so an autonomous "
             "run doesn't stall at every benign confirmation); destructive classes stay operator-gated")
    pa.add_argument("engagement", help="engagement id or path")
    pa.add_argument("--class", dest="pre_auth_class", action="append", metavar="CLASS", required=True,
                    help="a BENIGN class to pre-authorize, e.g. --class csrf (repeatable / comma-list)")
    pa.add_argument("--path", action="append", metavar="PREFIX",
                    help="path prefix the grant covers, e.g. --path /api (default: host-root only)")
    pa.add_argument("--host", action="append", metavar="HOST",
                    help="bind the grant to this host instead of the scope-derived in-scope hosts (repeatable)")
    pa.add_argument("--authorized-by", help="grantor recorded on the grant (default: operator)")

    px = sub.add_parser(
        "proxy",
        help="proxy tooling: import a static capture / run the built-in recording proxy / backfill "
             "recorded exchanges into sealed evidence")
    px.add_argument("action", choices=["import", "serve", "backfill"])
    px.add_argument("file", nargs="?", help="import: path to the capture file (format autodetected)")
    px.add_argument("--engagement", required=True, metavar="ENG",
                    help="engagement id or path")
    px.add_argument("--port", type=int, default=0, help="serve: bind port (default 0 = ephemeral)")
    px.add_argument("--exchange", help="backfill: exchange id from proxy-context/http_history.json")
    px.add_argument("--finding", help="backfill: finding id to attach the evidence to")
    px.add_argument("--json", action="store_true", dest="as_json",
                    help="serve/backfill: machine-readable JSON output")

    br = sub.add_parser(
        "browser",
        help="browser-drive capability: status of the configured backend, or execute a "
             "scope-gated, approval/takeover-aware Playwright navigation plan")
    br.add_argument("action", choices=["status", "drive"])
    br.add_argument("engagement", help="engagement id or path")
    br.add_argument("--plan", metavar="JSON", help="drive: navigation plan JSON file")
    br.add_argument("--finding-id", dest="finding_id", metavar="ID",
                    help="drive: capture dom_capture evidence under this finding id")
    br.add_argument("--approve-state-change", dest="approve_state_change", action="store_true",
                    help="drive: attest operator approval for state-changing actions")
    br.add_argument("--takeover", action="store_true",
                    help="drive: allow interactive operator takeover prompts (MFA/CAPTCHA)")
    br.add_argument("--json", action="store_true", dest="as_json")

    shl = sub.add_parser(
        "shell",
        help="persistent, scope-gated shell sessions (loopback broker; output survives across "
             "calls). open --interactive + expect/send drive interactive CLIs (sqlmap/msf/gdb; "
             "pty, POSIX only)")
    shl.add_argument("action", choices=["open", "run", "expect", "send", "list", "close"])
    shl.add_argument("engagement", help="engagement id or path")
    shl.add_argument("--session", dest="session_id", help="session id (open: optional; others: required)")
    # NB: dest must NOT be the default `command` -- the top-level subparsers use dest="command"
    # for the subcommand name (`_DISPATCH[args.command]`), so a `--command` option would clobber it.
    shl.add_argument("--command", dest="shell_command",
                     help="run/open --interactive: command (or initial tool) to execute")
    shl.add_argument("--timeout", type=float, default=30.0,
                     help="run/expect: timeout seconds (default 30)")
    shl.add_argument("--no-gate", dest="no_gate", action="store_true",
                     help="run/open: operator-only escape hatch bypassing the command scope gate")
    shl.add_argument("--allow-defer", dest="allow_defer", action="store_true",
                     help="run/open: evaluate in-scope commands without waiting for approval "
                          "(out-of-scope is still denied)")
    shl.add_argument("--interactive", action="store_true",
                     help="open: pty-backed interactive session running --command (POSIX only)")
    shl.add_argument("--buf-cap", type=int, default=0, dest="buf_cap",
                     help="open --interactive: in-flight output byte cap (default 256000)")
    shl.add_argument("--container", action="store_true",
                     help="open: run the scope-gated broker INSIDE a hardened Kali container "
                          "(published to host loopback only); `shell close` tears the container down. "
                          "Combine with --interactive for a pty (send/expect) container session.")
    shl.add_argument("--image", default=None,
                     help="open --container: container image (default redstrike-ai:latest)")
    shl.add_argument("--host-port", type=int, default=0, dest="host_port",
                     help="open --container: host loopback port to publish (default: a free port)")
    shl.add_argument("--env-file", default=None, dest="env_file",
                     help="open --container: env file with provider auth (not passed on the cmdline)")
    shl.add_argument("--provider-host", action="append", default=[], dest="provider_host",
                     help="open --container: extra host the toolbox may egress to (repeatable)")
    shl.add_argument("--egress-subnet", default=None, dest="egress_subnet",
                     help="open --container: explicit subnet for the per-engagement egress network "
                          "(default: Docker assigns and it is read back)")
    shl.add_argument("--allow-unrestricted-egress", action="store_true", dest="allow_unrestricted_egress",
                     help="open --container: AUDITED OVERRIDE to launch WITHOUT scope-derived egress "
                          "enforcement where it cannot be applied (records runtime/egress_override.json; "
                          "authorized lab / non-prod only)")
    shl.add_argument("--operator", default="", help="open --container: operator id recorded in an egress override")
    shl.add_argument("--pattern", help="expect: regex to wait for in the live interactive output")
    shl.add_argument("--idle-timeout", type=float, default=2.0, dest="idle_timeout",
                     help="expect: seconds of no output that counts as idle (default 2)")
    shl.add_argument("--data", help="send: input (line or raw keys) to write to the live pty")
    shl.add_argument("--newline", action="store_true", help="send: append a newline to --data")
    shl.add_argument("--read-timeout", type=float, default=0.2, dest="read_timeout",
                     help="send: grace seconds to collect immediate output (default 0.2)")
    shl.add_argument("--json", action="store_true", dest="as_json")

    mcp_ = sub.add_parser(
        "mcp",
        help="governed MCP wiring + pinning: show status, pin server configs/tool descriptors, "
             "or explicitly re-approve a changed server")
    mcp_.add_argument("action", choices=["status", "pin", "approve", "serve"])
    mcp_.add_argument("engagement", help="engagement id or path")
    mcp_.add_argument("--server", default="", help="pin/approve: MCP server name")
    mcp_.add_argument("--tools-file", default="", dest="tools_file",
                      help="pin/approve: JSON tool-descriptor snapshot (list or {tools:[...]})")
    mcp_.add_argument("--actor", default="", help="operator recorded on the approval")
    mcp_.add_argument("--note", default="", help="approve: optional note")
    mcp_.add_argument("--allow-write", dest="allow_write", action="store_true",
                      help="serve: opt out of the read-only default (adds the local audited note-append tool)")
    mcp_.add_argument("--audit-file", dest="audit_file", default="",
                      help="serve: override the audit log path (default: <engagement>/runtime/mcp_server_audit.jsonl)")
    mcp_.add_argument("--json", action="store_true", dest="as_json")

    dm = sub.add_parser(
        "demo",
        help="turnkey offline demo: scaffold a scoped local-lab engagement from a committed fixture, stage "
             "sample findings + report/exports, and print the console link (no engine/network/Docker)")
    dm.add_argument("--fixture", choices=["fp-trap", "flag-oracle"], default="fp-trap",
                    help="fixture to stage (default: fp-trap, a false-positive discipline lab with 5 sample findings; "
                         "flag-oracle scaffolds a lab-ready engagement and never fabricates flags)")
    dm.add_argument("--out", metavar="DIR", default="",
                    help="workspace root under which engagements/<id>/ is created (default: the repo)")
    dm.add_argument("--name", default="", help="override the demo engagement id")
    dm.add_argument("--offline", action="store_true", default=True,
                    help="offline fixture mode (default; no engine, no network, no Docker)")
    dm.add_argument("--serve", action="store_true",
                    help="after staging, serve the fp-trap fixture on 127.0.0.1 (local synthetic lab; blocks)")
    dm.add_argument("--port", type=int, default=0, help="serve port for --serve (default: fixture port)")
    dm.add_argument("--console-port", type=int, default=8787, help="console port used for the printed link")
    dm.add_argument("--json", action="store_true", dest="as_json")

    sk = sub.add_parser(
        "skill",
        help="list, lint, contract-test, and package Agent Skills using the framework contract")
    sk.add_argument("action", choices=["list", "lint", "test", "add"])
    sk.add_argument("target", nargs="?",
                    help="skill name or directory (lint/test source; add source; list: optional filter)")
    sk.add_argument("--name", default="", help="add: package/install name (default: frontmatter name or redstrike-<dir>)")
    sk.add_argument("--dir", dest="skills_dir", default="",
                    help="installed skills dir for add/list/lint/test (default: $REDSTRIKE_SKILLS_DIR or ~/.redstrike/skills)")
    sk.add_argument("--out", default="", help="test: run the real completion gate against this output directory")
    sk.add_argument("--force", action="store_true", help="add: replace an existing installed package")
    sk.add_argument("--json", action="store_true", dest="as_json")

    dg = sub.add_parser(
        "dag",
        help="versioned objective/evidence DAG: show/check/add/update/revoke/link nodes with "
             "revision CAS, AND/OR prerequisites, evidence refs and transitive blocking on revocation")
    dg.add_argument("action", choices=["show", "check", "add", "update", "revoke", "link"])
    dg.add_argument("engagement", help="engagement id or path")
    dg.add_argument("--id", dest="node_id", help="node id (e.g. OBJ-1 / FACT-1)")
    dg.add_argument("--kind", choices=["objective", "fact", "hypothesis", "evidence", "finding",
                                       "conclusion", "task", "kill-chain"])
    dg.add_argument("--claim", help="the node's claim/question")
    dg.add_argument("--status", choices=["open", "supported", "refuted", "blocked", "achieved", "revoked"])
    dg.add_argument("--requires", help="comma-separated prerequisite ids (AND)")
    dg.add_argument("--requires-any", dest="requires_any",
                    help="comma-separated prerequisite ids (OR: at least one must stay available)")
    dg.add_argument("--evidence-ref", action="append", dest="evidence_refs", metavar="REF",
                    help="engagement-relative evidence path (repeatable)")
    dg.add_argument("--outcome", help="JSON object, e.g. '{\"result\":\"confirmed\",\"observed\":\"...\"}'")
    dg.add_argument("--expected-revision", type=int,
                    help="compare-and-swap expected revision (defaults to current for update / 0 for add)")
    dg.add_argument("--reason", default="", help="revoke: why the fact is no longer available")
    dg.add_argument("--actor", help="optional actor recorded on the node")
    dg.add_argument("--json", action="store_true", dest="as_json")

    kcp = sub.add_parser(
        "kill-chain",
        help="governed, append-only kill-chain / attack-path recorder (secret-redacted): record a "
             "post-ex step, list/summarize the chain, or (re)project it onto the objective DAG")
    kcp.add_argument("action", choices=["record", "list", "summary", "project"])
    kcp.add_argument("engagement", help="engagement id or path")
    kcp.add_argument("--phase", choices=["recon", "initial-access", "execution", "privilege-escalation",
                                         "defense-evasion", "credential-access", "discovery",
                                         "lateral-movement", "collection", "command-and-control",
                                         "exfiltration", "impact"],
                     help="record: the ATT&CK tactic this step belongs to")
    kcp.add_argument("--technique", default="", help="record: what was done (secrets are redacted on disk)")
    kcp.add_argument("--host", default="", help="record: the in-scope host/target the step touched")
    kcp.add_argument("--status", default="attempted",
                     help="record: attempted / succeeded / failed / blocked (default: attempted)")
    kcp.add_argument("--evidence-ref", dest="evidence_ref", default=None,
                     help="record: engagement-relative evidence file to link on the DAG node")
    kcp.add_argument("--finding-id", dest="finding_id", default=None,
                     help="record: id of the confirmed finding this step ties to")
    kcp.add_argument("--note", default="", help="record: free-text note (secrets are redacted on disk)")
    kcp.add_argument("--no-dag", action="store_true", dest="no_dag",
                     help="record: do NOT project the step onto the objective DAG")
    kcp.add_argument("--json", action="store_true", dest="as_json")

    wf = sub.add_parser(
        "workflow",
        help="engagement-start SHA pin over skills/agents/policy: pin shows the baseline; "
             "verify reports drift against it")
    wf.add_argument("action", choices=["pin", "verify"])
    wf.add_argument("engagement", help="engagement id or path")
    wf.add_argument("--force", action="store_true", help="pin: re-pin over an existing baseline")
    wf.add_argument("--json", action="store_true", dest="as_json")

    ctr = sub.add_parser(
        "container",
        help="hardened disposable per-engagement container: print the docker argv (dry-run) "
             "or execute it with --run; `container build` builds the Kali image; pair with `redstrike egress <eng>`")
    ctr.add_argument("engagement", nargs="?", default=None,
                     help="engagement id or path (omit for `container build`)")
    ctr.add_argument("--build", action="store_true",
                     help="build the hardened Kali image (redstrike-ai:latest) via docker compose")
    ctr.add_argument("--image", default="redstrike-ai:latest")
    ctr.add_argument("--uid", type=int, default=1000)
    ctr.add_argument("--gid", type=int, default=1000)
    ctr.add_argument("--env-file", dest="env_file", default="", help="provider auth env file (never inline)")
    ctr.add_argument("--network", default="bridge")
    ctr.add_argument("--name", default="")
    ctr.add_argument("--memory", default="4g")
    ctr.add_argument("--cpus", default="2")
    ctr.add_argument("--pids-limit", dest="pids_limit", type=int, default=512)
    ctr.add_argument("--run", action="store_true", help="execute docker (default: print the argv only)")
    ctr.add_argument("--json", action="store_true", dest="as_json")

    egr = sub.add_parser(
        "egress",
        help="derive the host-firewall egress allowlist from an engagement's scope: list, nftables "
             "set definition, or JSON")
    egr.add_argument("engagement", help="engagement id or path")
    egr.add_argument("--provider-host", action="append", default=[],
                     help="extra host to allow (repeatable; e.g. api.anthropic.com, claude.ai)")
    egr.add_argument("--format", choices=("list", "nft", "json"), default="list")
    egr.add_argument("--output", default="", help="write to a file instead of stdout")

    isn = sub.add_parser(
        "isolated-net",
        help="EGRESS-BLOCKED docker network for authorized lab targets (blast-radius containment): "
             "create/rm an engagement's internal network or ls them; dry-run unless --run")
    isn.add_argument("action", choices=["create", "rm", "ls"])
    isn.add_argument("engagement", nargs="?", default=None, help="engagement id or path (create/rm)")
    isn.add_argument("--allow-egress", action="store_true", dest="allow_egress",
                     help="create: opt OUT of isolation (a normal bridge network); isolation is the default")
    isn.add_argument("--run", action="store_true", help="execute docker (default: print the argv only)")
    isn.add_argument("--json", action="store_true", dest="as_json")

    rng = sub.add_parser(
        "range",
        help="governed workload/range lifecycle control plane: allowlisted, hardened lab fixtures on "
             "the isolated network (scope-bound, audited; dry-run unless --run)")
    rng.add_argument("action", choices=["list", "plan", "up", "down", "status", "teardown"])
    rng.add_argument("engagement", nargs="?", default=None,
                     help="engagement id or path (required except for `list`)")
    rng.add_argument("--workload", action="append", default=[], dest="workloads",
                     help="allowlisted workload name (repeatable; see `range list`)")
    rng.add_argument("--run", action="store_true",
                     help="execute docker / query docker (default: dry-run plan)")
    rng.add_argument("--json", action="store_true", dest="as_json")

    dgst = sub.add_parser(
        "digest",
        help="engagement RESUME BRIEFING: a read-only per-host summary of what was already probed / "
             "observed / found (probe journal + rs_http log + proxy Site Map + findings + coverage) so a "
             "resumed/compacted session doesn't re-discover known negatives")
    dgst.add_argument("engagement", help="engagement id or path")
    dgst.add_argument("--host", default=None, help="restrict the briefing to one host")
    dgst.add_argument("--json", action="store_true", dest="as_json")

    pocc = sub.add_parser(
        "poc-capture",
        help="audit + package the DELIVERABLE PoC proof for confirmed findings: which browser-renderable "
             "findings still need a screenshot+video, emit capture-plan skeletons for the gaps (--plans) + "
             "a delivery manifest for reporting (--package). Read-only; advisory unless --strict")
    pocc.add_argument("engagement", help="engagement id or path")
    pocc.add_argument("--strict", action="store_true",
                      help="gate: exit 2 when a browser-renderable confirmed finding lacks its screenshot+video")
    pocc.add_argument("--plans", action="store_true",
                      help="write capture-plan skeletons for browser findings missing their film")
    pocc.add_argument("--package", action="store_true",
                      help="write poc-capture/delivery_manifest.json (the artifacts reporting embeds)")
    pocc.add_argument("--json", action="store_true", dest="as_json")

    scn = sub.add_parser(
        "scan",
        help="import a STATIC offline scanner run (nmap -oX / nuclei -jsonl / httpx -json / ffuf JSON) into "
             "recon-import/ as redacted, coverage-tracked surface + UNVERIFIED leads")
    scn.add_argument("action", choices=["import"],
                     help="import: ingest an nmap/nuclei/httpx/ffuf output file (format autodetected)")
    scn.add_argument("file", help="path to the scanner output file (format autodetected)")
    scn.add_argument("--engagement", required=True, metavar="ENG",
                     help="engagement id or path to merge the scan into")

    # steer (T1.4) — SELF-CONTAINED block; handler cmd_steer + the dispatch entry below.
    st = sub.add_parser(
        "steer",
        help="append mid-run operator STEERING to an engagement's inbox so the autonomous loop reshapes its "
             "NEXT leg without a stop/relaunch (ORDER + context only — never a skip / floor change / approval)")
    st.add_argument("engagement", help="engagement id or path")
    st.add_argument("text", help="the steering guidance, e.g. \"api.* is the crown jewel — hunt it deepest\"")
    st.add_argument("--kind", choices=["focus", "deprioritize", "note", "enablement", "scope-fact"],
                    default="note",
                    help="focus/deprioritize = hunt ORDER · note/scope-fact = CONTEXT · enablement = a "
                         "declared capability (default: note)")

    se = sub.add_parser("session",
                        help="session liveness (offline JWT-exp preflight) + browser 'Copy as cURL' import")
    se.add_argument("action", choices=["status", "import"],
                    help="status: show stored session liveness · import: ingest a session the operator "
                         "acquired (a 'Copy as cURL' paste, or --from-burp / --from-jar)")
    se.add_argument("engagement", help="engagement id or path")
    se.add_argument("curl", nargs="?",
                    help="import: the pasted browser 'Copy as cURL' string (quote the whole thing)")
    se.add_argument("--from-burp", dest="from_burp", metavar="ITEMS.XML",
                    help="import: a Burp/Caido 'save items' XML export (Cookie/Authorization are lifted)")
    se.add_argument("--from-jar", dest="from_jar", metavar="COOKIES.TXT",
                    help="import: a Mozilla/Netscape cookie-jar file (browser-extension / curl -c export)")
    se.add_argument("--host", help="import (--from-burp): only use items for this host")
    se.add_argument("--id", help="import: account id to store under (default: 'imported')")
    se.add_argument("--role", help="import: role label (user / admin / attacker / victim)")
    se.add_argument("--tenant")
    se.add_argument("--identity",
                    help="import: identity label — stored RAW in creds.json, REDACTED in the notebook")
    se.add_argument("--auth", metavar="METHOD", help="import: auth method label (overrides the inferred one)")
    se.add_argument("--used-for", help="import: what this identity is for")

    acc = sub.add_parser("accounts",
                         help="register test-account credentials (secrets stay in runtime/creds.json — never committed or served)")
    acc.add_argument("action", choices=["add", "list", "rm", "materialize", "refresh"])
    acc.add_argument("engagement", help="engagement id or path")
    acc.add_argument("--id", help="stable account id (matches notebook test_accounts[].id)")
    acc.add_argument("--role", help="e.g. user / admin / attacker / victim")
    acc.add_argument("--tenant")
    acc.add_argument("--identity",
                     help="email / ARN / API scope — stored RAW in creds.json, REDACTED in the notebook")
    acc.add_argument("--auth", metavar="METHOD",
                     help="auth method label (password / password+TOTP / API key / cookie session …)")
    acc.add_argument("--status", choices=list(accounts.STATUSES), default="active")
    acc.add_argument("--used-for", help="what this identity is for, e.g. 'IDOR victim B'")
    acc.add_argument("--password")
    acc.add_argument("--token", help="bearer token")
    acc.add_argument("--cookie", help="raw Cookie header value")
    acc.add_argument("--header", action="append", metavar="K: V", help="extra auth header (repeatable)")

    ci_ = sub.add_parser(
        "ci",
        help="CI diff-scoped continuous mode: scope the engagement to only the CHANGED attack surface "
             "(surface-diff and/or a git-diff of an authorized source checkout), then return a CI-gating "
             "result (SARIF/JUnit + new/fixed/unchanged; non-zero on a new in-scope finding)")
    ci_.add_argument("engagement", help="engagement id or path")
    ci_.add_argument("--base", metavar="REF",
                     help="git base ref to diff the source checkout against (<engagement>/source by default)")
    ci_.add_argument("--head", metavar="REF", default="HEAD", help="git head ref (default: HEAD)")
    ci_.add_argument("--source-dir", metavar="DIR",
                     help="override the source checkout to git-diff (default: <engagement>/source)")
    ci_.add_argument("--changed-file", action="append", metavar="PATH",
                     help="explicit changed file (repeatable) — an alternative to --base git-diff")
    ci_.add_argument("--surface-baseline", metavar="JSON",
                     help="prior surface snapshot (normalized snapshot or host_discovery.json) to diff the "
                          "engagement's current recon against")
    ci_.add_argument("--baseline-engagement", metavar="ENG",
                     help="build the baseline surface snapshot from this engagement dir instead")
    ci_.add_argument("--baseline-findings", metavar="JSON",
                     help="prior findings_consolidated.json to gate THIS run's findings against (enables the "
                          "exit-code gate + SARIF/JUnit exports + new/fixed/unchanged summary)")
    ci_.add_argument("--min-severity", choices=["critical", "high", "medium", "low", "info"],
                     help="only FAIL the gate on a new/raised finding at or above this severity (default: any)")
    ci_.add_argument("--md", metavar="PATH", help="also write a Markdown diff-scope + gate summary here")
    ci_.add_argument("--json", action="store_true", help="print the ci_scope + gate as JSON")
    ci_.add_argument("--dry-run", action="store_true",
                     help="compute + print the diff-scope (and the gate, if a baseline is given); write NO "
                          "files and always exit 0 (a CI preview)")

    # retest (T1.6): true one-click retest — re-run the owning class against ONE finding + its gate.
    rt = sub.add_parser(
        "retest",
        help="re-confirm ONE accepted finding by re-running its owning class's executor + `<class>-verify` "
             "reviewer against the recorded locus (fresh gated still-open/fixed/changed verdict)")
    rt.add_argument("engagement", help="engagement id or path")
    rt.add_argument("finding_id", metavar="finding-id", help="the finding to retest, e.g. RS-2026-001")
    rt.add_argument("--class", dest="retest_class", metavar="SLUG",
                    help="owning executor class slug override (e.g. idor, xss-reflected) when it can't be "
                         "derived from the finding")
    rt.add_argument("--max-turns", type=int, default=60, help="retest leg turn cap (default 60)")
    rt.add_argument("--max-budget-usd", type=float, default=5.0, help="retest leg USD budget (default 5)")
    rt.add_argument("--dry-run", action="store_true",
                    help="derive the class + build the narrow retest prompt; invoke nothing")

    cmpl = sub.add_parser("completion",
                          help="print a shell tab-completion script (bash|zsh|fish) — see its header to install")
    cmpl.add_argument("shell", choices=("bash", "zsh", "fish"))

    # Hidden resolver the generated stubs call on each keystroke (no help → stays out of --help + the map).
    cc = sub.add_parser("__complete")
    cc.add_argument("cword", type=int)
    cc.add_argument("words", nargs=argparse.REMAINDER)

    sub.add_parser("onboard",
                   help="guided first-run setup: pick the engine, verify auth (doctor), set a default model")
    return ap
