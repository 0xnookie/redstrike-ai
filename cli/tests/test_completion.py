#!/usr/bin/env python3
"""Tests for `redstrike completion` + the hidden `__complete` resolver: per-shell stubs, dynamic
subcommand / flag / engagement-id completion, and fail-silent behavior."""
import io
import pathlib
import sys
import tempfile
import unittest
from contextlib import redirect_stdout

HERE = pathlib.Path(__file__).resolve()
CLI = HERE.parents[1]
sys.path.insert(0, str(CLI))

from redstrike_cli import completion  # noqa: E402
from redstrike_cli.__main__ import build_parser, main  # noqa: E402


def _run(argv):
    buf = io.StringIO()
    with redirect_stdout(buf):
        rc = main(argv)
    return rc, buf.getvalue()


def _cand(repo, cword, *words):
    return completion.candidates(build_parser(), repo, cword, list(words))


class _Repo:
    """A throwaway repo with a couple of engagements (dir + scope.yaml) and a _template to skip."""
    def __enter__(self):
        self.d = pathlib.Path(tempfile.mkdtemp())
        for name in ("acme-2026-01", "beta-corp-2026-02", "_template"):
            eng = self.d / "engagements" / name
            eng.mkdir(parents=True)
            (eng / "scope.yaml").write_text("x\n", encoding="utf-8")
        # a dir with no scope.yaml must NOT be offered
        (self.d / "engagements" / "no-scope").mkdir()
        return self.d

    def __exit__(self, *a):
        import shutil
        shutil.rmtree(self.d, ignore_errors=True)


class CompletionScript(unittest.TestCase):
    def test_each_shell_emits_its_stub(self):
        for shell, needle in (("bash", "complete -o default -F _redstrike_completion"),
                              ("zsh", "compdef _redstrike redstrike"),
                              ("fish", "complete -c redstrike")):
            rc, out = _run(["completion", shell])
            self.assertEqual(rc, 0, shell)
            self.assertIn("redstrike __complete", out, shell)
            self.assertIn(needle, out, shell)

    def test_bad_shell_rejected(self):
        # argparse `choices` rejects it at parse time (SystemExit(2)).
        with self.assertRaises(SystemExit) as cm:
            _run(["completion", "powershell"])
        self.assertEqual(cm.exception.code, 2)


class CompleteResolver(unittest.TestCase):
    def test_subcommand_names_prefix_filtered(self):
        got = _cand(None, 1, "redstrike", "stat")
        self.assertIn("status", got)
        self.assertTrue(all(c.startswith("stat") for c in got))
        self.assertNotIn("run", got)

    def test_hidden_commands_never_offered(self):
        got = _cand(None, 1, "redstrike", "")
        self.assertNotIn("__complete", got)
        self.assertIn("completion", got)

    def test_global_flags_on_dash(self):
        got = _cand(None, 1, "redstrike", "--no")
        self.assertIn("--no-color", got)
        self.assertIn("--no-banner", got)

    def test_engagement_ids_for_status(self):
        with _Repo() as repo:
            got = _cand(repo, 2, "redstrike", "status", "")
            self.assertEqual(got, ["acme-2026-01", "beta-corp-2026-02"])  # sorted; _template + no-scope skipped

    def test_engagement_ids_prefix_filtered(self):
        with _Repo() as repo:
            self.assertEqual(_cand(repo, 2, "redstrike", "status", "beta"), ["beta-corp-2026-02"])

    def test_engagement_not_reoffered_once_supplied(self):
        with _Repo() as repo:
            self.assertEqual(_cand(repo, 3, "redstrike", "status", "acme-2026-01", ""), [])

    def test_global_flag_before_command_skipped(self):
        with _Repo() as repo:
            got = _cand(repo, 3, "redstrike", "--no-color", "status", "")
            self.assertEqual(got, ["acme-2026-01", "beta-corp-2026-02"])

    def test_command_flags_on_dash(self):
        got = _cand(None, 2, "redstrike", "status", "-")
        self.assertIn("--json", got)
        self.assertTrue(all(c.startswith("-") for c in got))

    def test_subaction_choices(self):
        got = _cand(None, 2, "redstrike", "shell", "")
        self.assertIn("open", got)
        self.assertIn("close", got)

    def test_engagement_completion_without_repo_is_empty(self):
        self.assertEqual(_cand(None, 2, "redstrike", "status", ""), [])


class CompleteCommand(unittest.TestCase):
    def test_complete_via_main_lists_engagements(self):
        with _Repo() as repo:
            rc, out = _run(["--repo", str(repo), "__complete", "2", "redstrike", "status", ""])
            self.assertEqual(rc, 0)
            self.assertEqual(out.split(), ["acme-2026-01", "beta-corp-2026-02"])

    def test_complete_never_raises_on_garbage(self):
        # Out-of-range cword / junk words must still exit 0 with no traceback.
        rc, _ = _run(["__complete", "99", "redstrike"])
        self.assertEqual(rc, 0)
        rc, _ = _run(["__complete", "1"])
        self.assertEqual(rc, 0)


if __name__ == "__main__":
    unittest.main()
