"""Tests for `redstrike bootstrap` + the repo_root bootstrap-cache fallback.

`bootstrap` fetches the skills payload a pipx/PyPI launcher ships without, cloning it to the cache
`repo_root` resolves by default (~/.redstrike/repo). These tests stub git/subprocess so nothing is
cloned, and assert the resolution order + the exact git argv for clone vs update vs missing-git.
"""
import argparse
import pathlib
import sys
import tempfile
import unittest
import unittest.mock as mock
from types import SimpleNamespace

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from redstrike_cli import __main__ as m  # noqa: E402


def _args(**kw):
    ns = argparse.Namespace(no_banner=True, repo_url=None, ref=None, force=False)
    for k, v in kw.items():
        setattr(ns, k, v)
    return ns


class TestRepoRootCacheFallback(unittest.TestCase):
    def test_bootstrap_cache_is_under_home(self):
        self.assertEqual(m.bootstrap_cache(), pathlib.Path.home() / ".redstrike" / "repo")

    def test_repo_root_resolves_the_cache_when_nothing_else_does(self):
        with tempfile.TemporaryDirectory() as d:
            cache = pathlib.Path(d) / "repo"
            cache.mkdir()
            # only the cache looks like a repo; cwd-walk + in-tree candidates do not
            with mock.patch.object(m, "bootstrap_cache", return_value=cache), \
                 mock.patch.object(m, "_is_repo", lambda p: pathlib.Path(p) == cache), \
                 mock.patch.dict("os.environ", {}, clear=False) as env:
                env.pop("REDSTRIKE_REPO", None)
                self.assertEqual(m.repo_root(), cache.resolve())

    def test_explicit_repo_still_wins_over_cache(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(m.repo_root(d), pathlib.Path(d).resolve())


class TestBootstrapCommand(unittest.TestCase):
    def test_missing_git_returns_127_without_running(self):
        with mock.patch.object(m.shutil, "which", return_value=None), \
             mock.patch.object(m.subprocess, "run") as run:
            rc = m.cmd_bootstrap(_args(), None)
        self.assertEqual(rc, 127)
        run.assert_not_called()

    def test_fresh_clone_argv(self):
        with tempfile.TemporaryDirectory() as d:
            cache = pathlib.Path(d) / "repo"  # does not exist yet
            run = mock.Mock(return_value=SimpleNamespace(returncode=0))
            with mock.patch.object(m.shutil, "which", return_value="git"), \
                 mock.patch.object(m, "bootstrap_cache", return_value=cache), \
                 mock.patch.object(m, "_is_repo", side_effect=[False, True]), \
                 mock.patch.object(m.subprocess, "run", run):
                rc = m.cmd_bootstrap(_args(), None)
            self.assertEqual(rc, 0)
            argv = run.call_args[0][0]
            self.assertEqual(argv, ["git", "clone", "--depth", "1", m._DEFAULT_REPO_URL, str(cache)])

    def test_fresh_clone_honors_ref_and_repo_url(self):
        with tempfile.TemporaryDirectory() as d:
            cache = pathlib.Path(d) / "repo"
            run = mock.Mock(return_value=SimpleNamespace(returncode=0))
            with mock.patch.object(m.shutil, "which", return_value="git"), \
                 mock.patch.object(m, "bootstrap_cache", return_value=cache), \
                 mock.patch.object(m, "_is_repo", side_effect=[False, True]), \
                 mock.patch.object(m.subprocess, "run", run):
                m.cmd_bootstrap(_args(repo_url="https://example.test/x.git", ref="v1.2.3"), None)
            argv = run.call_args[0][0]
            self.assertIn("--branch", argv)
            self.assertEqual(argv[argv.index("--branch") + 1], "v1.2.3")
            self.assertIn("https://example.test/x.git", argv)

    def test_existing_clone_updates_with_ff_only(self):
        with tempfile.TemporaryDirectory() as d:
            cache = pathlib.Path(d) / "repo"
            cache.mkdir()
            run = mock.Mock(return_value=SimpleNamespace(returncode=0))
            with mock.patch.object(m.shutil, "which", return_value="git"), \
                 mock.patch.object(m, "bootstrap_cache", return_value=cache), \
                 mock.patch.object(m, "_is_repo", side_effect=[True, True]), \
                 mock.patch.object(m.subprocess, "run", run):
                rc = m.cmd_bootstrap(_args(), None)
            self.assertEqual(rc, 0)
            self.assertEqual(run.call_args[0][0], ["git", "-C", str(cache), "pull", "--ff-only"])

    def test_clone_that_is_not_a_repo_fails(self):
        with tempfile.TemporaryDirectory() as d:
            cache = pathlib.Path(d) / "repo"
            run = mock.Mock(return_value=SimpleNamespace(returncode=0))
            with mock.patch.object(m.shutil, "which", return_value="git"), \
                 mock.patch.object(m, "bootstrap_cache", return_value=cache), \
                 mock.patch.object(m, "_is_repo", side_effect=[False, False]), \
                 mock.patch.object(m.subprocess, "run", run):
                rc = m.cmd_bootstrap(_args(), None)
            self.assertEqual(rc, 1)  # git "succeeded" but produced no redstrike repo

    def test_bootstrap_is_a_no_repo_command(self):
        # it must be runnable without an existing repo on disk (that's the whole point)
        self.assertIn("bootstrap", m._NO_REPO_COMMANDS)


if __name__ == "__main__":
    unittest.main()
