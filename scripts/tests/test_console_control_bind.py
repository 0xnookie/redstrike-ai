#!/usr/bin/env python3
"""P3 loopback-only bind guard tests for the launch-capable console control plane."""
import io
import pathlib
import sys
import tempfile
import unittest
from contextlib import redirect_stderr
from unittest import mock

HERE = pathlib.Path(__file__).resolve()
SCRIPTS = HERE.parents[1]
sys.path.insert(0, str(SCRIPTS))

import console_control as cc  # noqa: E402


class TestControlPlaneBindGuard(unittest.TestCase):
    def test_loopback_allowed_without_flag(self):
        for h in ("127.0.0.1", "localhost", "::1"):
            ok, msg = cc.bind_guard(h)
            self.assertTrue(ok, h)
            self.assertEqual(msg, "")

    def test_non_loopback_refused_by_default(self):
        for h in ("0.0.0.0", "::", "192.168.1.10"):
            ok, msg = cc.bind_guard(h)
            self.assertFalse(ok, h)
            self.assertIn("--allow-non-loopback", msg)

    def test_non_loopback_allowed_only_with_explicit_flag_and_warns(self):
        ok, msg = cc.bind_guard("0.0.0.0", allow_non_loopback=True)
        self.assertTrue(ok)
        self.assertIn("NON-LOOPBACK", msg)
        self.assertIn("127.0.0.1", msg)

    def test_main_refuses_before_building_or_binding(self):
        with tempfile.TemporaryDirectory() as d:
            err = io.StringIO()
            argv = ["console_control.py", "--enable-control", "--host", "0.0.0.0", d]
            with mock.patch.object(sys, "argv", argv), redirect_stderr(err):
                rc = cc.main()
            self.assertEqual(rc, 2)
            self.assertIn("--allow-non-loopback", err.getvalue())

    def test_entrypoint_explicitly_grants_container_bind(self):
        ep = (SCRIPTS.parent / "docker" / "entrypoint.sh").read_text(encoding="utf-8")
        self.assertIn("--allow-non-loopback", ep)
        compose = (SCRIPTS.parent / "docker" / "docker-compose.yml").read_text(encoding="utf-8")
        self.assertIn('"127.0.0.1:8788:8788"', compose)


if __name__ == "__main__":
    unittest.main()
