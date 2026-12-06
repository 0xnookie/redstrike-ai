"""D2: the browser-drive backend resolver — the AUTO-FIRE-WHEN-PRESENT detector.

Precedence (RS_BROWSER_BACKEND env > scope enablements.browser_backend), alias normalization, and the
floor-stands-on-none contract. Pure (env/scope in, name out) — no network, no browser."""
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from redstrike_cli import browser_backend as bb  # noqa: E402


class TestBrowserBackend(unittest.TestCase):
    def test_selftest_passes(self):
        self.assertEqual(bb.selftest(), 0)

    def test_normalize_aliases_and_rejects_unknown(self):
        self.assertEqual(bb.normalize("Playwright"), "playwright")
        self.assertEqual(bb.normalize(" CHROME-DEVTOOLS "), "chrome-devtools-mcp")
        self.assertEqual(bb.normalize("claude_in_chrome"), "claude-in-chrome")
        self.assertIsNone(bb.normalize("selenium"))   # unknown engine never guessed
        self.assertIsNone(bb.normalize(""))
        self.assertIsNone(bb.normalize(None))

    def test_env_overrides_scope(self):
        scope = {"enablements": {"browser_backend": "puppeteer"}}
        self.assertEqual(bb.resolve(scope, env={}), "puppeteer")
        self.assertEqual(bb.resolve(scope, env={bb.RS_BROWSER_BACKEND_ENV: "playwright"}), "playwright")

    def test_none_when_unconfigured_floor_stands(self):
        self.assertIsNone(bb.resolve({}, env={}))
        self.assertIsNone(bb.resolve({"enablements": {}}, env={}))
        self.assertIsNone(bb.resolve(None, env={}))
        self.assertFalse(bb.is_configured({}, env={}))
        self.assertTrue(bb.is_configured({"enablements": {"browser_backend": "playwright"}}, env={}))

    def test_bogus_env_does_not_mask_valid_scope(self):
        scope = {"enablements": {"browser_backend": "puppeteer"}}
        self.assertEqual(bb.resolve(scope, env={bb.RS_BROWSER_BACKEND_ENV: "nonsense"}), "puppeteer")

    def test_known_backends_match_contract_names(self):
        # the names ARE the integration contract with browser-session.md — guard the exact spellings.
        self.assertEqual(
            set(bb.KNOWN_BACKENDS),
            {"claude-in-chrome", "chrome-devtools-mcp", "playwright", "puppeteer"})


if __name__ == "__main__":
    unittest.main()
