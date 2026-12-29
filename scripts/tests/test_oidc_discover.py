#!/usr/bin/env python3
"""oidc_discover.py tests -- OAuth/OIDC discovery-doc attack-surface parser."""
import io
import json
import pathlib
import sys
import tempfile
import unittest
from contextlib import redirect_stdout, redirect_stderr

HERE = pathlib.Path(__file__).resolve()
SCRIPTS = HERE.parents[1]
sys.path.insert(0, str(SCRIPTS))

import oidc_discover as od  # noqa: E402

SAFE = {
    "issuer": "https://safe.example.com",
    "authorization_endpoint": "https://safe.example.com/authorize",
    "token_endpoint": "https://safe.example.com/token",
    "jwks_uri": "https://safe.example.com/jwks",
    "grant_types_supported": ["authorization_code", "refresh_token"],
    "response_types_supported": ["code"],
    "code_challenge_methods_supported": ["S256"],
    "token_endpoint_auth_methods_supported": ["client_secret_basic"],
    "id_token_signing_alg_values_supported": ["RS256"],
}

LOOSE = {
    "issuer": "https://loose.example.com",
    "token_endpoint": "https://loose.example.com/token",
    "device_authorization_endpoint": "https://loose.example.com/device",
    "grant_types_supported": ["authorization_code", "implicit", "client_credentials",
                              od._DEVICE_GRANT],
    "response_types_supported": ["code", "token"],
    "token_endpoint_auth_methods_supported": ["none"],
    "id_token_signing_alg_values_supported": ["none"],
}


class TestAnalyze(unittest.TestCase):
    def test_hardened_flags_nothing(self):
        r = od.analyze(SAFE)
        self.assertEqual([o["flag"] for o in r["observations"]], [])
        self.assertTrue(r["pkce"]["supported"] and r["pkce"]["s256"])
        self.assertTrue(r["flows"]["refresh"])
        self.assertFalse(r["flows"]["implicit"])

    def test_loose_flags_the_risks(self):
        flags = {o["flag"] for o in od.analyze(LOOSE)["observations"]}
        for expect in ("public_client_allowed", "pkce_unsupported", "implicit_enabled",
                       "device_flow_enabled", "client_credentials_enabled", "id_token_alg_none"):
            self.assertIn(expect, flags)

    def test_each_observation_names_a_confirm_oracle(self):
        for o in od.analyze(LOOSE)["observations"]:
            self.assertTrue(o["confirm"], f"{o['flag']} must name a confirming oracle")
            self.assertIn(o["severity"], ("high", "medium", "low", "info"))

    def test_plain_pkce(self):
        fp = {o["flag"] for o in od.analyze(dict(SAFE, code_challenge_methods_supported=["S256", "plain"]))["observations"]}
        self.assertIn("pkce_plain_offered", fp)
        self.assertNotIn("pkce_no_s256", fp)

    def test_only_plain_pkce(self):
        fp = {o["flag"] for o in od.analyze(dict(SAFE, code_challenge_methods_supported=["plain"]))["observations"]}
        self.assertIn("pkce_no_s256", fp)
        self.assertIn("pkce_plain_offered", fp)

    def test_endpoints_mapped(self):
        r = od.analyze(SAFE)
        self.assertEqual(set(r["endpoints"]), {"authorization_endpoint", "token_endpoint", "jwks_uri"})

    def test_non_object_rejected(self):
        with self.assertRaises(ValueError):
            od.analyze([1, 2, 3])


class TestProviders(unittest.TestCase):
    def test_extract_from_login_flow(self):
        flow = {"identity_providers": [{"id": "google"}, {"id": "okta"}],
                "nested": {"providers": ["github"]}}
        self.assertEqual(od.extract_providers(flow), ["github", "google", "okta"])

    def test_extract_string_and_dict_forms(self):
        self.assertEqual(od.extract_providers({"idps": {"azure": {}, "auth0": {}}}), ["auth0", "azure"])


class TestCli(unittest.TestCase):
    def test_json_output(self):
        with tempfile.TemporaryDirectory() as d:
            p = pathlib.Path(d) / "disco.json"
            p.write_text(json.dumps(LOOSE), encoding="utf-8")
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = od.main([str(p), "--json"])
            self.assertEqual(rc, 0)
            obj = json.loads(buf.getvalue())
            self.assertTrue(obj["public_client_allowed"])

    def test_text_output_lists_observations(self):
        with tempfile.TemporaryDirectory() as d:
            p = pathlib.Path(d) / "disco.json"
            p.write_text(json.dumps(LOOSE), encoding="utf-8")
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = od.main([str(p)])
            self.assertEqual(rc, 0)
            self.assertIn("public_client_allowed", buf.getvalue())

    def test_providers_from(self):
        with tempfile.TemporaryDirectory() as d:
            disco = pathlib.Path(d) / "disco.json"
            disco.write_text(json.dumps(SAFE), encoding="utf-8")
            flow = pathlib.Path(d) / "flow.json"
            flow.write_text(json.dumps({"providers": ["google", "okta"]}), encoding="utf-8")
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = od.main([str(disco), "--providers-from", str(flow), "--json"])
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(buf.getvalue())["providers"], ["google", "okta"])

    def test_bad_json(self):
        with tempfile.TemporaryDirectory() as d:
            p = pathlib.Path(d) / "x.json"
            p.write_text("<<not json", encoding="utf-8")
            with redirect_stderr(io.StringIO()):
                rc = od.main([str(p)])
            self.assertEqual(rc, 2)

    def test_missing_file(self):
        with redirect_stderr(io.StringIO()):
            rc = od.main(["/no/such/disco.json"])
        self.assertEqual(rc, 2)

    def test_selftest(self):
        with redirect_stdout(io.StringIO()):
            self.assertEqual(od.selftest(), 0)


if __name__ == "__main__":
    unittest.main()
