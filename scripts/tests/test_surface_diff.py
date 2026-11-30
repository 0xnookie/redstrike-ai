#!/usr/bin/env python3
"""
Unit tests for scripts/surface_diff.py -- the recon-surface diff / re-run engine.

Guarantee: diffing two recon-surface snapshots of the same target classifies the delta (new/removed
subdomains + hosts, per-node 401/403<->2xx auth-gate flips, tech drift, newly-exposed secrets), feeds the
security-relevant new surface back as re-convergence endpoint observations while NOT re-emitting regressed
(auth-gate-closed / vanished) surface, and the JSON report validates against
skills/_contract/surface_diff.schema.json.

Stdlib only, runnable as `python test_surface_diff.py` (the CI convention).
"""
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve()
SCRIPTS = HERE.parents[1]
REPO = HERE.parents[2]
sys.path.insert(0, str(SCRIPTS))

import surface_diff as sdf  # noqa: E402
import structvalidate  # noqa: E402


class Classification(unittest.TestCase):
    def test_auth_gate_opened_is_the_headline_regression(self):
        d = sdf.diff_surface({"nodes": {"h": {"status": 403}}}, {"nodes": {"h": {"status": 200}}})
        self.assertEqual(d["summary"]["auth_gate_opened"], 1)
        self.assertEqual(d["status_flips"][0]["classification"], "auth-gate-opened")

    def test_auth_gate_closed_is_investigate_not_new_surface(self):
        d = sdf.diff_surface({"nodes": {"h": {"status": 200}}}, {"nodes": {"h": {"status": 403}}})
        self.assertEqual(d["summary"]["auth_gate_closed"], 1)
        self.assertGreaterEqual(d["summary"]["investigate"], 1)
        self.assertEqual(sdf.to_observations(d), [])  # a closed gate is never re-emitted as surface to test

    def test_new_and_removed_subdomains_and_nodes(self):
        base = {"subdomains": ["a.x.com"], "nodes": {"https://a.x.com": {"status": 200}}}
        curr = {"subdomains": ["a.x.com", "b.x.com"], "nodes": {"https://b.x.com": {"status": 200}}}
        d = sdf.diff_surface(base, curr)
        self.assertEqual(d["new_subdomains"], ["b.x.com"])
        self.assertEqual([n["key"] for n in d["new_nodes"]], ["https://b.x.com"])
        self.assertEqual([n["key"] for n in d["removed_nodes"]], ["https://a.x.com"])
        self.assertEqual(d["summary"]["net_surface_delta"], 1)  # +1 sub +1 node -1 removed node

    def test_tech_drift_and_trailing_slash_is_one_node(self):
        base = {"nodes": {"https://a.x.com": {"status": 200, "tech": ["nginx"]}}}
        curr = {"nodes": {"https://a.x.com/": {"status": 200, "tech": ["nginx", "redis"]}}}
        d = sdf.diff_surface(base, curr)
        self.assertEqual(d["summary"]["new_nodes"], 0)
        self.assertEqual(d["summary"]["removed_nodes"], 0)
        self.assertEqual(d["tech_drift"], [{"key": "https://a.x.com", "added": ["redis"], "removed": []}])

    def test_newly_exposed_secret(self):
        d = sdf.diff_surface({"secrets": ["a@h"]}, {"secrets": ["a@h", "b@h2"]})
        self.assertEqual(d["new_secrets"], ["b@h2"])
        self.assertEqual(d["summary"]["new_secrets"], 1)

    def test_status_string_coercion(self):
        d = sdf.diff_surface({"nodes": {"h": {"status": "403 Forbidden"}}},
                             {"nodes": {"h": {"status": "200 OK"}}})
        self.assertEqual(d["status_flips"][0]["classification"], "auth-gate-opened")


class Observations(unittest.TestCase):
    def test_new_surface_becomes_endpoint_observations(self):
        base = {"subdomains": [], "nodes": {}}
        curr = {"subdomains": ["b.x.com"], "nodes": {"https://b.x.com": {"status": 200}},
                "secrets": []}
        obs = sdf.to_observations(sdf.diff_surface(base, curr))
        self.assertTrue(all(o["surface"][0]["kind"] == "endpoint" for o in obs))
        vals = {o["surface"][0]["value"] for o in obs}
        self.assertIn("b.x.com", vals)
        self.assertIn("https://b.x.com", vals)

    def test_opened_gate_is_routed_back(self):
        obs = sdf.to_observations(sdf.diff_surface({"nodes": {"https://a/admin": {"status": 403}}},
                                                   {"nodes": {"https://a/admin": {"status": 200}}}))
        self.assertEqual({o["surface"][0]["value"] for o in obs}, {"https://a/admin"})


class SnapshotLoad(unittest.TestCase):
    def test_build_snapshot_from_host_discovery(self):
        snap = sdf.build_snapshot({"live_hosts": [{"host": "x.acme.com", "url": "https://x.acme.com",
                                                   "status": 200, "tech": ["Nginx"]}],
                                   "subdomains": ["x.acme.com", "y.acme.com"]})
        self.assertIn("x.acme.com", snap["subdomains"])
        self.assertIn("y.acme.com", snap["subdomains"])
        n = sdf.normalize_snapshot(snap)["nodes"]
        self.assertEqual(n["https://x.acme.com"]["tech"], ["nginx"])

    def test_empty_diff_is_stable(self):
        snap = {"subdomains": ["a"], "nodes": {"https://a": {"status": 200, "tech": ["x"]}}, "secrets": []}
        d = sdf.diff_surface(snap, snap)
        self.assertEqual(d["summary"]["net_surface_delta"], 0)
        self.assertEqual(d["status_flips"], [])


class ReportAndSchema(unittest.TestCase):
    def test_report_validates_against_schema(self):
        schema = json.loads(
            (REPO / "skills" / "_contract" / "surface_diff.schema.json").read_text(encoding="utf-8"))
        base = {"subdomains": ["a.x"], "nodes": {"https://a.x": {"status": 403, "tech": ["nginx"]}},
                "secrets": ["k@a"]}
        curr = {"subdomains": ["a.x", "b.x"], "nodes": {"https://a.x": {"status": 200, "tech": ["nginx", "redis"]},
                                                        "https://b.x": {"status": 200}},
                "secrets": ["k@a", "k2@b"]}
        rep = sdf.build_report(base, curr, baseline_source="b", current_source="c", generated="t")
        self.assertEqual(structvalidate.validate(rep, schema), [])
        # an empty diff also validates
        self.assertEqual(structvalidate.validate(sdf.build_report({}, {}, generated="t"), schema), [])

    def test_markdown_render(self):
        rep = sdf.build_report({"nodes": {"h": {"status": 403}}},
                               {"nodes": {"h": {"status": 200}}}, generated="t")
        md = sdf.render_markdown(rep)
        self.assertIn("Recon surface changes", md)
        self.assertIn("Auth-gate OPENED", md)


class Cli(unittest.TestCase):
    def test_selftest(self):
        sdf.selftest()

    def test_cli_writes_json_md_inbox(self):
        with tempfile.TemporaryDirectory() as d:
            dp = pathlib.Path(d)
            base = dp / "base.json"
            cur = dp / "cur.json"
            base.write_text(json.dumps({"subdomains": [], "nodes": {}}), encoding="utf-8")
            cur.write_text(json.dumps({"subdomains": ["b.x"], "nodes": {"https://b.x": {"status": 200}}}),
                           encoding="utf-8")
            out, md, inbox = dp / "diff.json", dp / "diff.md", dp / "inbox.jsonl"
            r = subprocess.run([sys.executable, str(SCRIPTS / "surface_diff.py"),
                                "--baseline", str(base), "--current", str(cur),
                                "--out", str(out), "--md", str(md), "--emit-inbox", str(inbox)],
                               capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            rep = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(rep["summary"]["new_subdomains"], 1)
            self.assertTrue(md.is_file())
            lines = [l for l in inbox.read_text(encoding="utf-8").splitlines() if l.strip()]
            self.assertTrue(lines)
            rec = json.loads(lines[0])
            self.assertEqual(rec["surface"][0]["kind"], "endpoint")

    def test_cli_from_host_discovery_shape(self):
        with tempfile.TemporaryDirectory() as d:
            dp = pathlib.Path(d)
            base = dp / "hd_base.json"
            cur = dp / "hd_cur.json"
            base.write_text(json.dumps({"live_hosts": [{"host": "a.x", "url": "https://a.x", "status": 403}]}),
                            encoding="utf-8")
            cur.write_text(json.dumps({"live_hosts": [{"host": "a.x", "url": "https://a.x", "status": 200}]}),
                           encoding="utf-8")
            r = subprocess.run([sys.executable, str(SCRIPTS / "surface_diff.py"),
                                "--baseline", str(base), "--current", str(cur)],
                               capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            rep = json.loads(r.stdout)
            self.assertEqual(rep["summary"]["auth_gate_opened"], 1)


if __name__ == "__main__":
    unittest.main()
