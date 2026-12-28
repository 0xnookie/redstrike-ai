#!/usr/bin/env python3
"""range_control.py tests -- allowlisted workload catalog, hardened argv, scope-gated lifecycle
(up/down/status/teardown) with a fake docker runner, audit + state updates, and ownership checks.

Stdlib only; run as a script (`python scripts/tests/test_range_control.py`). No docker needed.
"""
import contextlib
import io
import json
import pathlib
import sys
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve()
SCRIPTS = HERE.parents[1]
sys.path.insert(0, str(SCRIPTS))

import range_control as rc  # noqa: E402


def _eng(d, name="acme-2026-12", scoped=True):
    eng = pathlib.Path(d) / name
    (eng / "runtime").mkdir(parents=True)
    if scoped:
        (eng / "scope.yaml").write_text("engagement: acme\n", encoding="utf-8")
    return eng


def _workload_of(container):
    for w in rc.CATALOG:
        if str(container).endswith("-" + w):
            return w
    return None


class FakeDocker:
    """In-memory docker stand-in for the range-control lifecycle."""

    def __init__(self, *, network_exists=False, containers=None, ps_lines=None,
                 missing=False, fail_run=False, fail_rm=False, fail_net_rm=False):
        self.calls = []
        self.network_exists = network_exists
        self.containers = dict(containers or {})   # workload -> ownership label string
        self.ps_lines = list(ps_lines or [])
        self.missing = missing
        self.fail_run = fail_run
        self.fail_rm = fail_rm
        self.fail_net_rm = fail_net_rm
        self.eng_slug = "acme-2026-12"

    def _ok(self, stdout=""):
        return {"rc": 0, "stdout": stdout, "stderr": ""}

    def _err(self, n=1, msg="docker error"):
        return {"rc": n, "stdout": "", "stderr": msg}

    def __call__(self, argv):
        argv = list(argv)
        self.calls.append(argv)
        if self.missing:
            return self._err(127, "docker not found on PATH")
        if argv[:3] == ["docker", "network", "inspect"]:
            return self._ok("redstrike-lab-acme-2026-12\n") if self.network_exists else self._err(1, "No such network")
        if argv[:3] == ["docker", "network", "create"]:
            self.network_exists = True
            return self._ok("netid")
        if argv[:3] == ["docker", "network", "rm"]:
            if self.fail_net_rm:
                return self._err(1, "network has active endpoints")
            self.network_exists = False
            return self._ok()
        if argv[:3] == ["docker", "container", "inspect"]:
            w = _workload_of(argv[-1])
            if w in self.containers:
                return self._ok(self.containers[w] + "\n")
            return self._err(1, "No such container")
        if argv[:2] == ["docker", "run"]:
            if self.fail_run:
                return self._err(1, "run failed")
            w = [a.split("=", 1)[1] for a in argv if a.startswith("redstrike.workload=")][0]
            name = argv[argv.index("--name") + 1]
            eng = [a.split("=", 1)[1] for a in argv if a.startswith("redstrike.range=")][0]
            self.containers[w] = f"{eng}|{w}"
            return self._ok(name)
        if argv[:2] == ["docker", "rm"]:
            if self.fail_rm:
                return self._err(1, "rm failed")
            w = _workload_of(argv[-1])
            self.containers.pop(w, None)
            return self._ok(argv[-1])
        if argv[:2] == ["docker", "ps"]:
            return self._ok("\n".join(self.ps_lines))
        return self._err(1, f"unexpected argv: {argv}")


def _run(argv, *, runner=None):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = rc.main(argv, runner=runner) if runner is not None else rc.main(argv)
    return code, out.getvalue(), err.getvalue()


class TestCatalog(unittest.TestCase):
    def test_allowlisted_benign_fixtures_only(self):
        names = rc.workload_names()
        self.assertIn("web-fixture", names)
        self.assertIn("redis-fixture", names)
        for n in names:
            low = n.lower()
            for bad in ("c2", "sliver", "havoc", "beacon", "implant", "metasploit"):
                self.assertNotIn(bad, low)
            spec = rc.workload_spec(n)
            self.assertIn("read-only", spec["description"])
            self.assertIn("no host ports", spec["description"])
            self.assertNotIn(rc.CATALOG[n]["user"].split(":")[0], ("0", "root"))

    def test_unknown_workload_is_rejected(self):
        for bad in ("c2", "web-fixture; rm -rf /", "../web-fixture", "", "sliver"):
            with self.assertRaises(ValueError):
                rc.workload_spec(bad)
        with self.assertRaises(ValueError):
            rc.build_run_argv("e1", "not-a-workload")
        with self.assertRaises(ValueError):
            rc.container_name("e1", "unknown")

    def test_hardened_run_argv(self):
        eng = "Acme 2026 / Prod"
        for w in rc.workload_names():
            argv = rc.build_run_argv(eng, w)
            self.assertEqual(argv[:3], ["docker", "run", "-d"])
            joined = " ".join(argv)
            self.assertIn("--read-only", argv)
            self.assertEqual(argv[argv.index("--cap-drop") + 1], "ALL")
            self.assertIn("no-new-privileges:true", argv)
            self.assertIn("--pids-limit", argv)
            self.assertIn("--memory", argv)
            self.assertIn("--cpus", argv)
            self.assertIn("--user", argv)
            self.assertIn("--tmpfs", argv)
            self.assertIn("--label", argv)
            self.assertIn(f"redstrike.workload={w}", argv)
            self.assertIn("redstrike.managed=true", argv)
            self.assertIn("redstrike.range=acme-2026-prod", argv)
            net_idx = argv.index("--network")
            self.assertTrue(argv[net_idx + 1].startswith("redstrike-lab-"))
            self.assertEqual(rc.build_run_argv(eng, w), argv)  # deterministic
            for bad in ("--privileged", "--cap-add", "--network=host", "host",
                        "docker.sock", "/var/run/docker.sock", "-p", "--publish",
                        "-v", "--volume", "--mount"):
                self.assertNotIn(bad, argv, f"{bad!r} must not appear in {joined}")
            # no host-port publishing / bind mounts
            self.assertNotIn("/var/run/docker.sock", joined)
            self.assertTrue(argv[-len(rc.CATALOG[w]["command"]):] == rc.CATALOG[w]["command"])

    def test_validate_spec_rejects_unsafe_definitions(self):
        base = dict(rc.CATALOG["web-fixture"])
        bad_cases = [
            {**base, "privileged": True},
            {**base, "user": "0:0"},
            {**base, "user": "root"},
            {**base, "command": ["sh", "-c", "cat /var/run/docker.sock"]},
            {**base, "image": ""},
            {**base, "pids_limit": 0},
            {**base, "memory": ""},
        ]
        for spec in bad_cases:
            with self.assertRaises(ValueError):
                rc.validate_spec("bogus", spec)

    def test_plan_contains_network_and_workloads(self):
        doc = rc.plan_document("e1", ["web-fixture", "redis-fixture"])
        self.assertTrue(doc["internal"])
        self.assertTrue(doc["dry_run"])
        self.assertEqual(doc["steps"][0]["action"], "ensure_network")
        self.assertIn("--internal", doc["steps"][0]["argv"])
        ups = [s for s in doc["steps"] if s["action"] == "up"]
        self.assertEqual([s["workload"] for s in ups], ["web-fixture", "redis-fixture"])
        for s in ups:
            self.assertIn("docker run", " ".join(s["argv"]))


class TestCliGateAndDryRun(unittest.TestCase):
    def test_list_needs_no_engagement_or_scope(self):
        code, out, _ = _run(["list", "--json"])
        self.assertEqual(code, 0)
        obj = json.loads(out)
        names = [w["name"] for w in obj["workloads"]]
        self.assertEqual(names, rc.workload_names())
        for w in obj["workloads"]:
            self.assertEqual(w["network"], "internal")
            self.assertTrue(w["hardened"])

    def test_all_engagement_commands_refuse_without_scope(self):
        with tempfile.TemporaryDirectory() as d:
            eng = _eng(d, scoped=False)
            for argv in (["plan", "--engagement", str(eng)],
                         ["up", "--engagement", str(eng), "--workload", "web-fixture"],
                         ["down", "--engagement", str(eng), "--workload", "web-fixture"],
                         ["status", "--engagement", str(eng)],
                         ["teardown", "--engagement", str(eng)]):
                code, _out, err = _run(argv)
                self.assertEqual(code, 2, argv)
                self.assertIn("scope.yaml", err)
            self.assertFalse((eng / "runtime" / "range_control.jsonl").exists())
            self.assertFalse((eng / "runtime" / "range_state.json").exists())

    def test_missing_engagement_dir_refused(self):
        code, _out, err = _run(["plan", "--engagement", "/no/such/engagement/dir"])
        self.assertEqual(code, 2)
        self.assertIn("not found", err)

    def test_plan_dry_run_prints_argv_no_runner_no_writes(self):
        with tempfile.TemporaryDirectory() as d:
            eng = _eng(d)
            fake = FakeDocker()
            code, out, err = _run(["plan", "--engagement", str(eng),
                                   "--workload", "web-fixture"], runner=fake)
            self.assertEqual(code, 0, err)
            self.assertIn("docker network create", out)
            self.assertIn("docker run -d", out)
            self.assertIn("--read-only", out)
            self.assertIn("dry-run", out)
            self.assertEqual(fake.calls, [])
            self.assertFalse((eng / "runtime" / "range_state.json").exists())
            self.assertFalse((eng / "runtime" / "range_control.jsonl").exists())

    def test_up_dry_run_default_no_runner_no_files(self):
        with tempfile.TemporaryDirectory() as d:
            eng = _eng(d)
            fake = FakeDocker()
            code, out, err = _run(["up", "--engagement", str(eng),
                                   "--workload", "web-fixture"], runner=fake)
            self.assertEqual(code, 0, err)
            self.assertIn("dry-run", out)
            self.assertIn("docker run -d", out)
            self.assertEqual(fake.calls, [])
            self.assertFalse((eng / "runtime" / "range_state.json").exists())
            self.assertFalse((eng / "runtime" / "range_control.jsonl").exists())

    def test_up_requires_workload(self):
        with tempfile.TemporaryDirectory() as d:
            eng = _eng(d)
            code, _out, err = _run(["up", "--engagement", str(eng), "--run"], runner=FakeDocker())
            self.assertEqual(code, 2)
            self.assertIn("--workload", err)

    def test_up_unknown_workload_refused_before_docker(self):
        with tempfile.TemporaryDirectory() as d:
            eng = _eng(d)
            fake = FakeDocker()
            code, _out, err = _run(["up", "--engagement", str(eng), "--workload", "c2",
                                    "--run"], runner=fake)
            self.assertEqual(code, 2)
            self.assertIn("unknown workload", err)
            self.assertEqual(fake.calls, [])
            self.assertFalse((eng / "runtime" / "range_state.json").exists())
            self.assertFalse((eng / "runtime" / "range_control.jsonl").exists())


class TestUp(unittest.TestCase):
    def test_up_run_creates_network_starts_container_writes_state_and_audit(self):
        with tempfile.TemporaryDirectory() as d:
            eng = _eng(d)
            fake = FakeDocker(network_exists=False)
            code, out, err = _run(["up", "--engagement", str(eng),
                                   "--workload", "web-fixture", "--run", "--json"], runner=fake)
            self.assertEqual(code, 0, err)
            doc = json.loads(out)
            self.assertTrue(doc["ok"])
            self.assertFalse(doc["dry_run"])
            self.assertEqual(doc["results"][0]["status"], "started")
            self.assertEqual(len(fake.calls), 4)
            self.assertEqual(fake.calls[0][:3], ["docker", "network", "inspect"])
            self.assertEqual(fake.calls[1][:3], ["docker", "network", "create"])
            self.assertIn("--internal", fake.calls[1])
            self.assertEqual(fake.calls[2][:3], ["docker", "container", "inspect"])
            self.assertEqual(fake.calls[3][:2], ["docker", "run"])
            state = json.loads((eng / "runtime" / "range_state.json").read_text(encoding="utf-8"))
            self.assertEqual(state["workloads"]["web-fixture"]["status"], "started")
            self.assertEqual(state["workloads"]["web-fixture"]["container"],
                             rc.container_name(eng.name, "web-fixture"))
            lines = [json.loads(x) for x in
                     (eng / "runtime" / "range_control.jsonl").read_text(encoding="utf-8").splitlines()]
            self.assertEqual([x["result"] for x in lines], ["created", "started"])
            self.assertEqual(lines[1]["action"], "up")
            self.assertEqual(lines[1]["workload"], "web-fixture")

    def test_up_reuses_existing_network(self):
        with tempfile.TemporaryDirectory() as d:
            eng = _eng(d)
            fake = FakeDocker(network_exists=True)
            code, _out, err = _run(["up", "--engagement", str(eng),
                                    "--workload", "redis-fixture", "--run"], runner=fake)
            self.assertEqual(code, 0, err)
            self.assertFalse(any(c[:3] == ["docker", "network", "create"] for c in fake.calls))

    def test_up_is_idempotent_when_owned_container_already_exists(self):
        with tempfile.TemporaryDirectory() as d:
            eng = _eng(d)
            fake = FakeDocker(network_exists=True,
                              containers={"web-fixture": f"{rc.engagement_label(eng.name)}|web-fixture"})
            code, out, err = _run(["up", "--engagement", str(eng), "--workload", "web-fixture",
                                   "--run", "--json"], runner=fake)
            self.assertEqual(code, 0, err)
            doc = json.loads(out)
            self.assertEqual(doc["results"][0]["status"], "already-exists")
            self.assertFalse(any(c[:2] == ["docker", "run"] for c in fake.calls))
            state = json.loads((eng / "runtime" / "range_state.json").read_text(encoding="utf-8"))
            self.assertEqual(state["workloads"]["web-fixture"]["note"], "already-exists")

    def test_up_refuses_foreign_container_with_same_name(self):
        with tempfile.TemporaryDirectory() as d:
            eng = _eng(d)
            fake = FakeDocker(network_exists=True, containers={"web-fixture": "other-eng|web-fixture"})
            code, _out, err = _run(["up", "--engagement", str(eng), "--workload", "web-fixture",
                                    "--run"], runner=fake)
            self.assertEqual(code, 2)
            self.assertIn("not owned", err)
            self.assertFalse(any(c[:2] == ["docker", "run"] for c in fake.calls))
            state = json.loads((eng / "runtime" / "range_state.json").read_text(encoding="utf-8"))
            self.assertEqual(state["workloads"], {})

    def test_up_docker_missing_returns_127(self):
        with tempfile.TemporaryDirectory() as d:
            eng = _eng(d)
            fake = FakeDocker(missing=True)
            code, _out, err = _run(["up", "--engagement", str(eng), "--workload", "web-fixture",
                                    "--run"], runner=fake)
            self.assertEqual(code, 127)
            self.assertIn("docker not found", err)
            audit = (eng / "runtime" / "range_control.jsonl").read_text(encoding="utf-8")
            rec = json.loads(audit.splitlines()[0])
            self.assertEqual(rec["rc"], 127)
            self.assertEqual(rec["result"], "error")

    def test_up_docker_run_failure_is_audited_and_fails(self):
        with tempfile.TemporaryDirectory() as d:
            eng = _eng(d)
            fake = FakeDocker(network_exists=True, fail_run=True)
            code, _out, err = _run(["up", "--engagement", str(eng), "--workload", "web-fixture",
                                    "--run"], runner=fake)
            self.assertEqual(code, 1)
            self.assertIn("run failed", err)
            audit = (eng / "runtime" / "range_control.jsonl").read_text(encoding="utf-8")
            self.assertIn('"result": "error"', audit)
            state = json.loads((eng / "runtime" / "range_state.json").read_text(encoding="utf-8"))
            self.assertEqual(state["workloads"], {})


class TestDownAndStatus(unittest.TestCase):
    def _seeded(self, d):
        eng = _eng(d)
        fake = FakeDocker(network_exists=True)
        code, _o, err = _run(["up", "--engagement", str(eng), "--workload", "web-fixture",
                              "--run"], runner=fake)
        self.assertEqual(code, 0, err)
        return eng, fake

    def test_down_removes_owned_container_and_state_entry(self):
        with tempfile.TemporaryDirectory() as d:
            eng, fake = self._seeded(d)
            fake.calls.clear()
            code, out, err = _run(["down", "--engagement", str(eng), "--workload", "web-fixture",
                                   "--run", "--json"], runner=fake)
            self.assertEqual(code, 0, err)
            doc = json.loads(out)
            self.assertEqual(doc["results"][0]["status"], "removed")
            rm = [c for c in fake.calls if c[:2] == ["docker", "rm"]]
            self.assertEqual(len(rm), 1)
            self.assertIn("rs-range-", " ".join(rm[0]))
            state = json.loads((eng / "runtime" / "range_state.json").read_text(encoding="utf-8"))
            self.assertNotIn("web-fixture", state["workloads"])
            self.assertIn("removed", (eng / "runtime" / "range_control.jsonl").read_text(encoding="utf-8"))

    def test_down_refuses_foreign_container(self):
        with tempfile.TemporaryDirectory() as d:
            eng, fake = self._seeded(d)
            fake.containers["web-fixture"] = "someone-else|web-fixture"
            fake.calls.clear()
            code, out, err = _run(["down", "--engagement", str(eng), "--workload", "web-fixture",
                                   "--run"], runner=fake)
            self.assertEqual(code, 2)
            self.assertIn("not ours", out + err)
            self.assertFalse(any(c[:2] == ["docker", "rm"] for c in fake.calls))
            state = json.loads((eng / "runtime" / "range_state.json").read_text(encoding="utf-8"))
            self.assertIn("web-fixture", state["workloads"])  # untouched

    def test_down_not_found_is_ok_and_clears_state(self):
        with tempfile.TemporaryDirectory() as d:
            eng, fake = self._seeded(d)
            fake.containers.clear()
            fake.calls.clear()
            code, out, err = _run(["down", "--engagement", str(eng), "--workload", "web-fixture",
                                   "--run", "--json"], runner=fake)
            self.assertEqual(code, 0, err)
            self.assertEqual(json.loads(out)["results"][0]["status"], "not-found")
            state = json.loads((eng / "runtime" / "range_state.json").read_text(encoding="utf-8"))
            self.assertNotIn("web-fixture", state["workloads"])

    def test_down_dry_run_no_runner(self):
        with tempfile.TemporaryDirectory() as d:
            eng, _fake = self._seeded(d)
            fake = FakeDocker()
            code, out, err = _run(["down", "--engagement", str(eng), "--workload", "web-fixture"],
                                  runner=fake)
            self.assertEqual(code, 0, err)
            self.assertIn("docker rm -f", out)
            self.assertEqual(fake.calls, [])

    def test_status_without_run_and_with_live_ps(self):
        with tempfile.TemporaryDirectory() as d:
            eng, _fake = self._seeded(d)
            fake = FakeDocker(ps_lines=["rs-range-acme-2026-12-web-fixture\tUp 2 minutes\tpython:3.12-alpine\tweb-fixture"])
            code, out, err = _run(["status", "--engagement", str(eng), "--json"], runner=fake)
            self.assertEqual(code, 0, err)
            doc = json.loads(out)
            self.assertTrue(doc["dry_run"])
            self.assertIn("web-fixture", doc["state"]["workloads"])
            self.assertEqual(fake.calls, [])
            code2, out2, err2 = _run(["status", "--engagement", str(eng), "--run", "--json"],
                                     runner=fake)
            self.assertEqual(code2, 0, err2)
            doc2 = json.loads(out2)
            self.assertFalse(doc2["dry_run"])
            self.assertEqual(doc2["live"][0]["name"], "rs-range-acme-2026-12-web-fixture")
            self.assertEqual(doc2["live"][0]["workload"], "web-fixture")
            self.assertEqual(len(fake.calls), 1)
            self.assertIn("label=redstrike.range=acme-2026-12", fake.calls[0])


class TestTeardown(unittest.TestCase):
    def test_teardown_dry_run_lists_all_and_network(self):
        with tempfile.TemporaryDirectory() as d:
            eng = _eng(d)
            fake = FakeDocker()
            code, out, err = _run(["teardown", "--engagement", str(eng)], runner=fake)
            self.assertEqual(code, 0, err)
            self.assertIn("docker rm -f", out)
            self.assertIn("docker network rm", out)
            self.assertIn("dry-run", out)
            self.assertEqual(fake.calls, [])

    def test_teardown_run_removes_owned_containers_and_network(self):
        with tempfile.TemporaryDirectory() as d:
            eng = _eng(d)
            fake = FakeDocker(network_exists=True,
                              containers={"web-fixture": f"{rc.engagement_label(eng.name)}|web-fixture"})
            (eng / "runtime" / "range_state.json").write_text(json.dumps({
                "engagement": rc.engagement_label(eng.name),
                "network": f"redstrike-lab-{eng.name}",
                "workloads": {"web-fixture": {"container": rc.container_name(eng.name, "web-fixture"),
                                               "status": "started"}},
            }), encoding="utf-8")
            code, out, err = _run(["teardown", "--engagement", str(eng), "--run", "--json"],
                                  runner=fake)
            self.assertEqual(code, 0, err)
            doc = json.loads(out)
            self.assertTrue(doc["ok"])
            self.assertEqual(doc["workloads"], {})
            rms = [c for c in fake.calls if c[:2] == ["docker", "rm"]]
            self.assertEqual(len(rms), 1)
            self.assertEqual(rms[0][-1], rc.container_name(eng.name, "web-fixture"))
            self.assertTrue(any(c[:3] == ["docker", "network", "rm"] for c in fake.calls))
            self.assertIn("network-removed",
                          (eng / "runtime" / "range_control.jsonl").read_text(encoding="utf-8"))
            state = json.loads((eng / "runtime" / "range_state.json").read_text(encoding="utf-8"))
            self.assertEqual(state["workloads"], {})

    def test_teardown_refuses_foreign_container(self):
        with tempfile.TemporaryDirectory() as d:
            eng = _eng(d)
            fake = FakeDocker(network_exists=True, containers={"web-fixture": "other|web-fixture"})
            code, out, err = _run(["teardown", "--engagement", str(eng), "--run"], runner=fake)
            self.assertEqual(code, 2)
            self.assertIn("not ours", out + err)
            self.assertFalse(any(c[:2] == ["docker", "rm"] for c in fake.calls))

    def test_teardown_network_rm_error_reported(self):
        with tempfile.TemporaryDirectory() as d:
            eng = _eng(d)
            fake = FakeDocker(network_exists=True, fail_net_rm=True)
            code, out, err = _run(["teardown", "--engagement", str(eng), "--run"], runner=fake)
            self.assertEqual(code, 1)
            self.assertIn("active endpoints", out + err)

    def test_teardown_docker_missing_returns_127(self):
        with tempfile.TemporaryDirectory() as d:
            eng = _eng(d)
            fake = FakeDocker(missing=True)
            code, _out, err = _run(["teardown", "--engagement", str(eng), "--run"], runner=fake)
            self.assertEqual(code, 127)
            self.assertIn("docker not found", err)


if __name__ == "__main__":
    unittest.main()
