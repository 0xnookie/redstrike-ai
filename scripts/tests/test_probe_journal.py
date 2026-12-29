#!/usr/bin/env python3
"""Unit tests for scripts/probe_journal.py — the ADVISORY negative-probe journal.

Guarantees under test:
  * append writes a NORMALIZED line (URL+query → path key; param carries its route attribution) carrying
    verdict/class/scope_fp/ts;
  * the verdict enum is a FIREWALL: negative/inconclusive accepted, clear/covered/done refused with NOTHING
    written; an empty / too-short reason is refused; an unknown class is refused when the routing map is
    readable but KEPT (fail-open) when the map is unreadable;
  * re-appending the same (class, subsurface, route, param) key is an idempotent no-op (one line);
  * consume DROPS a stale-scope entry (keeps the matching one), groups survivors by (class, subsurface),
    EXCLUDES a class already covered (attempted) in the coverage ledger, and overwrites the staged file
    empty ([]) when nothing survives; degrades to [] with no journal file;
  * --show always exits 0 (even with a stale entry); --selftest exits 0 and prints OK;
  * FIREWALL: the module only ever writes probe_journal.jsonl + runtime/probe_journal_active.json — never a
    coverage_ledger.json / surface_ledger.json / reconvergence/inbox.jsonl.

Stdlib only, runnable as `python test_probe_journal.py` (the CI convention).
"""
import json
import pathlib
import sys
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve()
SCRIPTS = HERE.parents[1]
sys.path.insert(0, str(SCRIPTS))

import probe_journal as pj  # noqa: E402

SCOPE = {"in_scope": {"domains": ["app.test"], "urls": ["https://app.test/"]},
         "out_of_scope": {}, "rules": {"rate_limit_rps": 5}}


def _eng(scope=SCOPE, coverage=None):
    tmp = tempfile.TemporaryDirectory()
    eng = pathlib.Path(tmp.name)
    (eng / "runtime").mkdir()
    if scope is not None:
        (eng / "runtime" / "scope.json").write_text(json.dumps(scope), encoding="utf-8")
    if coverage is not None:
        (eng / "coverage_ledger.json").write_text(json.dumps(coverage), encoding="utf-8")
    return tmp, eng


def _lines(eng):
    p = pj._journal_path(eng)
    if not p.is_file():
        return []
    return [json.loads(ln) for ln in p.read_text(encoding="utf-8").splitlines() if ln.strip()]


class TestAppendWriteAndRefuse(unittest.TestCase):
    def test_append_writes_normalized_line(self):
        tmp, eng = _eng()
        self.addCleanup(tmp.cleanup)
        rc, msgs = pj.append(eng, "idor", "https://app.test/api/orders?id=7", "negative",
                             "enumerated ids 1..50 as user A, every response 403", param="id", source="idor")
        self.assertEqual(rc, 0, msgs)
        rows = _lines(eng)
        self.assertEqual(len(rows), 1)
        r = rows[0]
        self.assertEqual(r["route"], "/api/orders")              # scheme/host/query stripped
        self.assertEqual(r["param"], "id@/api/orders")           # param attributed to the route
        self.assertEqual((r["class"], r["verdict"]), ("idor", "negative"))
        self.assertTrue(r["scope_fp"] and r["ts"].endswith("Z"))
        self.assertEqual(r["subsurface"], None)

    def test_verdict_clear_refused_nothing_written(self):
        tmp, eng = _eng()
        self.addCleanup(tmp.cleanup)
        rc, msgs = pj.append(eng, "idor", "/api/orders", "clear", "this must be refused outright")
        self.assertEqual(rc, 2, msgs)
        self.assertEqual(_lines(eng), [])                        # nothing written
        self.assertFalse(pj._journal_path(eng).exists())

    def test_empty_and_short_reason_refused(self):
        tmp, eng = _eng()
        self.addCleanup(tmp.cleanup)
        self.assertEqual(pj.append(eng, "idor", "/api/orders", "negative", "")[0], 2)
        self.assertEqual(pj.append(eng, "idor", "/api/orders", "negative", "too short")[0], 2)
        self.assertEqual(_lines(eng), [])

    def test_empty_route_refused(self):
        tmp, eng = _eng()
        self.addCleanup(tmp.cleanup)
        self.assertEqual(pj.append(eng, "idor", "", "negative", "a perfectly long reason here")[0], 2)

    def test_verdict_enum(self):
        tmp, eng = _eng()
        self.addCleanup(tmp.cleanup)
        self.assertEqual(pj.append(eng, "idor", "/a", "negative", "a perfectly long reason here")[0], 0)
        self.assertEqual(pj.append(eng, "idor", "/b", "inconclusive", "a perfectly long reason here")[0], 0)
        self.assertEqual(pj.append(eng, "idor", "/c", "covered", "a perfectly long reason here")[0], 2)
        self.assertEqual(pj.append(eng, "idor", "/d", "done", "a perfectly long reason here")[0], 2)

    def test_unknown_class_refused_when_map_readable(self):
        tmp, eng = _eng()
        self.addCleanup(tmp.cleanup)
        rc, msgs = pj.append(eng, "not-a-real-class", "/api/x", "negative", "a perfectly long reason here")
        self.assertEqual(rc, 2, msgs)
        self.assertEqual(_lines(eng), [])

    def test_unknown_class_kept_when_map_unreadable(self):
        tmp, eng = _eng()
        self.addCleanup(tmp.cleanup)
        orig = pj.ROUTING_MAP
        pj.ROUTING_MAP = eng / "no-such-routing-map.json"       # unreadable → fail OPEN
        self.addCleanup(lambda: setattr(pj, "ROUTING_MAP", orig))
        rc, msgs = pj.append(eng, "not-a-real-class", "/api/x", "negative", "a perfectly long reason here")
        self.assertEqual(rc, 0, msgs)
        self.assertEqual(len(_lines(eng)), 1)

    def test_idempotent_reappend(self):
        tmp, eng = _eng()
        self.addCleanup(tmp.cleanup)
        self.assertEqual(pj.append(eng, "idor", "https://app.test/api/orders?id=7", "negative",
                                   "enumerated ids as user A, all 403", param="id")[0], 0)
        # same (class, subsurface, route, param) key — a different reason/query does not matter
        rc, msgs = pj.append(eng, "idor", "https://app.test/api/orders?id=99", "negative",
                             "a totally different reason string", param="id")
        self.assertEqual(rc, 0, msgs)
        self.assertEqual(len(_lines(eng)), 1, "idempotent key → a single line")
        self.assertIn("no-op", " ".join(msgs))


class TestConsume(unittest.TestCase):
    def _append_raw(self, eng, **row):
        base = {"ts": pj._now_iso(), "class": "sqli", "subsurface": None, "route": "/x", "param": None,
                "verdict": "negative", "reason": "a perfectly long reason here", "source": None,
                "scope_fp": pj._scope_fp(eng), "http_refs": 0}
        base.update(row)
        p = pj._journal_path(eng)
        p.parent.mkdir(parents=True, exist_ok=True)
        with open(p, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(base) + "\n")

    def test_consume_drops_stale_scope_keeps_matching(self):
        tmp, eng = _eng()
        self.addCleanup(tmp.cleanup)
        pj.append(eng, "sqli", "/api/live", "negative", "sqlmap clean on q as user A")
        self._append_raw(eng, route="/api/stale", scope_fp="deadbeef")   # foreign scope → stale
        staged = pj.consume(eng)
        routes = {rt["route"] for g in staged for rt in g["routes"]}
        self.assertIn("/api/live", routes)
        self.assertNotIn("/api/stale", routes)
        # the staged file on disk matches the returned list
        on_disk = json.loads(pj._active_path(eng).read_text(encoding="utf-8"))
        self.assertEqual(on_disk, staged)

    def test_consume_groups_by_class_and_subsurface(self):
        tmp, eng = _eng()
        self.addCleanup(tmp.cleanup)
        pj.append(eng, "sqli", "/a", "negative", "clean on param a as user A", subsurface="sqli-blind")
        pj.append(eng, "sqli", "/b", "negative", "clean on param b as user A", subsurface="sqli-blind")
        pj.append(eng, "idor", "/c", "negative", "no cross-account access found")
        staged = pj.consume(eng)
        by_key = {(g["class"], g["subsurface"]): g for g in staged}
        self.assertIn(("sqli", "sqli-blind"), by_key)
        self.assertIn(("idor", None), by_key)
        self.assertEqual(len(by_key[("sqli", "sqli-blind")]["routes"]), 2)
        self.assertEqual(len(by_key[("idor", None)]["routes"]), 1)

    def test_consume_excludes_covered_class(self):
        # authz (owns the idor leg) is attempted+covered (>=1 finding); sqli is still pending (outstanding)
        cov = {"categories": [{"id": "authz", "status": "attempted", "findings_count": 1},
                              {"id": "sqli", "status": "pending"}]}
        tmp, eng = _eng(coverage=cov)
        self.addCleanup(tmp.cleanup)
        pj.append(eng, "idor", "/api/orders", "negative", "no cross-account access as user A")
        pj.append(eng, "sqli", "/api/search", "negative", "sqlmap clean on q as user A")
        staged = pj.consume(eng)
        classes = {g["class"] for g in staged}
        self.assertEqual(classes, {"sqli"}, "the covered authz/idor negative must be dropped")

    def test_consume_empty_when_nothing_survives(self):
        cov = {"categories": [{"id": "authz", "status": "attempted", "findings_count": 1}]}
        tmp, eng = _eng(coverage=cov)
        self.addCleanup(tmp.cleanup)
        pj.append(eng, "idor", "/api/orders", "negative", "no cross-account access as user A")
        staged = pj.consume(eng)
        self.assertEqual(staged, [])
        self.assertEqual(json.loads(pj._active_path(eng).read_text(encoding="utf-8")), [])

    def test_consume_degrades_without_journal(self):
        tmp, eng = _eng()
        self.addCleanup(tmp.cleanup)
        self.assertEqual(pj.consume(eng), [])                    # no journal file → []
        self.assertEqual(json.loads(pj._active_path(eng).read_text(encoding="utf-8")), [])


class TestFirewall(unittest.TestCase):
    def test_module_writes_only_its_two_files(self):
        tmp, eng = _eng()
        self.addCleanup(tmp.cleanup)
        pj.append(eng, "idor", "/api/orders", "negative", "no cross-account access as user A")
        pj.append(eng, "sqli", "/api/search", "negative", "sqlmap clean on q as user A", subsurface="sqli-blind")
        pj.consume(eng)
        # only the journal + the staged file exist; NO ledger / inbox was ever created
        self.assertTrue(pj._journal_path(eng).is_file())
        self.assertTrue(pj._active_path(eng).is_file())
        self.assertFalse((eng / "coverage_ledger.json").exists())
        self.assertFalse((eng / "surface_ledger.json").exists())
        self.assertFalse((eng / "reconvergence" / "inbox.jsonl").exists())


class TestObservations(unittest.TestCase):
    def test_observe_writes_normalized_row(self):
        tmp, eng = _eng()
        self.addCleanup(tmp.cleanup)
        rc, msgs = pj.append_observation(eng, "App.Test", "/.well-known/security.txt?x=1", "standard_file",
                                         status=200, note="Contact: security@app.test", source="content-discovery")
        self.assertEqual(rc, 0, msgs)
        rows = _lines(eng)
        self.assertEqual(len(rows), 1)
        r = rows[0]
        self.assertEqual(r["kind"], "observation")
        self.assertEqual(r["host"], "app.test")                   # lower-cased
        self.assertEqual(r["path"], "/.well-known/security.txt")  # query stripped
        self.assertEqual((r["method"], r["status"]), ("GET", 200))
        self.assertTrue(r["scope_fp"] and r["ts"].endswith("Z"))

    def test_observe_idempotent_on_host_method_path(self):
        tmp, eng = _eng()
        self.addCleanup(tmp.cleanup)
        self.assertEqual(pj.append_observation(eng, "app.test", "/robots.txt", "404", status=404)[0], 0)
        rc, msgs = pj.append_observation(eng, "app.test", "/robots.txt", "different-label", status=200)
        self.assertEqual(rc, 0, msgs)
        self.assertEqual(len(_lines(eng)), 1, "same (host, method, path) → one line")
        self.assertIn("no-op", " ".join(msgs))

    def test_observe_refuses_dirty(self):
        tmp, eng = _eng()
        self.addCleanup(tmp.cleanup)
        self.assertEqual(pj.append_observation(eng, "", "/x", "present")[0], 2)         # empty host
        self.assertEqual(pj.append_observation(eng, "app.test", "", "present")[0], 2)   # empty path
        self.assertEqual(pj.append_observation(eng, "app.test", "/x", "ab")[0], 2)      # short label
        self.assertEqual(pj.append_observation(eng, "app.test", "/x", "present", status="notint")[0], 2)
        self.assertEqual(_lines(eng), [])

    def test_was_observed_lookup(self):
        tmp, eng = _eng()
        self.addCleanup(tmp.cleanup)
        pj.append_observation(eng, "app.test", "/.well-known/security.txt", "standard_file", status=200)
        hit = pj.was_observed(eng, "APP.TEST", "/.well-known/security.txt")   # host case-insensitive, GET default
        self.assertIsNotNone(hit)
        self.assertEqual(hit["observation"], "standard_file")
        self.assertIsNone(pj.was_observed(eng, "app.test", "/never-looked"))
        self.assertIsNone(pj.was_observed(eng, "app.test", "/.well-known/security.txt", method="POST"))

    def test_observations_invisible_to_probe_path(self):
        # an observation must not count as a probe negative, must not leak into consume() routes
        tmp, eng = _eng()
        self.addCleanup(tmp.cleanup)
        pj.append(eng, "sqli", "/api/search", "negative", "sqlmap clean on q as user A")
        pj.append_observation(eng, "app.test", "/.well-known/security.txt", "standard_file", status=200)
        self.assertEqual(len(list(pj._iter_valid(eng))), 1, "observation is not a probe record")
        staged = pj.consume(eng)
        routes = {rt["route"] for g in staged for rt in g["routes"]}
        self.assertIn("/api/search", routes)
        self.assertNotIn("/.well-known/security.txt", routes)

    def test_cli_observe_and_check(self):
        import subprocess
        tmp, eng = _eng()
        self.addCleanup(tmp.cleanup)
        ob = subprocess.run([sys.executable, str(SCRIPTS / "probe_journal.py"),
                             "--observe", "--engagement", str(eng), "--host", "app.test",
                             "--path", "/.well-known/security.txt", "--status", "200",
                             "--observation", "standard_file", "--note", "Contact: x"],
                            capture_output=True, text=True)
        self.assertEqual(ob.returncode, 0, ob.stdout + ob.stderr)
        hit = subprocess.run([sys.executable, str(SCRIPTS / "probe_journal.py"),
                              "--check-observed", "--engagement", str(eng), "--host", "app.test",
                              "--path", "/.well-known/security.txt"], capture_output=True, text=True)
        self.assertEqual(hit.returncode, 0, hit.stdout + hit.stderr)
        self.assertIn("already observed", hit.stdout)
        miss = subprocess.run([sys.executable, str(SCRIPTS / "probe_journal.py"),
                               "--check-observed", "--engagement", str(eng), "--host", "app.test",
                               "--path", "/never"], capture_output=True, text=True)
        self.assertEqual(miss.returncode, 1, miss.stdout + miss.stderr)
        self.assertIn("not observed", miss.stdout)


class TestCli(unittest.TestCase):
    def test_selftest_exits_zero(self):
        import subprocess
        r = subprocess.run([sys.executable, str(SCRIPTS / "probe_journal.py"), "--selftest"],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("OK", r.stdout)

    def test_append_then_show_exits_zero_with_stale(self):
        import subprocess
        tmp, eng = _eng()
        self.addCleanup(tmp.cleanup)
        ap = subprocess.run([sys.executable, str(SCRIPTS / "probe_journal.py"),
                             "--append", "--engagement", str(eng), "--class", "idor",
                             "--route", "https://app.test/api/orders?id=7", "--verdict", "negative",
                             "--reason", "enumerated ids 1..50 as user A, all 403", "--param", "id"],
                            capture_output=True, text=True)
        self.assertEqual(ap.returncode, 0, ap.stdout + ap.stderr)
        # inject a stale raw entry, then --show must still exit 0
        with open(pj._journal_path(eng), "a", encoding="utf-8") as fh:
            fh.write(json.dumps({"ts": pj._now_iso(), "class": "sqli", "subsurface": None,
                                 "route": "/api/stale", "param": None, "verdict": "negative",
                                 "reason": "recorded under a different scope", "scope_fp": "deadbeef",
                                 "http_refs": 0}) + "\n")
        sh = subprocess.run([sys.executable, str(SCRIPTS / "probe_journal.py"),
                             "--show", "--engagement", str(eng)], capture_output=True, text=True)
        self.assertEqual(sh.returncode, 0, sh.stdout + sh.stderr)
        self.assertIn("Negative-probe journal", sh.stdout)


if __name__ == "__main__":
    unittest.main()
