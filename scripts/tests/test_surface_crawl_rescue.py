#!/usr/bin/env python3
"""
Regression test for the surface-ledger RAW-crawl rescue (scripts/surface.py load_recon_surfaces).

The leak this locks shut: recon consolidation can DROP a param. Path-templating collapsed
'/go/launch?url=...' to endpoints.txt '/go/{action}' and dropped the query, and the param
survived only as a bare, de-attributed 'url' in params.txt -- so the one object that makes it an
open-redirect lead (a param carrying a URL value on a concrete route) never reached the ledger, the
breadth/recall gate never OWED it to open-redirect, and the miss was invisible. The ledger now enumerates
endpoint + every attributed query param straight from the LOSSLESS raw crawl, de-scoped to in-scope hosts.

Guarantee proven here: a param present in the raw crawl but ABSENT from the consolidated endpoints.txt /
params.txt is still enumerated, attributed to its route, and owed to open-redirect; an out-of-scope crawl
host does not leak in; and an operator-surfaced lead (redirect_leads.txt) is enumerated the same way.
Stdlib only.
"""
import pathlib
import sys
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve()
SCRIPTS = HERE.parents[1]
sys.path.insert(0, str(SCRIPTS))

import surface as sf  # noqa: E402


class CrawlRescue(unittest.TestCase):
    def _engagement(self, d):
        eng = pathlib.Path(d)
        (eng / "host-discovery").mkdir()
        (eng / "host-discovery" / "host_discovery.json").write_text(
            '{"live_hosts":[{"url":"https://www.example.com"}]}')
        cd = eng / "content-discovery"
        cd.mkdir()
        # LOSSY consolidated artifacts: route templated, query gone; param bare + de-attributed.
        (cd / "endpoints.txt").write_text("www.example.com/go/{action}\n")
        (cd / "params.txt").write_text("url\nnext\n")
        # LOSSLESS raw crawl: the real line (query intact) + an out-of-scope host + a non-redirect param.
        (cd / "crawl.txt").write_text(
            "https://www.example.com/go/launch?url=https%3A%2F%2Fevil.example%2F\n"
            "https://www.example.com/search?q=hello\n"
            "https://evil-oos.example/go?r=//attacker\n")
        # operator-surfaced lead that recon's own crawl never reached
        (cd / "redirect_leads.txt").write_text(
            "https://www.example.com/go/open?target=https://x.test\n")
        return eng

    def test_dropped_param_is_rescued_attributed_and_owed_to_open_redirect(self):
        with tempfile.TemporaryDirectory() as d:
            eng = self._engagement(d)
            items = sf.load_recon_surfaces(eng)
            pairs = {(it["kind"], it["value"]) for it in items}

            # the exact param consolidation dropped -- now enumerated, attributed to its real route
            self.assertIn(("param", "url@/go/launch"), pairs)
            # a NON-redirect param from the same raw crawl -> general guarantee (owed to xss/sqli/...)
            self.assertIn(("param", "q@/search"), pairs)
            # operator lead enumerated too
            self.assertIn(("param", "target@/go/open"), pairs)

            # and it is actually OWED to open-redirect once planned
            led = sf.plan_from_items("demo", items)
            row = next(s for s in led["surfaces"]
                       if s["kind"] == "param" and s["value"] == "url@/go/launch")
            self.assertIn("open-redirect", row.get("routed_to") or [])

    def test_out_of_scope_crawl_host_does_not_leak(self):
        with tempfile.TemporaryDirectory() as d:
            eng = self._engagement(d)
            items = sf.load_recon_surfaces(eng)
            self.assertFalse(
                any("attacker" in it["value"] or "evil-oos" in it["value"] for it in items),
                "an out-of-scope crawl host leaked into the ledger")

    def test_no_crawl_files_is_harmless(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            (eng / "content-discovery").mkdir()
            # no crawl.txt / leads -> no crash, no spurious surface
            items = sf.load_recon_surfaces(eng)
            self.assertFalse(any(it.get("discovered_by") == "content-discovery:crawl" for it in items))


if __name__ == "__main__":
    unittest.main(verbosity=2)
