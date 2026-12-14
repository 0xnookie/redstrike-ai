#!/usr/bin/env python3
"""
Unit tests for scripts/route_siblings.py -- the naming-convention sibling extrapolator.

Guarantee under test: a discovered route/param is extrapolated to plausible SIBLINGS in the SAME convention
-- casing detected + preserved (camel/Pascal/snake/kebab/lower/UPPER), verb-swapped, antonym-substituted,
and object-noun-swapped (seeded with target-discovered nouns + a common-noun bank) -- de-scoped, de-duped,
bounded, and never re-emitting a discovered route/param. The headline example
`/cmd/openInternalBrowser` -> `closeInternalBrowser` / `openExternalBrowser` is asserted explicitly. Each
sibling is a LEAD, not a confirmation. Stdlib only, runnable as `python test_route_siblings.py`.
"""
import json
import pathlib
import sys
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve()
SCRIPTS = HERE.parents[1]
sys.path.insert(0, str(SCRIPTS))

import route_siblings as rs  # noqa: E402

VOCAB = rs.load_vocab()


class VocabBank(unittest.TestCase):
    def test_vocab_file_parses(self):
        # the real skills/content-discovery/refs/route_vocab.txt must load with all three sections
        self.assertTrue(VOCAB["verbs"])
        self.assertTrue(VOCAB["nouns"])
        self.assertTrue(VOCAB["antonyms"])
        self.assertIn("open", VOCAB["verbs"])
        self.assertIn("close", VOCAB["verbs"])
        self.assertIn("browser", VOCAB["nouns"])
        # antonyms are bidirectional
        self.assertEqual(VOCAB["antonyms"].get("internal"), "external")
        self.assertEqual(VOCAB["antonyms"].get("external"), "internal")
        self.assertEqual(VOCAB["antonyms"].get("open"), "close")

    def test_vocab_file_is_the_one_on_disk(self):
        self.assertTrue(rs._DEFAULT_VOCAB.is_file(), rs._DEFAULT_VOCAB)


class CasingEngine(unittest.TestCase):
    def test_detect_case(self):
        self.assertEqual(rs.detect_case("openInternalBrowser"), "camel")
        self.assertEqual(rs.detect_case("OpenBrowser"), "pascal")
        self.assertEqual(rs.detect_case("open_internal_browser"), "snake")
        self.assertEqual(rs.detect_case("open-internal-browser"), "kebab")
        self.assertEqual(rs.detect_case("OPEN_USER"), "snake_upper")
        self.assertEqual(rs.detect_case("BROWSER"), "upper")
        self.assertEqual(rs.detect_case("browser"), "lower")

    def test_tokenize_is_convention_agnostic(self):
        self.assertEqual(rs.tokenize("openInternalBrowser", "camel"), ["open", "internal", "browser"])
        self.assertEqual(rs.tokenize("open_internal_browser", "snake"), ["open", "internal", "browser"])
        self.assertEqual(rs.tokenize("open-internal-browser", "kebab"), ["open", "internal", "browser"])

    def test_recase_reapplies_original_convention(self):
        self.assertEqual(rs.recase(["close", "internal", "browser"], "camel"), "closeInternalBrowser")
        self.assertEqual(rs.recase(["close", "internal", "browser"], "snake"), "close_internal_browser")
        self.assertEqual(rs.recase(["close", "internal", "browser"], "kebab"), "close-internal-browser")
        self.assertEqual(rs.recase(["open", "user"], "pascal"), "OpenUser")
        self.assertEqual(rs.recase(["get", "user"], "snake_upper"), "GET_USER")

    def test_split_role(self):
        self.assertEqual(rs.split_role(["open", "internal", "browser"], VOCAB["verbs"]),
                         ("open", ["internal", "browser"]))
        self.assertEqual(rs.split_role(["openbrowser"], VOCAB["verbs"]), ("open", ["browser"]))
        self.assertEqual(rs.split_role(["browser"], VOCAB["verbs"]), (None, ["browser"]))


class SegmentSiblings(unittest.TestCase):
    def test_headline_example_verb_swap_and_antonym(self):
        sibs = {s for s, _ in rs.segment_siblings("openInternalBrowser", VOCAB)}
        self.assertIn("closeInternalBrowser", sibs)      # verb-swap open->close
        self.assertIn("openExternalBrowser", sibs)       # antonym internal->external
        self.assertIn("executeInternalBrowser", sibs)
        self.assertIn("updateInternalBrowser", sibs)

    def test_casing_preserved_snake(self):
        sibs = {s for s, _ in rs.segment_siblings("open_internal_browser", VOCAB)}
        self.assertIn("close_internal_browser", sibs)
        self.assertIn("open_external_browser", sibs)
        # no camel leaked into a snake target
        self.assertFalse(any(c.isupper() for s in sibs for c in s if "_" not in s and s))

    def test_rationale_records_the_transform(self):
        whys = {s: w for s, w in rs.segment_siblings("openInternalBrowser", VOCAB)}
        self.assertIn("close", whys["closeInternalBrowser"])
        self.assertTrue(whys["closeInternalBrowser"].startswith("verb-swap"))
        self.assertTrue(whys["openExternalBrowser"].startswith("antonym"))

    def test_object_noun_swap_seeded_with_context(self):
        sibs = {s for s, _ in rs.segment_siblings("openInternalBrowser", VOCAB,
                                                  context_nouns=["widget"])}
        # the context noun is folded in as an object replacement
        self.assertTrue(any("widget" in s.lower() for s in sibs), sibs)

    def test_bounded(self):
        self.assertLessEqual(len(rs.segment_siblings("openInternalBrowser", VOCAB)), rs._MAX_PER_SEGMENT)


class RouteSiblings(unittest.TestCase):
    def test_base_path_preserved_and_rehomed(self):
        sibs = dict(rs.route_siblings("/cmd/openInternalBrowser", VOCAB,
                                      first_segments=["cmd", "api", "admin"]))
        self.assertIn("/cmd/closeInternalBrowser", sibs)
        self.assertIn("/cmd/openExternalBrowser", sibs)
        self.assertIn("/api/closeInternalBrowser", sibs)     # re-homed under another first-segment
        self.assertIn("/admin/openExternalBrowser", sibs)

    def test_param_siblings(self):
        sibs = {s for s, _ in rs.param_siblings("redirectUrl", VOCAB)}
        # redirect is a verb -> verb-swaps keep the Url object, casing preserved (camel)
        self.assertTrue(any(s.endswith("Url") for s in sibs), sibs)
        self.assertTrue(any(s.startswith("forward") or s.startswith("fetch") for s in sibs), sibs)


class HarvestAndScope(unittest.TestCase):
    def test_harvest_tags_kinds_and_skips_knowns(self):
        cands = rs.harvest(
            routes=["/cmd/openInternalBrowser", "/api/getUser"],
            params=["redirectUrl"],
            vocab=VOCAB)
        vals = {c["value"] for c in cands}
        self.assertIn("/cmd/closeInternalBrowser", vals)
        self.assertIn("/cmd/openExternalBrowser", vals)
        self.assertNotIn("/cmd/openInternalBrowser", vals)   # discovered route not re-emitted
        self.assertNotIn("/api/getUser", vals)
        kinds = {c["kind"] for c in cands}
        self.assertIn("endpoint", kinds)
        self.assertIn("param", kinds)
        self.assertTrue(all(c["source"] == "content-discovery" for c in cands))
        self.assertTrue(all(c.get("rationale") for c in cands))

    def test_cap_is_honored(self):
        cands = rs.harvest(["/cmd/openInternalBrowser"], [], VOCAB, max_candidates=4)
        self.assertEqual(len(cands), 4)

    def test_surface_items_shape(self):
        cands = rs.harvest(["/cmd/openInternalBrowser"], ["redirectUrl"], VOCAB)
        items = rs.to_surface_items(cands)
        self.assertTrue(all(set(it) == {"kind", "value"} for it in items))
        self.assertTrue(all(it["kind"] in ("endpoint", "param") for it in items))


class BuildEndToEnd(unittest.TestCase):
    def _run_main(self, eng):
        old = sys.argv
        sys.argv = ["route_siblings.py", "--engagement", str(eng)]
        try:
            return rs.main()
        finally:
            sys.argv = old

    def test_build_reads_engagement_descopes_and_writes_contract_shape(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            cd = eng / "content-discovery"
            cd.mkdir()
            (eng / "scope.yaml").write_text(
                "in_scope:\n  domains:\n    - www.example.com\n")
            cd.joinpath("endpoints.txt").write_text(
                "https://www.example.com/cmd/openInternalBrowser\n"
                "https://www.example.com/api/getUser\n"
                "https://evil-oos.example/cmd/openSecret\n")      # OOS host dropped
            cd.joinpath("params.txt").write_text("redirectUrl\n")
            res = rs.build(eng)
            self.assertEqual(set(res) >= {"candidates", "surface_items", "count"}, True)
            self.assertEqual(res["count"], len(res["candidates"]))
            vals = {c["value"] for c in res["candidates"]}
            self.assertIn("/cmd/closeInternalBrowser", vals)
            self.assertIn("/cmd/openExternalBrowser", vals)
            self.assertFalse(any("openSecret" in v for v in vals))     # OOS route never seeded
            # the api first-segment was discovered -> siblings re-homed under it
            self.assertIn("/api/closeInternalBrowser", vals)
            # a param sibling is present with kind=param
            self.assertTrue(any(c["kind"] == "param" for c in res["candidates"]))
            # the CLI entry point writes both artifacts under content-discovery/
            self.assertEqual(self._run_main(eng), 0)
            txt = (cd / "route_sibling_candidates.txt").read_text(encoding="utf-8")
            self.assertTrue(txt.splitlines()[0].startswith("#"))
            on_disk = json.loads((cd / "route_sibling_candidates.json").read_text(encoding="utf-8"))
            self.assertEqual(on_disk["count"], res["count"])
            for c in on_disk["candidates"]:
                self.assertEqual(set(c) >= {"value", "kind", "source", "rationale"}, True)
            for it in on_disk["surface_items"]:
                self.assertEqual(set(it), {"kind", "value"})


class SelfTest(unittest.TestCase):
    def test_module_selftest_passes(self):
        rs.selftest()  # raises on failure


if __name__ == "__main__":
    unittest.main(verbosity=2)
