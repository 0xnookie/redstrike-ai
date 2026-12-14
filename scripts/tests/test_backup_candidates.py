#!/usr/bin/env python3
"""
Unit tests for scripts/backup_candidates.py -- the backup/swap/source-archive candidate generator.

Guarantee under test: every discovered FILE and DIR yields its bounded set of editor-swap / suffix-backup /
source-archive / dotfile / VCS-metadata permutations (plus once-per-host root archives), de-scoped to the
in-scope host, de-duped, capped, and NEVER re-emitting a path that was already discovered. Each candidate is
a LEAD (kind=endpoint), not a confirmation. Stdlib only, runnable as `python test_backup_candidates.py`.
"""
import json
import pathlib
import sys
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve()
SCRIPTS = HERE.parents[1]
sys.path.insert(0, str(SCRIPTS))

import backup_candidates as bc  # noqa: E402


class FileClassification(unittest.TestCase):
    def test_file_vs_dir(self):
        self.assertTrue(bc.is_file_segment("app.js"))
        self.assertTrue(bc.is_file_segment("config.php"))
        self.assertTrue(bc.is_file_segment(".env"))            # dotfile
        self.assertTrue(bc.is_file_segment(".env.example"))
        self.assertFalse(bc.is_file_segment("uploads"))
        self.assertFalse(bc.is_file_segment(""))

    def test_host_and_path(self):
        self.assertEqual(bc._host_and_path("https://www.example.com/js/app.js?v=1"),
                         ("www.example.com", "/js/app.js"))
        self.assertEqual(bc._host_and_path("www.example.com/uploads/"),
                         ("www.example.com", "/uploads/"))
        self.assertEqual(bc._host_and_path("/config.php"), ("", "/config.php"))
        self.assertEqual(bc._host_and_path("admin"), ("", "/admin"))


class FilePermutations(unittest.TestCase):
    def test_app_js_backup_and_sourcemap(self):
        vals = {v for v, _ in bc.file_perms("/js/app.js")}
        # the two explicitly-required permutations
        self.assertIn("/js/app.js.bak", vals)
        self.assertIn("/js/app.js.map", vals)
        # the rest of the family
        self.assertIn("/js/app.js~", vals)             # editor swap
        self.assertIn("/js/.app.js.swp", vals)         # vim swap
        self.assertIn("/js/.app.js.swo", vals)
        self.assertIn("/js/app.zip", vals)             # basename-swap archive
        self.assertIn("/js/app.js.zip", vals)          # archive-of-file
        self.assertIn("/js/app.js.tar.gz", vals)
        self.assertIn("/js/.app.js", vals)             # dotfile-hide
        self.assertIn("/js/app.js.old", vals)
        self.assertIn("/js/app.js_bak", vals)          # underscore-bak form

    def test_sourcemap_only_for_js_css(self):
        self.assertIn("/a/style.css.map", {v for v, _ in bc.file_perms("/a/style.css")})
        self.assertFalse(any(v.endswith(".map") for v, _ in bc.file_perms("/a/logo.png")))

    def test_config_php_specific(self):
        vals = {v for v, _ in bc.file_perms("/config.php")}
        self.assertIn("/config.php.bak", vals)
        self.assertIn("/config.php.old", vals)
        self.assertIn("/config.php.save", vals)
        self.assertIn("/config.php.txt", vals)         # php-only rename-to-text
        self.assertIn("/config.php~", vals)

    def test_wp_config_and_web_config(self):
        self.assertIn("/wp-config.php.bak", {v for v, _ in bc.file_perms("/wp-config.php")})
        wc = {v for v, _ in bc.file_perms("/web.config")}
        self.assertIn("/web.config.bak", wc)
        self.assertIn("/web.config.old", wc)

    def test_env_example_derives_env_files(self):
        vals = {v for v, _ in bc.file_perms("/.env.example")}
        for e in ("/.env", "/.env.local", "/.env.prod", "/.env.dev", "/.env.backup"):
            self.assertIn(e, vals)


class DirPermutations(unittest.TestCase):
    def test_dir_archive_sibling_and_vcs(self):
        vals = {v for v, _ in bc.dir_perms("/uploads/")}
        self.assertIn("/uploads.zip", vals)
        self.assertIn("/uploads.tar.gz", vals)
        self.assertIn("/uploads_old/", vals)
        self.assertIn("/uploads-backup/", vals)
        self.assertIn("/uploads/.DS_Store", vals)
        self.assertIn("/uploads/.git/HEAD", vals)

    def test_web_root_dir_yields_nothing(self):
        self.assertEqual(bc.dir_perms("/"), [])


class RootArchives(unittest.TestCase):
    def test_once_per_host_with_pinned_year(self):
        vals = {v for v, _ in bc.root_archives(["www.example.com"], ref_year=2026)}
        self.assertIn("/backup.zip", vals)
        self.assertIn("/backup.sql", vals)
        self.assertIn("/www.zip", vals)
        self.assertIn("/public_html.tar.gz", vals)
        self.assertIn("/backup_2026.zip", vals)
        self.assertIn("/backup_2025.zip", vals)
        self.assertIn("/www.example.com.zip", vals)
        self.assertIn("/example.zip", vals)            # site-label archive

    def test_site_label(self):
        self.assertEqual(bc._site_label("www.example.com"), "example")
        self.assertEqual(bc._site_label("shop.target.com"), "shop")
        self.assertEqual(bc._site_label("example.com"), "example")


class HarvestAndScope(unittest.TestCase):
    def test_descopes_and_never_reemits_known(self):
        cands = bc.harvest(
            ["https://www.example.com/js/app.js",
             "https://www.example.com/uploads/",
             "https://evil-oos.example/secret.php"],
            scope_domains=["www.example.com"], ref_year=2026)
        vals = {c["value"] for c in cands}
        self.assertIn("/js/app.js.bak", vals)
        self.assertIn("/uploads.zip", vals)
        self.assertFalse(any(v.startswith("/secret") for v in vals))   # OOS host dropped
        self.assertNotIn("/js/app.js", vals)                           # discovered path not re-emitted
        self.assertTrue(all(c["kind"] == "endpoint" for c in cands))
        self.assertTrue(all(c["source"] == "content-discovery" for c in cands))
        self.assertTrue(all(c.get("rationale") for c in cands))

    def test_cap_is_honored(self):
        cands = bc.harvest(["https://www.example.com/js/app.js"],
                           scope_domains=["www.example.com"], ref_year=2026, max_candidates=5)
        self.assertEqual(len(cands), 5)

    def test_surface_items_shape(self):
        cands = bc.harvest(["https://www.example.com/js/app.js"],
                           scope_domains=["www.example.com"], ref_year=2026)
        items = bc.to_surface_items(cands)
        self.assertTrue(all(set(it) == {"kind", "value"} for it in items))
        self.assertTrue(all(it["kind"] == "endpoint" for it in items))
        self.assertEqual(len(items), len({it["value"] for it in items}))  # de-duped


class BuildEndToEnd(unittest.TestCase):
    def _run_main(self, eng):
        old = sys.argv
        sys.argv = ["backup_candidates.py", "--engagement", str(eng)]
        try:
            return bc.main()
        finally:
            sys.argv = old

    def test_build_reads_engagement_and_writes_contract_shape(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            cd = eng / "content-discovery"
            cd.mkdir()
            (eng / "scope.yaml").write_text(
                "in_scope:\n  domains:\n    - www.example.com\n"
                "out_of_scope:\n  domains:\n    - evil-oos.example\n")
            cd.joinpath("endpoints.txt").write_text(
                "https://www.example.com/js/app.js\n"
                "https://www.example.com/config.php\n"
                "https://www.example.com/uploads/\n"
                "https://evil-oos.example/secret.php\n")
            # build() returns the contract shape...
            res = bc.build(eng)
            self.assertEqual(set(res) >= {"candidates", "surface_items", "count"}, True)
            self.assertEqual(res["count"], len(res["candidates"]))
            vals = {c["value"] for c in res["candidates"]}
            self.assertIn("/js/app.js.bak", vals)
            self.assertIn("/config.php.txt", vals)
            self.assertIn("/uploads.zip", vals)
            self.assertFalse(any(v.startswith("/secret") for v in vals))  # OOS dropped
            # ...and the CLI entry point writes both artifacts under content-discovery/
            self.assertEqual(self._run_main(eng), 0)
            txt = (cd / "backup_candidates.txt").read_text(encoding="utf-8")
            self.assertIn("/js/app.js.bak", txt)
            self.assertTrue(txt.splitlines()[0].startswith("#"))
            on_disk = json.loads((cd / "backup_candidates.json").read_text(encoding="utf-8"))
            self.assertEqual(on_disk["count"], res["count"])
            for c in on_disk["candidates"]:
                self.assertEqual(set(c) >= {"value", "kind", "source", "rationale"}, True)
            for it in on_disk["surface_items"]:
                self.assertEqual(set(it), {"kind", "value"})


class SelfTest(unittest.TestCase):
    def test_module_selftest_passes(self):
        bc.selftest()  # raises on failure


if __name__ == "__main__":
    unittest.main(verbosity=2)
