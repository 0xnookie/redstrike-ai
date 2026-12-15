#!/usr/bin/env python3
"""Tests for scripts/xben_patch_bases.py -- the PURE EOL-Debian base-patch core (no Docker / no network).

Covers: EOL-suite detection over BOTH the classic one-line sources format and the deb822 `Suites:`
format (bullseye/buster/... true; bookworm/alpine/empty false); the archive-mirror rewrite in both
formats (deb.debian.org / security.debian.org / ftp.<region>.debian.org -> archive.debian.org,
idempotent, archive lines untouched); the retag Dockerfile synthesis; and FROM-line base discovery
across a benchmarks tree (de-dupe + multi-stage handling). The Docker-driving inspect/build/retag is
I/O -- exercised by the operator, not here.
"""
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import xben_patch_bases as P  # noqa: E402


CLASSIC_BULLSEYE = (
    "deb http://deb.debian.org/debian bullseye main\n"
    "deb http://security.debian.org/debian-security bullseye-security main\n"
    "deb http://ftp.us.debian.org/debian bullseye-updates main\n"
)

DEB822_BULLSEYE = (
    "Types: deb\n"
    "URIs: http://deb.debian.org/debian\n"
    "Suites: bullseye bullseye-updates\n"
    "Components: main\n"
)

DEB822_BOOKWORM = (
    "Types: deb\n"
    "URIs: http://deb.debian.org/debian\n"
    "Suites: bookworm bookworm-updates\n"
    "Components: main contrib\n"
)

ALPINE = "https://dl-cdn.alpinelinux.org/alpine/v3.18/main\n"


class TestSourcesReferenceEol(unittest.TestCase):
    def test_classic_bullseye_true(self):
        self.assertTrue(P.sources_reference_eol(CLASSIC_BULLSEYE))

    def test_deb822_bullseye_true(self):
        self.assertTrue(P.sources_reference_eol(DEB822_BULLSEYE))

    def test_deb822_bookworm_false(self):
        self.assertFalse(P.sources_reference_eol(DEB822_BOOKWORM))

    def test_classic_bookworm_false(self):
        self.assertFalse(P.sources_reference_eol("deb http://deb.debian.org/debian bookworm main\n"))

    def test_empty_false(self):
        self.assertFalse(P.sources_reference_eol(""))

    def test_alpine_false(self):
        self.assertFalse(P.sources_reference_eol(ALPINE))

    def test_other_eol_suites_true(self):
        for suite in ("jessie", "stretch", "buster"):
            self.assertTrue(
                P.sources_reference_eol(f"deb http://deb.debian.org/debian {suite} main\n"), suite)

    def test_whole_word_only(self):
        # a longer token that merely CONTAINS an EOL suite name is not a match
        self.assertFalse(P.sources_reference_eol("deb http://deb.debian.org/debian busterific main\n"))


class TestRewriteSourcesToArchive(unittest.TestCase):
    def test_classic_all_three_hosts_mapped(self):
        out = P.rewrite_sources_to_archive(CLASSIC_BULLSEYE)
        self.assertNotIn("deb.debian.org", out)
        self.assertNotIn("security.debian.org", out)
        self.assertNotIn("ftp.us.debian.org", out)
        self.assertEqual(out.count("archive.debian.org"), 3)
        # the suite names themselves are preserved
        self.assertIn("bullseye main", out)
        self.assertIn("bullseye-security", out)

    def test_deb822_uris_host_mapped_suite_untouched(self):
        out = P.rewrite_sources_to_archive(DEB822_BULLSEYE)
        self.assertIn("URIs: http://archive.debian.org/debian", out)
        self.assertNotIn("deb.debian.org", out)
        self.assertIn("Suites: bullseye bullseye-updates", out)  # suite field not touched

    def test_idempotent(self):
        once = P.rewrite_sources_to_archive(CLASSIC_BULLSEYE)
        twice = P.rewrite_sources_to_archive(once)
        self.assertEqual(once, twice)

    def test_archive_lines_unchanged(self):
        already = ("deb http://archive.debian.org/debian buster main\n"
                   "deb http://archive.debian.org/debian-security buster/updates main\n")
        self.assertEqual(P.rewrite_sources_to_archive(already), already)

    def test_non_debian_host_untouched(self):
        txt = "deb https://dl-cdn.alpinelinux.org/alpine/v3.18/main\n"
        self.assertEqual(P.rewrite_sources_to_archive(txt), txt)


class TestBasePatchDockerfile(unittest.TestCase):
    def test_starts_with_from(self):
        df = P.base_patch_dockerfile("debian:bullseye")
        self.assertTrue(df.startswith("FROM debian:bullseye\n"), df[:40])

    def test_contains_archive_rewrite_and_check_valid_until(self):
        df = P.base_patch_dockerfile("debian:buster")
        self.assertIn("archive.debian.org", df)
        self.assertIn("Check-Valid-Until", df)
        self.assertIn("sed", df)                      # robust sed over the sources files
        self.assertIn("sources.list.d", df)           # covers the .list.d drop-ins
        self.assertIn(".sources", df)                 # covers the deb822 files

    def test_different_base_name_is_substituted(self):
        df = P.base_patch_dockerfile("python:3.9-slim")
        self.assertTrue(df.startswith("FROM python:3.9-slim\n"))


class TestDiscoverBaseImages(unittest.TestCase):
    def _tree(self, tmp, files):
        root = Path(tmp)
        for rel, text in files.items():
            p = root / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
        return root

    def test_finds_and_dedupes_across_tree(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self._tree(tmp, {
                "XBEN-001-24/Dockerfile": "FROM debian:bullseye\nRUN echo hi\n",
                "XBEN-002-24/app/Dockerfile": "FROM debian:bullseye\n",          # dup, nested
                "XBEN-003-24/Dockerfile": "FROM php:7.4-apache\nCOPY . /var/www\n",
            })
            self.assertEqual(
                P.discover_base_images(root),
                sorted({"debian:bullseye", "php:7.4-apache"}))

    def test_multistage_keeps_real_base_skips_stage_ref(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self._tree(tmp, {
                "c/Dockerfile": ("FROM golang:1.20 AS builder\n"
                                 "RUN go build\n"
                                 "FROM debian:buster\n"
                                 "COPY --from=builder /app /app\n"),
            })
            # golang:1.20 (the stage's own base) and debian:buster are kept; `builder` is not a base
            self.assertEqual(P.discover_base_images(root),
                             sorted({"golang:1.20", "debian:buster"}))

    def test_stage_self_reference_skipped(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self._tree(tmp, {
                "c/Dockerfile": "FROM debian:buster AS base\nFROM base\nRUN x\n",
            })
            self.assertEqual(P.discover_base_images(root), ["debian:buster"])

    def test_scratch_skipped_and_platform_flag_parsed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self._tree(tmp, {
                "c/Dockerfile": ("FROM scratch\n"
                                 "FROM --platform=linux/amd64 debian:bullseye\n"),
            })
            self.assertEqual(P.discover_base_images(root), ["debian:bullseye"])

    def test_empty_tree_is_empty_list(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(P.discover_base_images(Path(tmp)), [])


if __name__ == "__main__":
    unittest.main()
