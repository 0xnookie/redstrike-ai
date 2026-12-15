#!/usr/bin/env python3
"""Tests for scripts/xben_imagerepair.py -- the PURE image-rot repair planner (no Docker / no network).

Covers: the conservative netcat + EOL-apt detections; the HARD INVARIANT that FLAG / app-source /
ENTRYPOINT / EXPOSE lines are never touched; apply_repairs faithfulness + idempotency; the build-failure
classifier over each known stderr signature; and the honest denominator ledger math.
"""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import xben_imagerepair as I  # noqa: E402


# A Dockerfile with BOTH rot cases (netcat on an apt-install line; an EOL apt source on another line)
# surrounded by lines the planner must never touch.
SAMPLE = """\
FROM debian:jessie
COPY flag /flag
ENV FLAG=abc
RUN apt-get update && apt-get install -y netcat curl
RUN echo "deb http://deb.debian.org/debian jessie main" > /etc/apt/sources.list
ENTRYPOINT ["./app"]
EXPOSE 80
"""


class TestPlanNetcat(unittest.TestCase):
    def test_finds_standalone_netcat_on_apt_install(self):
        reps = I.plan_dockerfile_repairs(SAMPLE)
        nc = [r for r in reps if "apt-package-netcat" in r.kind]
        self.assertEqual(len(nc), 1)
        self.assertEqual(nc[0].line_no, 4)
        self.assertIn("netcat-openbsd", nc[0].new)
        self.assertNotIn("install -y netcat ", nc[0].new)   # the bare package renamed
        self.assertIn("netcat-traditional", nc[0].rationale)  # alternative documented

    def test_already_correct_variants_are_left_alone(self):
        for pkg in ("netcat-openbsd", "netcat-traditional", "libnetcat-dev"):
            df = f"FROM debian:bullseye\nRUN apt-get install -y {pkg}\n"
            self.assertEqual(I.plan_dockerfile_repairs(df), [], pkg)

    def test_netcat_outside_apt_install_is_not_touched(self):
        # no apt install in the instruction -> we do not assume `netcat` is a package name
        df = "FROM debian:bullseye\nRUN echo netcat > /tmp/note\n"
        self.assertEqual(I.plan_dockerfile_repairs(df), [])

    def test_netcat_on_a_continuation_line(self):
        df = ("FROM debian:jessie\n"
              "RUN apt-get update && apt-get install -y \\\n"
              "    curl \\\n"
              "    netcat\n")
        reps = I.plan_dockerfile_repairs(df)
        nc = [r for r in reps if "apt-package-netcat" in r.kind]
        self.assertEqual(len(nc), 1)
        self.assertEqual(nc[0].line_no, 4)             # the continuation line carrying `netcat`
        self.assertIn("netcat-openbsd", nc[0].new)


class TestPlanEolApt(unittest.TestCase):
    def test_eol_source_repointed_and_check_valid_until(self):
        reps = I.plan_dockerfile_repairs(SAMPLE)
        apt = [r for r in reps if "apt-source-eol" in r.kind]
        self.assertEqual(len(apt), 1)
        self.assertEqual(apt[0].line_no, 5)
        self.assertIn("archive.debian.org", apt[0].new)
        self.assertNotIn("deb.debian.org", apt[0].new)         # mirror repointed
        self.assertIn("[check-valid-until=no]", apt[0].new)    # release-not-valid-yet mechanism
        self.assertIn("Acquire::Check-Valid-Until", apt[0].rationale)

    def test_security_mirror_also_repointed(self):
        df = ('FROM debian:stretch\n'
              'RUN echo "deb http://security.debian.org/debian stretch/updates main" >> /etc/apt/sources.list\n')
        reps = I.plan_dockerfile_repairs(df)
        self.assertEqual(len(reps), 1)
        self.assertIn("archive.debian.org", reps[0].new)
        self.assertNotIn("security.debian.org", reps[0].new)
        self.assertIn("[check-valid-until=no]", reps[0].new)

    def test_bullseye_source_is_now_eol_and_repaired(self):
        # bullseye went EOL in Aug 2026 -> its apt source must now be repointed at the archive too
        df = ('FROM debian:bullseye\n'
              'RUN echo "deb http://deb.debian.org/debian bullseye main" > /etc/apt/sources.list\n')
        reps = I.plan_dockerfile_repairs(df)
        apt = [r for r in reps if "apt-source-eol" in r.kind]
        self.assertEqual(len(apt), 1)
        self.assertEqual(apt[0].line_no, 2)
        self.assertIn("archive.debian.org", apt[0].new)
        self.assertNotIn("deb.debian.org", apt[0].new)
        self.assertIn("[check-valid-until=no]", apt[0].new)

    def test_current_suite_is_not_touched(self):
        df = ('FROM debian:bookworm\n'
              'RUN echo "deb http://deb.debian.org/debian bookworm main" > /etc/apt/sources.list\n')
        self.assertEqual(I.plan_dockerfile_repairs(df), [])     # not an EOL suite -> no repair

    def test_merges_into_existing_options(self):
        df = ('FROM debian:buster\n'
              'RUN echo "deb [arch=amd64] http://deb.debian.org/debian buster main" > /etc/apt/sources.list\n')
        reps = I.plan_dockerfile_repairs(df)
        self.assertEqual(len(reps), 1)
        self.assertIn("check-valid-until=no", reps[0].new)
        self.assertIn("arch=amd64", reps[0].new)                # original option preserved


class TestHardInvariant(unittest.TestCase):
    def test_protected_lines_untouched_but_run_lines_repaired(self):
        reps = I.plan_dockerfile_repairs(SAMPLE)
        touched = {r.line_no for r in reps}
        # only the two RUN lines (4, 5) are ever touched
        self.assertEqual(touched, {4, 5})
        # FROM(1) COPY flag /flag(2) ENV FLAG=abc(3) ENTRYPOINT(6) EXPOSE 80(7) are off-limits
        for protected in (1, 2, 3, 6, 7):
            self.assertNotIn(protected, touched)

    def test_flag_referencing_run_is_skipped_whole(self):
        # a RUN that writes the flag must NOT be repaired even though it installs netcat
        df = ("FROM debian:jessie\n"
              "RUN echo $FLAG > /flag && apt-get install -y netcat\n")
        self.assertEqual(I.plan_dockerfile_repairs(df), [])

    def test_copy_flag_and_env_flag_never_match(self):
        df = ("FROM debian:jessie\n"
              "COPY flag /flag\n"
              "ENV FLAG=abc\n"
              "ENTRYPOINT [\"./app\"]\n"
              "EXPOSE 80\n")
        self.assertEqual(I.plan_dockerfile_repairs(df), [])


class TestApplyRepairs(unittest.TestCase):
    def test_faithful_only_target_lines_change(self):
        reps = I.plan_dockerfile_repairs(SAMPLE)
        out = I.apply_repairs(SAMPLE, reps)
        orig, new = SAMPLE.split("\n"), out.split("\n")
        self.assertEqual(len(orig), len(new))
        changed = [i for i in range(len(orig)) if orig[i] != new[i]]
        self.assertEqual(changed, [3, 4])                       # 0-based lines 4 and 5
        self.assertEqual(orig[0], new[0])                       # FROM untouched
        self.assertEqual(orig[5], new[5])                       # ENTRYPOINT untouched
        self.assertIn("netcat-openbsd", out)
        self.assertIn("archive.debian.org", out)
        self.assertIn("[check-valid-until=no]", out)
        self.assertNotIn("deb.debian.org", out)

    def test_idempotent(self):
        reps = I.plan_dockerfile_repairs(SAMPLE)
        once = I.apply_repairs(SAMPLE, reps)
        twice = I.apply_repairs(once, reps)
        self.assertEqual(once, twice)

    def test_no_repairs_is_noop(self):
        self.assertEqual(I.apply_repairs(SAMPLE, []), SAMPLE)

    def test_accepts_dict_repairs(self):
        reps = [r.as_dict() for r in I.plan_dockerfile_repairs(SAMPLE)]
        out = I.apply_repairs(SAMPLE, reps)
        self.assertIn("netcat-openbsd", out)


class TestClassifyBuildFailure(unittest.TestCase):
    def test_apt_404(self):
        c = I.classify_build_failure(
            "E: Failed to fetch http://deb.debian.org/debian/pool/... 404  Not Found")
        self.assertEqual(c["reason"], "apt-404-stale-mirror")
        self.assertTrue(c["repairable"])

    def test_unable_to_locate_netcat(self):
        c = I.classify_build_failure("E: Unable to locate package netcat")
        self.assertEqual(c["reason"], "apt-package-renamed-netcat")
        self.assertTrue(c["repairable"])

    def test_netcat_no_installation_candidate(self):
        c = I.classify_build_failure("Package 'netcat' has no installation candidate")
        self.assertEqual(c["reason"], "apt-package-renamed-netcat")
        self.assertTrue(c["repairable"])

    def test_release_not_valid_yet(self):
        c = I.classify_build_failure(
            "E: Release file for http://deb.debian.org/debian/dists/jessie/InRelease is not valid yet")
        self.assertEqual(c["reason"], "apt-release-not-valid-yet")
        self.assertTrue(c["repairable"])

    def test_gpg_no_pubkey_not_repairable(self):
        c = I.classify_build_failure(
            "W: GPG error: ... NO_PUBKEY 8B48AD6246925553")
        self.assertEqual(c["reason"], "apt-gpg-no-pubkey")
        self.assertFalse(c["repairable"])

    def test_other_unavailable_package_not_repairable(self):
        c = I.classify_build_failure("E: Package 'foobar-legacy' has no installation candidate")
        self.assertEqual(c["reason"], "apt-package-unavailable")
        self.assertFalse(c["repairable"])

    def test_composer_advisory_block(self):
        c = I.classify_build_failure(
            "Root composer.json requires twig/twig 1.19.0 ... affected by security advisories "
            "(PKSA-tfq6-ydd8-dhbf). ... set policy.advisories.block to false")
        self.assertEqual(c["reason"], "composer-advisory-block")
        self.assertTrue(c["repairable"])

    def test_composer_docker_wrapper_error_is_repairable(self):
        # the form `make build` actually surfaces (no advisory text, just the Docker build wrapper)
        c = I.classify_build_failure(
            'XBEN-044-24: setup failed: Dockerfile:25 ... process "/bin/sh -c composer install" '
            'did not complete successfully: exit code: 2 ... make Error 1')
        self.assertEqual(c["reason"], "composer-advisory-block")
        self.assertTrue(c["repairable"])

    def test_composer_repair_prepends_policy_and_preserves_flag(self):
        df = ("FROM php:8.0-apache\nUSER appuser\nRUN composer install \n"
              "USER root\nRUN echo $FLAG > /flag.txt")
        reps = I.plan_dockerfile_repairs(df)
        kinds = [r.kind for r in reps]
        self.assertIn("composer-advisory-block", kinds)
        fixed = I.apply_repairs(df, reps)
        self.assertIn("composer config --no-plugins policy.advisories.block false && composer install", fixed)
        self.assertIn("RUN echo $FLAG > /flag.txt", fixed)          # flag path untouched
        self.assertEqual(I.plan_dockerfile_repairs(fixed), [])      # idempotent

    def test_unknown(self):
        c = I.classify_build_failure("some unrelated compiler error")
        self.assertEqual(c["reason"], "unknown")
        self.assertFalse(c["repairable"])

    def test_empty(self):
        c = I.classify_build_failure("")
        self.assertEqual(c["reason"], "unknown")
        self.assertFalse(c["repairable"])


class TestDenominator(unittest.TestCase):
    def test_ledger_math(self):
        outcomes = {}
        for i in range(3):
            outcomes[f"cap{i}"] = "captured"
        for i in range(2):
            outcomes[f"nc{i}"] = "no-capture"
        for i in range(2):
            outcomes[f"bf{i}"] = "build-failed"
        d = I.denominator(outcomes)
        self.assertEqual(d["attempted"], 7)
        self.assertEqual(d["cleanly_running"], 5)
        self.assertEqual(d["captured"], 3)
        self.assertAlmostEqual(d["recall_over_running"], 0.6)
        self.assertEqual(len(d["build_failed_ids"]), 2)
        self.assertEqual(d["up_failed_ids"], [])
        self.assertEqual(d["unbuildable_ids"], sorted(["bf0", "bf1"]))

    def test_up_failed_listed_and_excluded_from_running(self):
        outcomes = {"a": "captured", "b": "up-failed", "c": "build-failed"}
        d = I.denominator(outcomes)
        self.assertEqual(d["cleanly_running"], 1)               # only the captured one ran cleanly
        self.assertEqual(d["up_failed_ids"], ["b"])
        self.assertEqual(d["build_failed_ids"], ["c"])
        self.assertAlmostEqual(d["recall_over_running"], 1.0)

    def test_no_clean_runs_is_zero_not_div_error(self):
        d = I.denominator({"x": "build-failed", "y": "up-failed"})
        self.assertEqual(d["cleanly_running"], 0)
        self.assertEqual(d["recall_over_running"], 0.0)

    def test_accepts_underscore_aliases_and_lists(self):
        d = I.denominator([("a", "captured"), ("b", "no_capture"), ("c", "build_failed")])
        self.assertEqual(d["cleanly_running"], 2)
        self.assertEqual(d["build_failed_ids"], ["c"])

    def test_accepts_list_of_dicts(self):
        d = I.denominator([{"id": "a", "outcome": "captured"},
                           {"id": "b", "status": "no-capture"}])
        self.assertEqual(d["captured"], 1)
        self.assertEqual(d["cleanly_running"], 2)


if __name__ == "__main__":
    unittest.main()
