#!/usr/bin/env python3
"""P0 docs-consistency tests.

Counts in the Claude Code runtime README are asserted against the actual `.claude/agents` and
`.claude/skills` directories (the same lists validate.py reconciles), and the production provider
tables/docs must not carry the retired DeepSeek model ids. Stdlib only; runnable as
`python test_docs_consistency.py` (the CI convention).
"""
import pathlib
import re
import unittest

HERE = pathlib.Path(__file__).resolve()
REPO = HERE.parents[2]


class TestClaudeReadmeCounts(unittest.TestCase):
    def test_reviewer_and_skill_binding_counts_match_filesystem(self):
        text = (REPO / ".claude" / "README.md").read_text(encoding="utf-8")
        agents = sorted((REPO / ".claude" / "agents").glob("*.md"))
        skills = [p for p in (REPO / ".claude" / "skills").iterdir() if p.is_dir()]
        verify_files = [p for p in agents if p.name.endswith("-verify.md")]
        skill_src = [p for p in (REPO / "skills").iterdir()
                     if p.is_dir() and not p.name.startswith("_")]

        m = re.search(r"\*\*(\d+)\*\* in total: (\d+) per-class", text)
        self.assertIsNotNone(m, "README must state the reviewer subagent count as '**N** in total: M per-class'")
        self.assertEqual(int(m.group(1)), len(agents))
        self.assertEqual(int(m.group(2)), len(verify_files) - 1)  # minus cross-cutting adversarial-verify

        m2 = re.search(r"\*\*(\d+)\*\* in total: the `redstrike` orchestrator \+ (\d+)", text)
        self.assertIsNotNone(m2, "README must state the skill binding count as '**N** in total: the "
                                 "`redstrike` orchestrator + M'")
        self.assertEqual(int(m2.group(1)), len(skills))
        self.assertEqual(int(m2.group(2)), len(skill_src))
        self.assertEqual(len(skills), len(skill_src) + 1)
        self.assertNotRegex(text, r"\*\*(80|105)\*\* in total", "stale README counts remain")


class TestDeepSeekModelIds(unittest.TestCase):
    """The provider tables + provider docs use the live DeepSeek V4 ids (as of 2026-12-20)."""

    FILES = (
        "cli/redstrike_cli/providers.py",
        "scripts/console_control.py",
        "cli/ENGINES.md",
    )

    def test_no_retired_deepseek_ids_in_production_sources(self):
        for rel in self.FILES:
            text = (REPO / rel).read_text(encoding="utf-8")
            for stale in ("deepseek-chat", "deepseek-reasoner"):
                self.assertNotIn(stale, text, f"{rel} still references retired id {stale}")

    def test_live_ids_present_in_provider_table_and_docs(self):
        prov = (REPO / "cli/redstrike_cli/providers.py").read_text(encoding="utf-8")
        cc = (REPO / "scripts/console_control.py").read_text(encoding="utf-8")
        doc = (REPO / "cli/ENGINES.md").read_text(encoding="utf-8")
        for needle in ("deepseek-flash", "deepseek-v4-pro", "deepseek/deepseek-v4.1-flash"):
            self.assertIn(needle, prov, needle)
            self.assertIn(needle, cc, needle)
        self.assertIn("deepseek-flash", doc)
        self.assertIn("deepseek-v4-pro", doc)


if __name__ == "__main__":
    unittest.main()
