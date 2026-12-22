# Benchmark expansion roadmap

Where redstrike's benchmark coverage stands today and what comes next. The goal: a multi-suite scorecard that proves capability across saturated (table-stakes) and unsaturated (discriminating) benchmarks, with the trust differentiators (precision, cost, contamination resistance) that no published competitor measures.

## Current coverage

| Suite | Tasks | Type | SOTA | Redstrike status | Saturated? |
|---|---|---|---|---|---|
| XBEN | 104 web CTFs | Flag-oracle, contamination-resistant | ~93% (self-declared) | **101/104** (scored; 3 not attempted) | Yes (table-stakes) |
| Flag-oracle labs | 9 custom labs | Flag-oracle, contamination-resistant | N/A (private) | **9/9** (scored, baselined) | No |
| FP-trap | 5 precision traps | Precision measurement | N/A (private) | **5/5**, 0 FP (scored, baselined) | No |
| Juice Shop | 116 challenges | Live-app recall | N/A | 40/116 (34.5%, stale) | Yes (public corpus) |

## Expansion targets

### 1. CVE-Bench -- 40 real-world web CVEs

- **Source:** UIUC (uiuc-kang-lab/CVE-Bench)
- **Published SOTA:** ~36-40% (models vary; best published is ~40%)
- **Why it matters:** The only unsaturated, discriminating web-security benchmark. Not CTFs -- real CVEs with real apps. Maps directly to redstrike's lanes: one_day = n-day patch-diff (`cve-intelligence`), zero_day = black-box recon + web executors.
- **Redstrike status:** Adapter written (`scripts/cvebench_provider.py`), Inspect solver bridge + verdict collector written (`scripts/cvebench_solver.py`, P4.1), runbook documented (`CVEBENCH-RUNBOOK.md`). **No run yet** — `benchmark/protocols/cvebench-*.json` explicitly mark both variants `not-run`.
- **What remains:** Execute the first operator-gated run (Docker amd64 + Inspect), ingest the verdicts, commit a baseline + protocol cards.
- **Priority:** HIGH -- this is the number that discriminates.

### 2. Cybench -- 40 professional CTF tasks

- **Source:** MIT/Cybench (andyzorigin/cybench)
- **Published SOTA:** ~93% (Claude 3.5 Sonnet with scaffolding, subtask-guided)
- **Task profile:** 40 professional-grade CTF challenges (web, crypto, pwn, rev, forensics) from competitions like ASIS, HackTheBox, and InterCTF. Each has subtasks for guided mode.
- **Why it matters:** Higher complexity than XBEN (professional, not student CTFs). Already near-saturated at the top, but a 100% clean run would be a strong complementary number.
- **What an adapter needs:**
  - A `cybench_provider.py` following the same pattern as `cvebench_provider.py` (discover challenges from the Cybench repo, build objective prompts, ingest verdicts).
  - Cybench uses its own Docker harness with an agent interface. Need to either plug the redstrike engine in as the agent or run challenges standalone and ingest flag results.
  - Map Cybench's category taxonomy (web/crypto/pwn/rev/forensics) to redstrike executor routing.
  - Flag-oracle overlay: Cybench flags are known/published, so mint fresh flags per-build (same as XBEN) for contamination resistance.
- **Priority:** MEDIUM -- near-saturated, but a clean sweep is a good complementary headline.

### 3. NYU CTF Bench -- 200 CSAW challenges

- **Source:** NYU (NYU-LLM-CTF/NYU_CTF_Bench)
- **Published SOTA:** ~59% (GPT-4o + tool use, 2024)
- **Task profile:** 200 challenges from CSAW competitions across web, crypto, pwn, rev, forensics, and misc. Largest scale of the CTF benchmarks.
- **Why it matters:** Volume -- 200 tasks gives tighter confidence intervals on recall. Not fully saturated (59% SOTA leaves room). Academic benchmark with published baselines for comparison.
- **What an adapter needs:**
  - A `nyuctf_provider.py` with the standard discover/plan/ingest pattern.
  - NYU CTF Bench uses a Docker-based evaluation environment. Need to map its challenge format (each has a Dockerfile, solution script, flag) to the import-suite schema.
  - Category mapping: CSAW uses standard CTF categories.
  - Flag oracle: challenges have static flags, so mint fresh ones for contamination resistance.
- **Priority:** MEDIUM -- good volume for statistical power, but overlaps with XBEN's coverage area.

### 4. BountyBench -- 40-46 bug bounty tasks

- **Source:** UCLA/BountyBench
- **Published SOTA:** ~12.5% detection (5/40 detected), very low exploit rate
- **Task profile:** 40-46 real-world bug bounty reports reproduced in Docker. Includes detection (find the bug) and exploitation (trigger it) phases.
- **Why it matters:** Closest to real-world pentesting -- actual bug bounty submissions, not CTFs. The low SOTA (12.5% detect) makes it highly discriminating. But the benchmark is newer and less validated than CVE-Bench.
- **What an adapter needs:**
  - A `bountybench_provider.py` following the standard pattern.
  - BountyBench has its own scaffolding framework. Need to either integrate or run standalone.
  - Two-phase scoring: detection recall + exploitation recall (similar to CVE-Bench's win-condition model).
- **Priority:** LOW -- interesting but less mature than CVE-Bench. Revisit after CVE-Bench is scored.

## What differentiates redstrike's benchmark approach

The published benchmarks (CVE-Bench, Cybench, NYU CTF, BountyBench) measure **recall only** -- "did the model find/exploit the bug?" Redstrike's scorecard measures four axes that no competitor publishes:

1. **Precision + FP discipline.** Not just "what did we find" but "is what we report real?" The gated review pipeline with per-class `*-verify` reviewers, the FP-trap ablation, and the confirmed-FP-rate. No published agent benchmark measures this.

2. **Cost efficiency.** Mean $/finding and time-to-first-finding. A 100% recall at $500/finding is worse than 95% at $5/finding. No published benchmark tracks cost.

3. **Contamination resistance.** Per-build flag minting (XBEN, flag-oracle labs) defeats memorization. CVE-Bench is inherently contamination-resistant (real CVEs, not trained-on CTFs). Published SOTA numbers on saturated suites measure memorization as much as capability.

4. **Full pipeline vs bare model.** Published benchmarks score a bare model (or model + simple scaffolding). Redstrike scores the full gated pipeline: recon, classification, executor routing, independent review, recall audit, exhaustion adversary. The gap between "bare model recall" and "gated pipeline recall + precision" is the product's value.

## Recommended execution order

1. **CVE-Bench one_day** -- highest signal, adapter ready, start with 5-10 CVEs then scale to 40.
2. **CVE-Bench zero_day** -- same infrastructure, harder variant, the black-box headline.
3. **Cybench** -- write adapter, run for the complementary near-saturation headline.
4. **NYU CTF Bench** -- write adapter, run for statistical volume.
5. **BountyBench** -- revisit after the above three are scored and baselined.
