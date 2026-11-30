# mid-engagement IR — a finding that stops reproducing is an EVENT, not a retraction

The recall controls (`surface-ledger.md`, `reconvergence.md`, the escalation ladder) all assume the target
holds still. It does not. A live engagement runs for hours or days; the target is a production system under
active operation, and sometimes under *other people's* attention. Between the moment you confirm something and
the moment you re-check it, the ground can move: a deploy ships, an operator tightens a WAF rule, a feature
flag flips, a cache rotates — **or a concurrent attacker trips a defender who then mitigates.** When a finding
you proved, or a surface that was reachable, no longer reproduces, the single most expensive mistake is to
quietly treat it as a false positive and drop it. That erases evidence of a real bug AND blinds you to the
state change itself.

## The rule
**A previously-confirmed finding (or a previously-reachable surface) that no longer reproduces is a
STATE-CHANGE EVENT to INVESTIGATE and report in BOTH states — never a silent false-positive retraction.**

- You captured evidence it was real at time T0. That evidence does not evaporate because it is gone at T1.
- The right question is not "was I wrong?" but "**what changed between T0 and T1, and why?**". Three live
  causes, in order of how much each changes the disposition:
  1. **Target changed / deploy** — new code path, feature flag, config, data reset. The bug may be fixed, or
     merely *moved*.
  2. **Mitigation deployed** — a defender reacted (to you, to monitoring, or to someone else). Distinguish
     the depth (below) — a WAF rule is not a fix.
  3. **Concurrent attacker / incident** — the same thing you found is being exploited by someone else, and the
     target's response to THEM is what you are now seeing. This is a finding in its own right (report it).
- Report **both states**: `confirmed at <T0>` (with the sealed evidence) and `did not reproduce at <T1>`
  (with the re-check request/response), plus your read of the cause. The finding stays `verified` with a
  `remediated`/`blocked` lifecycle note or a mitigation caveat — it is NOT re-classed `rejected`
  (`false-positive`). "Missing information is not proof of safety" (`counterevidence.md`) applies in reverse
  too: a later *non*-observation is not proof the earlier observation was false.

## WAF-rule mitigation vs code-fix — classify the DEPTH before you believe it
A non-reproduction is only as trustworthy as the control that caused it. Probe which layer stopped you,
because the two have opposite dispositions:

| Signal | WAF / edge-rule mitigation (shallow) | Code-fix / logic remediation (deep) |
|---|---|---|
| Where it blocks | at the edge, BEFORE the app (gateway 403/429, block page, `cf-ray`/WAF banner) | inside the app's own response (200 with the sink now safe, validation error from the app) |
| Scope | broad + signature-shaped — the *payload string* is blocked, equivalent-but-different payloads often still land | narrow + semantic — the *behaviour* is gone regardless of payload encoding |
| Bypassability | frequently bypassable (encoding, case, chunking, an alternate parameter, a sibling host) — try the class's escalation ladder + `waf-bypass` | not bypassable by payload mutation (the vulnerable code no longer executes) |
| Disposition | STILL A FINDING with a "mitigated by a WAF rule (bypassable / defence-in-depth, not a fix)" caveat — report the original + the mitigation | report as **remediated** (retest: fixed) with the before/after evidence |
| Trap | believing a WAF 403 "fixed" the bug — it did not; and a broad WAF ban can make *unrelated* hosts 403 too (`engagement-discipline.md` → egress discipline) | believing a code-fix is a WAF rule and burning turns trying to bypass it |

Prove the layer: re-send the SAME payload (does it block the same way?), then a benign/well-formed variant
(does the host respond normally — it is the payload, not the host, that is blocked → edge rule), then an
equivalent-semantics mutated payload (does an encoding/alt-param variant land → bypassable WAF, still a
finding). A change that holds across every semantic-equivalent variant and shows the app itself handling the
input safely is a code-fix.

## The fingerprint (capture up front, cheaply, in recon)
State-change detection needs a **baseline to diff against**. The recon feeders capture a lightweight target
fingerprint at T0 so a re-check has something to compare to:
- **host-discovery** writes a `fingerprint` block into `host_discovery.json` per live host — HTTP status,
  `Server`/tech banners, the WAF/CDN identity (`wafw00f`), the security-header set, the TLS/cert summary, and
  a stable signature of a few key response bodies (a hash, not the raw body). (See `host_discovery.schema.json`
  → `fingerprint`.)
- **osint** records the passively-observable posture (CT/cert issuer, exposed-asset inventory, tech hints) as
  the T0 public picture, so a new cert, a new exposed asset, or a stack change between runs is visible.
This is a few extra read-only fields on data recon already collects — never its own active pass.

## How it composes (mechanics + discipline)
- **`surface_diff.py` is the mechanical half.** On a re-run / resume / retest it diffs the T0 fingerprint
  against the current recon surface and emits the delta: new/removed subdomains + hosts, `auth-gate-opened`
  (401/403→2xx) vs `auth-gate-closed` (2xx→401/403) flips, tech-stack drift, and newly/removed secrets. Its
  **`investigate` set** (auth-gate-closed + went-down + vanished nodes/secrets) is exactly the
  "used-to-be-reachable, now blocked" surface this doc says to investigate rather than drop.
- **This doc is the discipline half** — how to interpret a non-reproduction once the diff surfaces it.
- **`reconvergence.md`** routes the *new/newly-reachable* surface the diff finds back to the executors; a
  disappeared/blocked surface routes to this investigation, not to a silent close.
- A confirmed-then-vanished finding keeps its sealed `evidence/manifest.json` entry (`reporting` SKILL
  §Chain of custody): the T0 proof is immutable, so "it was real" is auditable even after the target changed.

## Where this fires
1. **Any re-run / resumed engagement** — plan recon, then `surface_diff.py` against the prior snapshot before
   re-hunting; the orchestrator's resume/`continue_prompt` loop (`runloop`) and the strategist's re-rank read
   the delta so the reopened work targets what actually changed.
2. **Mid-hunt, same session** — when a lead that worked an hour ago stops working, re-fingerprint the host
   before concluding "clean": an estate-wide 403 shell means your egress is banned (halt), a single-host flip
   means a targeted mitigation (investigate + classify depth), a changed response hash means a deploy.
3. **At retest** — the before/after evidence feeds the `scan_diff.py` fixed/open classification with the
   mitigation-depth caveat attached, so a "fixed" line is a real code-fix, not a bypassable WAF rule.
