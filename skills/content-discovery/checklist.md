# Content Discovery — completion ledger
# `- [ ]` = NOT done, MUST be re-run · `- [x]` = done.

## Crawl
- [ ] Live hosts + osint terms + provided identities ingested
- [ ] Crawled each live host (spider, JS-aware)
- [ ] Authenticated crawl per provided/registered identity (login → spider post-login surface)
- [ ] Authed-vs-unauth diff (role-gated / hidden endpoints surfaced → authed_endpoints.txt)
- [ ] Multi-step workflows mapped as state transitions (checkout/reset/upload/admin → state_flows.md)
- [ ] Historical URLs merged (gau/waymore)

## Wordlist
- [ ] Custom wordlist built (osint terms + crawl paths + js strings + base) → custom_wordlist.txt

## Discover (scope-gated, rate-limited)
- [ ] Directory/file brute-force (custom + standard list)
- [ ] Parameter discovery (crawl + active mining)

## Hidden-path definition-of-done (for each live host)
- [ ] robots.txt / sitemap.xml (+ index recursion) / `.well-known/*` MINED → tokens + candidate routes seeded (not just "exists?")
- [ ] Soft-404 / wildcard calibrated before trusting any 200 (N≥3 random controls · `-ac -acc -ach -mc all` + size/word/line/error-shape filters)
- [ ] Wordlist + extensions biased to the fingerprinted stack (decision table) — no fuzzing every ext on every host
- [ ] Mega-list escalation (Assetnote/commonspeak2) gated to the two-pass (small-wide → large-deep on ALIVE hosts only), rate-capped
- [ ] Backup / source-permutation candidates GENERATED per discovered file AND dir (suffix/archive/dotfile/config families + dated/domain-derived/`<domain>.zip`/`public_html.tar.gz`) → handed to `exposed-surface` (NOT confirmed here by `-mc 200`)
- [ ] `.js.map` / `.css.map` candidates generated (incl. hashed chunks) → served-check here, source RECONSTRUCTION to `js-analysis`
- [ ] Naming-convention sibling extrapolation run on discovered routes/params (`scripts/route_siblings.py`) — candidates fuzzed + confirmed, never assumed

## Emit
- [ ] crawl.txt · endpoints.txt · params.txt
- [ ] content.json (per-route `routes[]`: path + observed status/type/methods/params/note — see SKILL.md shape)
- [ ] summary.md
- [ ] /REVIEW SKILL passes
