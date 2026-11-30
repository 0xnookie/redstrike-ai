# Edge Appliance Agent — completion ledger
# `- [ ]` = NOT done, MUST be re-run · `- [x]` = done.

## Fingerprint
- [ ] Appliance product confirmed + version/build pinned from ≥2 independent signals (portal version string · product path+response · banner/cookie · favicon/asset hash · TLS cert CN/SAN · SDK/VAMI) — a single-signal guess is `tentative`, not a finding
- [ ] Upstream inputs consumed (host-discovery banners/ports/TLS/product+version; js-analysis portal fingerprints)
- [ ] framework.json written (product, version/build, signals[], confidence)

## Surface
- [ ] Appliance surface enumerated (login portal · management UI/API · product SDK · known product paths `/dana-na/` `/remote/login` `/vpn/` `/global-protect/` `/ui` `/sdk`)
- [ ] Exposed-management / version-leak misconfigs noted (de-dupe → exposed-surface / secrets)
- [ ] surface.json written

## Map
- [ ] Version/build → version-APPLICABLE **pre-auth** CVEs (exact affected range; patched-build check; mismatches dropped)
- [ ] Mass-exploited headline CVEs assessed against the pinned build (vCenter / Ivanti / Citrix / FortiOS / PAN-OS as applicable)
- [ ] Reachability assessed (is the vulnerable component/path actually exposed + the feature reachable?)
- [ ] Generic non-appliance component CVEs left to cve-intelligence (de-dupe)
- [ ] Exploit availability noted (exploit-db / KEV / PoC ref)
- [ ] cve_map.json written

## Confirm
- [ ] Benign confirmation per candidate (≥2 version signals + a safe behaviour/header differential) — NO exploit primitive fired, NO DoS trigger
- [ ] Counterevidence applied (`_contract/counterevidence.md`): opposing case argued (patched build? path not reachable?); each candidate closed confirmed/ruled-out/open-proof-gap

## Emit
- [ ] findings.json (reachable version-matched pre-auth CVE exposure + appliance misconfigs; schema-valid; CVSS via `scripts/cvss.py` tempered by reachability/patch-state; potential_severity when version-only)
- [ ] report.md

## Gates
- [ ] /REVIEW SKILL (mechanical) passes
- [ ] /VERIFY (semantic) — every finding accepted or rejected with reason
