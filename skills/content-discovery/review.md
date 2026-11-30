# Content Discovery — completion review (MECHANICAL gate)
# Inherits _contract/review-base.md. Run: python skills/_contract/verify_completion.py --skill skills/content-discovery --out <out_dir>
# Recon feeder → liveness only, no verify.md.

- [ ] A — Crawl
  - [ ] A.1 `crawl.txt` non-zero
- [ ] B — Endpoints
  - [ ] B.1 `endpoints.txt` non-zero
- [ ] C — Params
  - [ ] C.1 `params.txt` non-zero
- [ ] D — Custom wordlist
  - [ ] D.1 `custom_wordlist.txt` non-zero
- [ ] E — Consolidated
  - [ ] E.1 `content.json` valid JSON
- [ ] F — Summary
  - [ ] F.1 `summary.md` non-zero
- [ ] G — Logs
  - [ ] G.1 `logs/` populated
- [ ] H — Recon-depth DECLARATION (discovery-completeness floor) — **per live host**
  - [ ] H.1 `recon_depth.json` declares, for EACH live host in `host-discovery/host_discovery.json`, that
        every discovery RUNG either RAN (with evidence) or recorded an explicit blocker/skip reason:
        `dir_file_bruteforce` · `build_artifact_probe` · `historical_urls` · `param_mining` · `recursive_mount`.
        A crawl-only pass with an absent/shallow declaration is INCOMPLETE recon, **not a mapped host** — the
        engagement completion gate (`verify_completion.py --engagement`) HARD-fails a live host whose rungs
        neither ran nor blocked (symmetric to the white-box app-model gate). This is the forcing function
        that stops a shallow crawl from reading 100% green while most of the surface goes undiscovered.
- [ ] I — /REVIEW SKILL → any unchecked ⇒ re-run

<!--
recon_depth.json shape (per live host, one record each) — a rung is SATISFIED when it RAN with evidence, or
carries an explicit blocker/skip reason (an honest "couldn't, because X"):
{
  "engagement": "<id>",
  "hosts": [
    { "host": "app.example.com",
      "rungs": {
        "dir_file_bruteforce":  { "ran": true,  "evidence": "ffuf custom+raft, 5k reqs, 12 hits" },
        "build_artifact_probe": { "ran": true,  "evidence": "asset-manifest 404, robots 200, sitemap 404, /.well-known 404, source-maps none" },
        "historical_urls":      { "ran": true,  "evidence": "gau 318 urls merged into crawl.txt" },
        "param_mining":         { "ran": true,  "evidence": "arjun on 8 endpoints, 3 new params" },
        "recursive_mount":      { "ran": true,  "evidence": "recursed /app SPA mount + /widget" }
      } },
    { "host": "static.example.com",
      "rungs": {
        "dir_file_bruteforce":  { "blocked": "WAF blocked 100% of brute-force requests (transport)" },
        "build_artifact_probe": { "ran": true, "evidence": "robots 200, no manifests" },
        "historical_urls":      { "ran": true, "evidence": "gau 0 urls" },
        "param_mining":         { "skipped": "static asset host, no params/forms" },
        "recursive_mount":      { "ran": true, "evidence": "no sub-mounts found" }
      } }
  ]
}
-->

<!-- machine-readable manifest for verify_completion.py -->
```json
{
  "manifest_version": 1,
  "skill": "content-discovery",
  "artifacts": [
    { "id": "A.1", "path": "crawl.txt", "type": "text" },
    { "id": "B.1", "path": "endpoints.txt", "type": "text" },
    { "id": "C.1", "path": "params.txt", "type": "text" },
    { "id": "D.1", "path": "custom_wordlist.txt", "type": "text" },
    { "id": "E.1", "path": "content.json", "type": "json" },
    { "id": "F.1", "path": "summary.md", "type": "text" },
    { "id": "G.1", "path": "logs", "type": "dir" },
    { "id": "H.1", "path": "recon_depth.json", "type": "json", "required": false }
  ]
}
```
