# ML/AI Serving-Infra Agent — completion ledger
# `- [ ]` = NOT done, MUST be re-run · `- [x]` = done.

## Fingerprint
- [ ] ML-serving product(s) confirmed + version pinned from ≥2 independent signals (product default port + its API-index/health/version endpoint signature · `Server`/`Set-Cookie`/`X-*` banner · dashboard/SPA asset hash · js-analysis UI fingerprint) — a single-signal guess is `tentative`, not a finding
- [ ] Product classified (Ray `:8265` / MLflow `:5000` / Triton `:8000/:8001/:8002` / TorchServe `:8081` / Jupyter `:8888` / Kubeflow / Gradio / Ollama `:11434` / vLLM `:8000` — or a vector DB / RAG endpoint: Weaviate `:8080`+`:50051` / Qdrant `:6333`+`:6334` / Milvus `:19530`+`:9091` / Chroma `:8000` / pgvector Postgres `:5432` / a RAG `/embed`·`/retrieve`·`/ingest` route; disambiguate `:8000` Chroma vs vLLM by API shape)
- [ ] Upstream inputs consumed (host-discovery ports/services + product+version; js-analysis dashboard/UI fingerprints + API routes; agent-recon agent_context.json when an ML-serving/model-hub API is reachable from an agent tool surface)
- [ ] framework.json written (product(s), version, port, signals[], confidence)

## Surface
- [ ] Serving/compute surface enumerated per product (dashboard · job/task API · model-registry · model-control/management API · notebook/orchestration UI · local-model API) — read-only index/list/health/version/config endpoints ONLY
- [ ] The RCE-reachable control surfaces identified (Ray Jobs API · Triton/TorchServe model-control · Jupyter kernel/terminal · MLflow registry · Ollama/vLLM API) + the model-download/artifact SSRF sinks + the path-traversal file routes
- [ ] surface.json written

## Unauthenticated-exposure posture
- [ ] Per surface: unauthenticated `200` + the surface's own body/API signature recorded (auth gating noted where present — API-key `401`/`403` is NOT an exposure)
- [ ] Unauth job-submit / unauth model-control-load / unauth notebook kernel-terminal flagged as RCE-reachable (reachability proven, NOT exploited); model-download SSRF + path-traversal routes flagged (detonation deferred)

## Map
- [ ] Version → version-APPLICABLE ML-serving CVEs (exact range; patched-release check; mismatches dropped)
- [ ] Headline CVE classes assessed against the pinned version (Ray Jobs-API unauth job-submit / MLflow path-traversal-LFI + model-load deser / Triton model-control + file-write / TorchServe ShellTorch management-SSRF+model-load / Jupyter unauth / Gradio file-route traversal / Ollama Probllama traversal→RCE / vLLM deser-on-load)
- [ ] Reachability assessed (dashboard/API actually answers unauth? version actually in range? auth actually absent?)
- [ ] Generic non-ML-serving library CVEs left to cve-intelligence (de-dupe generic Flask/Tornado/PyTorch/gunicorn)
- [ ] Exploit availability noted (advisory / exploit-db / KEV / PoC ref)
- [ ] cve_map.json written

## Confirm
- [ ] Benign confirmation per candidate (presence + version + an unauthenticated behaviour/header/body differential + a read-only-reachability check) — NO job submit, NO model load/register, NO kernel/terminal exec, NO traversal-to-file, NO model-download SSRF fired; for a vector DB / RAG endpoint also NO vector/collection DATA read or write (server-version/schema/collections-LIST metadata signature only); secrets (incl. vector-DB keys) redacted; corpus-data read → sensitive-disclosure, RAG-ingest poisoning → data-poisoning
- [ ] Counterevidence applied (`_contract/counterevidence.md`): opposing case argued (patched release? auth actually enforced? surface not reachable?); each candidate closed confirmed/ruled-out/open-proof-gap

## Emit
- [ ] findings.json (unauthenticated serving-plane exposures + reachable version-matched CVEs; schema-valid; CVSS via `scripts/cvss.py` tempered by reachability; potential_severity when version/exposure-only; route-level exposure→exposed-surface, secret value→secrets, model-artifact load→ai-supply-chain, fetch-SSRF→ssrf-* de-dup honored)
- [ ] report.md

## Gates
- [ ] /REVIEW SKILL (mechanical) passes
- [ ] /VERIFY (semantic) — every finding accepted or rejected with reason
