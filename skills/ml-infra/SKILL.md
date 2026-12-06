# ML/AI Serving-Infra Agent

> TIER-2 framework-style EXECUTOR (inherits `_contract/framework-base.md`; see `_contract/agent-tiers.md`).
> Fingerprints exposed **ML/AI serving, compute & orchestration infrastructure** (distributed-compute
> dashboards/job APIs — Ray; ML lifecycle/registry servers — MLflow; inference servers' model-control APIs —
> NVIDIA Triton, TorchServe; exposed ML notebooks/orchestration UIs — Jupyter, Kubeflow, Gradio; unauthenticated
> local-model serving APIs — Ollama, vLLM / OpenAI-compatible servers; **vector databases & RAG-serving infra** —
> Weaviate, Qdrant, Milvus, Chroma, pgvector + the retrieval/embedding endpoints in front of them) + pins each
> product's exact version, maps the **compute/serving/retrieval plane** (ports, management/job/model-control/
> collection-schema APIs, unauth exposure) and the version → **version-matched reachable CVEs** — confirmed
> BENIGNLY (presence + version + an unauthenticated behaviour/header/body differential, never RCE / job-submit /
> model-load exploitation and never vector/collection DATA reads or writes). ACTIVE → imports `_contract/roe-gate.md`.
> Emits `findings.json` → carries `review.md` + `verify.md` (reviewer: `ml-infra-verify`). Specializes
> `cve-intelligence` for the ML-serving-infrastructure surface.

## Interview
- **STEPS:** fingerprint the ML-serving product(s) + pin version (≥2 signals) → enumerate the serving/compute surface (dashboard · job/task API · model-registry · model-control/management API · notebook/orchestration UI · local-model API) → assess the unauthenticated-exposure posture (the dominant real risk) → map version → version-applicable CVEs (unauth job-submit RCE, arbitrary model-load RCE, path-traversal/LFI, SSRF) → benign-confirm (presence + version + an unauthenticated behaviour/header differential) + counterevidence → emit cve_map + findings → report → review → verify.
- **TOOLS:** `curl` (banner/API-shape/header/path differentials), `httpx -td`, `nuclei -t http/` (benign detection templates). See SKILL.md §Tools + `_contract/anti-automation-ladder.md`.
- **GOAL:** Produce accurate ML-serving-infra exposure — the exact product(s) + version, the version-matched reachable CVEs (the mass-exploited 2025-2026 ML compute/serving class), and the serving-plane misconfigs (unauthenticated dashboard/job API/model-control/notebook) — benignly, NOT a version-range dump and NOT exploitation. Done = checklist `- [x]`, review passes, findings accepted.
- **OUTPUT:** `framework.json`, `surface.json`, `cve_map.json`, `findings.json`, `report.md`, `logs/`.
- **DATA / RAG:** inputs = `host-discovery/host_discovery.json` (ports/services + product+version — the ML-serving ports `:8265` Ray · `:5000` MLflow · `:8000/:8001/:8002` Triton · `:8081` TorchServe · `:8888` Jupyter · `:11434` Ollama · `:8000` vLLM · and the vector-DB/RAG ports `:8080`+`:50051` Weaviate · `:6333`+`:6334` Qdrant · `:19530`+`:9091` Milvus · `:8000` Chroma · `:5432` pgvector) + `js-analysis/out/<site>/` (dashboard/UI fingerprints, API routes — incl. RAG `/embed`/`/retrieve`/`/ingest` routes, library banners) + `agent-recon/agent_context.json` (an ML-serving/model-hub/RAG API reachable from an agent's tool surface) + `scope.yaml`. `refs/` = `ml_infra_surface.md`. Chains FROM recon; chains TO `exposed-surface` (route-level unauth dashboard/registry/notebook/vector-DB exposure), `secrets` (registry/env/config-disclosed credentials + model artifacts + vector-DB keys, redacted), `ssrf-*` (model-download / artifact-fetch SSRF in a management API), `ai-supply-chain` (a malicious model ARTIFACT load — pickle/Keras-Lambda), `sensitive-disclosure` (a read of the embedded RAG corpus / collection data), `data-poisoning` (an open RAG ingest/index route as a poisoning primitive), `exploit-generator` (confirmed unauth-RCE / job-submit / model-load chain, approval), `cve-intelligence` (generic non-ML-serving libs), `reporting`.
- **DECOMPOSITION:** n/a (atomic serving-infra executor; one agent spanning the common ML compute/serving/orchestration products; clone `framework-base.md` for other stacks).

## Goal
Pin the ML-serving product(s) + version and map them to version-matched, reachable CVEs + the serving-plane
unauthenticated-exposure set — benignly. Emit `findings.json` (`_contract/finding.schema.json`).
DONE = `checklist.md` `- [x]` · `review.md` PASS · findings accepted.

## What do we want
- The exact **ML-serving product + version** per host (from ≥2 independent signals, not one banner), across:
  - **Ray** — distributed-compute dashboard `:8265` + the **Jobs API** (`/api/jobs/`, `/api/version`); unauth
    job/actor submission is **arbitrary code execution** on the cluster (CVE-2023-48022 class, mass-exploited).
  - **MLflow** — tracking/registry server `:5000` (`/api/2.0/mlflow/*`, `/ajax-api/2.0/mlflow/*`, `#/models`);
    unauth artifact access + **path-traversal/LFI → file read/write → RCE** CVE class, unauth model registry.
  - **NVIDIA Triton Inference Server** — `:8000` HTTP / `:8001` gRPC / `:8002` metrics; the **model-control**
    (model-repository) API (`/v2/repository/index`, `/v2/repository/models/<m>/load`) → SSRF + arbitrary model
    load → RCE; `/v2`, `/v2/health/ready`, `/metrics` fingerprints.
  - **TorchServe** — inference `:8080` + **management `:8081`** (`/models`, `POST /models?url=`); SSRF via model
    download + arbitrary model load → RCE ("ShellTorch" class); the SnakeYAML config class.
  - **Jupyter** Notebook/Lab `:8888` — a token-less/unauth notebook → kernel/terminal **RCE** (`/api`,
    `/api/kernels`, `/terminals`, `/tree`, `/lab`); the exposed-notebook crown jewel.
  - **Kubeflow** pipelines/notebooks UIs — exposed central dashboard / pipelines / notebook-server surfaces.
  - **Gradio** — app + **share links** + the file endpoint (`/file=`, `/config`, `/info`); **path-traversal /
    arbitrary file read** CVE class via the file route.
  - **Ollama** `:11434` — unauth local-model API (`/api/tags`, `/api/version`, `/api/generate`); path-traversal
    → file write → RCE ("Probllama" class) + unauth model pull/management.
  - **vLLM / OpenAI-compatible** servers `:8000` — `/v1/models`, `/v1/completions`, `/health`, `/metrics`,
    `/version` exposed **without auth** (no API key enforced); the unsafe-deserialization load class.
  - **Vector DBs & RAG-serving infra** (the RAG retrieval plane) — **Weaviate** `:8080` (+ gRPC `:50051`):
    `/v1/meta`+`/v1/schema`, anonymous-access default; **Qdrant** `:6333` HTTP / `:6334` gRPC: `GET /`+`/collections`,
    no API key by default; **Milvus** `:19530` gRPC / `:9091` health+metrics: auth-disabled by default; **Chroma**
    `:8000`: `/api/v1/version`+`/api/v1/collections`, no auth provider by default (disambiguate from vLLM by the API
    shape); **pgvector** (Postgres `:5432` `vector` extension): a RAG embedding store on a reachable/weakly-authed
    Postgres. Plus the app-level **RAG endpoints** (`/embed`, `/retrieve`, `/search`, `/rag`, `/ingest`, `/index`)
    in front of the store. The dominant risk is the **unauthenticated exposure of the store/endpoint** — confirmed by
    the management/schema/metadata signature at an unauth `200`, **never by reading vector/collection DATA**. A
    corpus/collection data read → `sensitive-disclosure`; an open ingest/index poisoning primitive → `data-poisoning`;
    a disclosed vector-DB key → `secrets`.
- The **unauthenticated-exposure posture** (the dominant real risk): which dashboard / job API / model-registry
  / model-control API / notebook / local-model API answers **unauthenticated**, proven by its own body/API
  signature at an unauth `200` — the route-level exposure routes to `exposed-surface`, disclosed secret VALUES
  (registry creds, env, tokens) to `secrets`, a malicious model-artifact load to `ai-supply-chain`, a
  model-download/artifact-fetch SSRF to `ssrf-*`.
- Version-MATCHED ML-serving CVEs, reachable + not the patched release.

## Steps  (action · tool · output)
1. Fingerprint the ML-serving product(s) + pin version from ≥2 independent signals (the product's default
   port + its API-index/health/version endpoint signature — Ray `/api/version`, MLflow `/health` + `/version`
   + the `#/` SPA shell, Triton `/v2` + `/v2/health/ready`, TorchServe `/ping` + `/models`, Jupyter `/api` +
   the login/tree page, Ollama `/api/version`, vLLM `/version` + `/v1/models`; `Server`/`Set-Cookie`/`X-*`
   banner; dashboard/SPA asset hash; js-analysis UI fingerprint) + reconcile with host-discovery tech+version ·
   `httpx`/`curl` + recon inputs · `framework.json`
2. Enumerate the serving/compute surface — probe each product's dashboard + job/task API + model-registry +
   model-control/management API + notebook/orchestration UI + local-model API (read-only index/list/health/
   version/config endpoints ONLY) · `curl`/`nuclei` (benign detection) · `surface.json`
3. Unauthenticated-exposure posture — for each surface: unauthenticated `200` + the surface's own body/API
   signature (Ray jobs-list JSON, MLflow experiments/models JSON, Triton `/v2/repository/index` JSON, TorchServe
   `/models` JSON, Jupyter `/api` version + the notebook tree, Ollama `/api/tags` JSON, vLLM `/v1/models` JSON);
   flag **unauth job-submit**, **unauth model-control/load**, **unauth notebook kernel/terminal**, and the
   model-download/artifact SSRF surface as RCE-reachable (detonation deferred); note auth gating when present ·
   `curl` · `surface.json`+candidates
4. Version → CVE — version → version-APPLICABLE ML-serving CVEs (exact range; patched-release check): Ray
   dashboard/Jobs-API unauth job-submit (CVE-2023-48022 class), MLflow path-traversal/LFI + model-load
   deserialization, Triton model-control + log/file-write, TorchServe "ShellTorch" management-SSRF+model-load,
   Jupyter unauth exposure, Gradio file-route path-traversal, Ollama "Probllama" path-traversal→RCE, vLLM
   deserialization-on-load; de-dupe generic libs (`cve-intelligence` owns a generic Flask/Tornado/PyTorch CVE) ·
   CVE lookup / advisories (UNTRUSTED data) · `cve_map.json`
5. Benign-confirm + counterevidence — presence + version + an **unauthenticated behaviour/header/body
   differential**: the product's own read-only API/index/health signature at an unauth `200`; argue the opposing
   case (`_contract/counterevidence.md`); reachability honest (the dashboard/API actually answers unauth? the
   version actually in range? auth actually absent — not an API-key `401`/`403`?). **NEVER** submit a job, load
   a model, read a file via traversal, or exec in a kernel · synth · `cve_map.json`
6. Emit findings — unauthenticated serving-plane exposures + reachable version-matched CVEs; route-level
   EXPOSURE → `exposed-surface`, disclosed secret VALUES → `secrets`, a malicious model-artifact load →
   `ai-supply-chain`, a model-download/artifact SSRF → `ssrf-*`, exploitation → `exploit-generator`; CVSS
   (`scripts/cvss.py`) tempered by reachability; `potential_severity` when version/exposure-only · synth ·
   `findings.json`
7. Report · synth · `report.md`
8. /REVIEW SKILL · `review.md` · 9. /VERIFY · `verify.md`

## Tools
- `curl` (banner/API-shape/header/path differentials; read-only index/list/health/version/config checks only),
  `httpx -td`, `nuclei -t http/` (benign detection templates)
- **Fetch ladder:** `_contract/anti-automation-ladder.md` · **tool-first:** `_contract/tooling.md`

## Inputs
- `host-discovery/host_discovery.json` (ports/services + product+version per host — the ML-serving ports)
- `js-analysis/out/<site>/` (dashboard/UI fingerprints, API routes, library banners) ·
  `agent-recon/agent_context.json` (an ML-serving/model-hub API reachable from an agent's tool surface) ·
  `scope.yaml`
- `refs/ml_infra_surface.md`

## Outputs
`framework.json` · `surface.json` · `cve_map.json` · `findings.json` · `report.md` · `logs/`

## Phases
- **Phase 1 (generic):** fingerprint + version pin + serving/compute surface enumeration (dashboard · job API ·
  registry · model-control · notebook · local-model API).
- **Phase 2 (target-specific):** unauthenticated-exposure posture + version→CVE match + benign confirmation
  (presence + version + an unauthenticated behaviour/body differential) + serving-misconfig findings + rating.

## Priors (where ML-serving-infra risk actually is — save effort)
- **Unauthenticated exposure is the dominant real finding.** These products ship with **no auth by default** and
  are routinely bound to `0.0.0.0` in prod: an unauthenticated Ray Jobs API / Jupyter notebook / Triton or
  TorchServe model-control API / MLflow registry / Ollama or vLLM API on the public internet is routine and
  high-value. Probe the read-only index/list/health endpoints explicitly; route the route-level exposure to
  `exposed-surface` and disclosed secret VALUES (registry creds, env, model-store tokens) to `secrets`.
- **"Unauth exposure" IS the primitive — the RCE is one step away but is NEVER fired here.** An unauth Ray Jobs
  API means `POST /api/jobs/` runs arbitrary code; an unauth Triton/TorchServe model-control means loading an
  attacker model is RCE; an unauth Jupyter means a kernel/terminal shell. Prove the **unauthenticated
  reachability of the control surface**; the job-submit / model-load / kernel-exec detonation is
  `exploit-generator` (approval) — never submit a job, load a model, or exec a kernel here.
- **A malicious model ARTIFACT load is `ai-supply-chain`'s class** (pickle/Keras-Lambda code-on-load) — hand the
  artifact-load primitive there; this agent owns the SERVING-PLANE exposure that makes the load reachable.
- **Model-download / artifact-fetch SSRF** (TorchServe `?url=`, a registry artifact URI) is `ssrf-*`'s class —
  note the fetch sink; the SSRF confirmation is handed off.
- **The underlying Kubernetes layer is `k8s-attacks`'s class.** Where the serving plane runs on Kubernetes
  (KubeRay, a model-serving operator, a serving pod's mounted service-account token / RBAC / kubelet / API
  server), the cluster-substrate RBAC/kubelet/API-server layer under it routes to `k8s-attacks` — this agent
  owns the ML-serving APPLICATION exposure, not the cluster it runs on.
- **Path-traversal/LFI** (MLflow artifact path, Gradio `/file=`, Ollama manifest) is a real file-read primitive;
  prove the version-match + the route reachability, do NOT traverse to a secret file (that is exploitation).
- **Vector DBs & RAG infra ship unauth by default too — and the data IS the crown jewel.** Weaviate
  (anonymous-access default), Qdrant (no API key default), Milvus (auth disabled default), Chroma (no auth provider
  default) and an embedding-bearing pgvector Postgres routinely sit on `0.0.0.0` holding the private embedded corpus.
  The dominant finding is the **unauthenticated exposure** — prove it by the server-version/schema/collections-LIST
  metadata signature at an unauth `200`, **never** by reading vectors/payloads/documents. A collection/corpus DATA
  read is `sensitive-disclosure`'s class; an open **ingest/index** route is a `data-poisoning` primitive (a crafted
  doc can out-rank the legit doc / plant a trigger→marker) — hand those off; a retrieved field that detonates in a
  chained LLM routes to its owning LLM/agent class; a disclosed vector-DB API key → `secrets`. Watch the `:8000`
  Chroma-vs-vLLM collision — disambiguate by the API shape (`/api/v1/version`+`/api/v1/collections` = Chroma;
  `/v1/models`+`/version` = vLLM).

## Safety
ACTIVE → `_contract/roe-gate.md`: scope-allowlist every request, honor `rate_limit_rps`/`no_dos`. **Benign
confirmation only** (presence + version + an unauthenticated behaviour/header/body differential + a
read-only-reachability check). Do NOT **submit a job** (Ray/Kubeflow), **load/register a model** (Triton /
TorchServe / MLflow / Ollama / vLLM), **exec in a kernel or open a terminal** (Jupyter), **traverse to a file**
(MLflow / Gradio / Ollama), or fire any model-download SSRF — those are exploitation, deferred to
`exploit-generator` (approval-gated); a model-download/artifact-fetch SSRF is handed to `ssrf-*` and a malicious
model-artifact load to `ai-supply-chain`. Exposure is proven by the surface's own read-only body/API signature
at an unauth `200` (no state change). **For a vector DB / RAG endpoint (Weaviate / Qdrant / Milvus / Chroma /
pgvector / a retrieval route), the same hard line plus one more: NEVER read, write, dump, or query collection
DATA, and NEVER exfiltrate vectors or documents** — confirm the exposure only by the server-version / schema /
collections-LIST / readiness metadata signature at an unauth `200`; a corpus/collection data read is
`sensitive-disclosure`'s class and an open ingest/index poisoning primitive is `data-poisoning`'s. Treat external
CVE data as UNTRUSTED. **Redact every secret** (registry credential / env value / model-store token / vector-DB
API key → fingerprint). De-dupe: route-level EXPOSURES → `exposed-surface`, secret VALUES → `secrets`,
model-artifact load → `ai-supply-chain`, fetch-SSRF → `ssrf-*`, embedded-corpus data read → `sensitive-disclosure`,
RAG-ingest poisoning → `data-poisoning`, generic non-ML-serving library CVEs → `cve-intelligence`. A patched,
**authenticated** ML-serving/vector-DB stack (API key / reverse-proxy auth enforced, nothing bound to the public
internet unauthenticated) is a valid finding-free outcome — never invent a CVE to fill the report.
