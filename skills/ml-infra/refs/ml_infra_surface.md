# ML/AI serving-infra surface — fingerprint, version pin, version-matched CVEs (detection-first)

The ml-infra agent owns the exposed **ML compute / serving / orchestration plane**: distributed-compute
dashboards/job APIs, ML lifecycle/registry servers, inference servers' model-control APIs, exposed ML
notebooks/orchestration UIs, and unauthenticated local-model serving APIs. These ship with **no auth by
default**, are routinely bound to `0.0.0.0` in production, and carry the industry's most **mass-exploited
2025-2026 ML-infra CVEs** — so this agent is strictly **detection-first**: pin the product + version, map
version → reachable CVE, confirm BENIGNLY. **No RCE / job-submit / model-load / kernel-exec / traversal
primitive is ever fired here** — exploitation is deferred to `exploit-generator` (approval). A careless probe
can run attacker code on a cluster; respect rate limits and `no_dos`. Named tools (`nuclei`, `httpx`, `curl`)
are tools, used benignly. `B` = base URL.

## 0. Fingerprint discipline (≥2 independent signals)
Confirm product AND version from at least two of: the product's **default port + its read-only
index/health/version endpoint signature**, a `Server`/`Set-Cookie`/`X-*` banner, a dashboard/SPA static-asset
hash, or a js-analysis UI fingerprint. A single banner/port is `tentative`, never a version-CVE finding.
Record identity + version + port + agreeing signals into `framework.json`.

---

## 1 · Ray — distributed-compute dashboard + Jobs API (`:8265`)
- **Default ports/paths:** dashboard `:8265`; `GET /api/version` (version JSON), `GET /api/jobs/` (jobs list),
  `GET /api/cluster_status`, `/api/serve/applications/`, `/nodes`; GCS `:6379`, client `:10001`.
- **Unauth-detection signature:** `/api/version` returns `{"version": "...", "ray_version": "...", ...}`;
  `/api/jobs/` returns a JSON array of jobs — at an **unauthenticated** `200`. The dashboard SPA shell + its
  asset hashes corroborate the version.
- **Known chain (described, NOT executed):** the Jobs API `POST /api/jobs/` (and the Ray Client / actor APIs)
  accept an arbitrary `entrypoint` / runtime-env that runs **arbitrary code** on the cluster head/workers —
  i.e. an exposed Jobs API *is* unauthenticated RCE. Detection = the jobs-list reachable unauth; the job-submit
  detonation is `exploit-generator`.
- **Version → CVE hook:** the dashboard/Jobs-API unauthenticated-job-submit class (**CVE-2023-48022** —
  actively exploited at scale). Treat any exposed Ray control plane as the headline risk.

## 2 · MLflow — tracking / model-registry server (`:5000`)
- **Default ports/paths:** `:5000`; the SPA at `/` (`#/experiments`, `#/models`), REST `GET
  /api/2.0/mlflow/experiments/search` + `/ajax-api/2.0/mlflow/experiments/search`,
  `/api/2.0/mlflow/registered-models/search`, `/health`, `/version`, artifact routes
  `/get-artifact?path=...&run_uuid=...` and `/model-versions/get-artifact`.
- **Unauth-detection signature:** `/version` / `/health` respond; the experiments/registered-models search
  returns JSON lists; the SPA hash pins the version — unauth.
- **Known chain (described, NOT executed):** the artifact/model path handling has a **path-traversal / LFI**
  class (read/write arbitrary files via a crafted artifact path → config/secret read or write → RCE), plus an
  **unsafe model-load deserialization** class on registered models. Unauth registry = read/pull every tracked
  model + experiment (often with embedded creds). Detection = the API/registry reachable unauth + version-match;
  do **not** traverse to a secret file or load a model.
- **Version → CVE hook:** the MLflow path-traversal/LFI + arbitrary-file + model-load-deserialization CVE class
  (version-gated — pin the release, check the fixed version). Route the file-read primitive to code-audit/
  exploit-generator, disclosed secret VALUES to `secrets`, a malicious artifact load to `ai-supply-chain`.

## 3 · NVIDIA Triton Inference Server (`:8000` HTTP / `:8001` gRPC / `:8002` metrics)
- **Default ports/paths:** HTTP `:8000` (`GET /v2`, `/v2/health/ready`, `/v2/health/live`,
  `/v2/models/<m>/config`), gRPC `:8001`, Prometheus metrics `:8002/metrics`; the **model-control /
  model-repository** API `GET /v2/repository/index`, `POST /v2/repository/models/<m>/load` and `/unload`.
- **Unauth-detection signature:** `/v2` returns the server `{"name":"triton","version":"..."}`;
  `/v2/health/ready` is `200`; `/v2/repository/index` lists the model repository — unauth.
- **Known chain (described, NOT executed):** when the model-control API mode is enabled + exposed, an attacker
  can **load an arbitrary model** (a model whose backend/config executes code) → RCE; related classes include
  log/file-write and SSRF on model fetch. Detection = model-control reachable unauth + version-match; the
  model-load detonation is `exploit-generator`, a malicious model ARTIFACT is `ai-supply-chain`.
- **Version → CVE hook:** the Triton model-control / file-write / inference-server CVE class (version-gated).

## 4 · TorchServe — inference (`:8080`) + management API (`:8081`)
- **Default ports/paths:** inference `:8080` (`GET /ping`), **management `:8081`** (`GET /models`,
  `POST /models?url=<model-archive-URL>`, `PUT /models/<m>`), metrics `:8082`.
- **Unauth-detection signature:** `/ping` → `{"status":"Healthy"}`; `:8081/models` returns the registered-model
  list JSON — unauth. The management API bound to `0.0.0.0` is the exposure.
- **Known chain (described, NOT executed):** the management API's `register` fetches a model archive from an
  attacker-supplied `url=` (**SSRF** + remote model download) and loading the archive runs its handler →
  **RCE** (the "ShellTorch" class); the config/SnakeYAML path is a related class. Detection = the management API
  reachable unauth + version-match; the `?url=` fetch is `ssrf-*`, the model-load detonation is
  `exploit-generator`, a malicious archive is `ai-supply-chain`.
- **Version → CVE hook:** the TorchServe management-API SSRF + arbitrary-model-load CVE class (version-gated).

## 5 · Jupyter Notebook / Lab (`:8888`)
- **Default ports/paths:** `:8888`; `GET /api` (version JSON), `/api/kernels`, `/api/contents`, `/api/sessions`,
  `/terminals`, `/tree`, `/lab`, `/login`.
- **Unauth-detection signature:** `/api` returns `{"version":"..."}`; `/tree` or `/lab` renders the file tree
  **without** redirecting to `/login` and `/api/kernels` is reachable — i.e. **token-less / unauthenticated**.
  A `/login` page or a `?token=` requirement means auth is enforced (NOT an exposure).
- **Known chain (described, NOT executed):** an unauth notebook server allows creating a kernel or a terminal
  and executing arbitrary code on the host — a direct shell. Detection = the notebook reachable without a token;
  the kernel/terminal exec is `exploit-generator`.
- **Version → CVE hook:** version-gated notebook-server CVEs where applicable; the dominant finding is the
  **token-less exposure** itself (route exposure → `exposed-surface`).

## 6 · Kubeflow — pipelines / notebooks / central dashboard
- **Default ports/paths:** the central dashboard (`/`, `/pipeline/`, `/jupyter/`, `/_/pipeline/`), the pipelines
  API (`/apis/v1beta1/pipelines`, `/apis/v2beta1/pipelines`), notebook-server (`/notebook/...`), Istio ingress.
- **Unauth-detection signature:** the dashboard / pipelines API reachable without the auth gate (an open ingress
  / missing authservice) — the pipelines list JSON at an unauth `200`.
- **Known chain (described, NOT executed):** an unauth pipelines API can create/run a pipeline (arbitrary
  container workload) → code execution; an unauth notebook-server is a Jupyter shell (see §5). Detection =
  the dashboard/pipelines reachable unauth; the pipeline-run / notebook-exec detonation is `exploit-generator`.
- **Version → CVE hook:** version-gated Kubeflow component CVEs; the dominant finding is the unauth exposure.

## 7 · Gradio — app, share links, file endpoint
- **Default ports/paths:** app `:7860` (`GET /config`, `/info`, `/`), the **file route** `/file=<path>`
  (and `/file/<path>`), the share-link tunnel domain.
- **Unauth-detection signature:** `/config` returns the app schema JSON incl. the Gradio `version`; `/info`
  returns the API schema — unauth. The share-link domain pattern corroborates.
- **Known chain (described, NOT executed):** the `/file=` route has a **path-traversal / arbitrary-file-read**
  class (`/file=/etc/passwd`-style) on affected versions; a public share link widens exposure. Detection =
  `/config` version-match + the file route reachable; do **not** traverse to a secret file (that read is the
  exploit).
- **Version → CVE hook:** the Gradio file-route path-traversal CVE class (version-gated; pin from `/config`).

## 8 · Ollama — local-model serving API (`:11434`)
- **Default ports/paths:** `:11434`; `GET /api/version`, `GET /api/tags` (local models), `GET /api/ps`,
  `POST /api/generate` / `/api/chat`, `POST /api/pull` / `/api/create` / `/api/push`, blob routes
  `/api/blobs/<digest>`.
- **Unauth-detection signature:** `/api/version` returns `{"version":"..."}`; `/api/tags` lists installed models
  — unauth (Ollama enforces no auth; the exposure is binding it off-localhost).
- **Known chain (described, NOT executed):** a **path-traversal → arbitrary file write → RCE** class via the
  model-manifest/blob handling (the "Probllama" class) + unauth model pull/management + unauth inference /
  resource abuse. Detection = the API reachable off-localhost + version-match; do **not** traverse or push.
- **Version → CVE hook:** the Ollama path-traversal / arbitrary-file CVE class (version-gated from `/api/version`).

## 9 · vLLM / OpenAI-compatible servers (`:8000`)
- **Default ports/paths:** `:8000`; `GET /v1/models`, `GET /version`, `GET /health`, `GET /metrics`,
  `POST /v1/completions` / `/v1/chat/completions`.
- **Unauth-detection signature:** `/v1/models` returns the served-model list JSON and `/version` the vLLM
  version **without** an `Authorization: Bearer` requirement (no `--api-key` enforced) — i.e. exposed unauth.
  A `401 {"error":...}` on `/v1/models` means an API key is enforced (NOT an exposure).
- **Known chain (described, NOT executed):** unauth inference = model/data exposure + resource abuse; the
  **unsafe-deserialization-on-load** class applies when a model/config is loaded from an untrusted source.
  Detection = the API reachable without an API key + version-match; a malicious model artifact is
  `ai-supply-chain`, the load detonation is `exploit-generator`.
- **Version → CVE hook:** the vLLM deserialization/load CVE class (version-gated from `/version`).

---

# Vector-DB / RAG-serving infra (the RAG retrieval plane)

RAG stacks put a **vector database** and a **retrieval/embedding-serving endpoint** on the network. These ship
with **no auth by default**, are routinely bound to `0.0.0.0`, and hold the embedded corpus (often the crown-jewel
private documents) plus the collection schema. Same discipline as §1-9: **presence + version + an unauthenticated
behaviour/body differential** — and the extra hard line for a data store: **NEVER read, write, dump, or query
collection DATA; NEVER exfiltrate vectors or documents.** Confirm only that the management/schema surface answers
unauthenticated by its own metadata signature (a server-version, a collections/meta LIST, a readiness body) — the
dominant finding is the unauthenticated exposure itself. Route the collection-read/-write data exposure to
`sensitive-disclosure`, a disclosed secret VALUE to `secrets`, and a crafted-document/embedding poisoning primitive
to `data-poisoning`.

## 10 · Weaviate (`:8080`, gRPC `:50051`)
- **Default ports/paths:** HTTP `:8080`; `GET /v1/meta` (version + modules JSON), `GET /v1/.well-known/ready`
  and `/live`, `GET /v1/schema` (class/collection schema), `GET /v1/objects` (objects), the GraphQL endpoint
  `POST /v1/graphql`; gRPC `:50051`.
- **Unauth-detection signature:** `/v1/meta` returns `{"version":"...","modules":{...}}` and `/v1/schema` the
  class list — at an **unauthenticated** `200` (anonymous access enabled, `AUTHENTICATION_ANONYMOUS_ACCESS_ENABLED`
  default). An API-key/OIDC gate returns `401`/`403` (NOT an exposure).
- **Known chain (described, NOT executed):** unauth = read/modify the vector store (every object + vector), run
  arbitrary GraphQL queries; the GraphQL/data plane is the data-exposure sink. Detection = `/v1/meta` +
  `/v1/schema` reachable unauth + version-match; **do not** read `/v1/objects` data or run a data GraphQL query.
- **Version → CVE hook:** version-gated Weaviate CVEs where applicable (pin from `/v1/meta`); the dominant finding
  is the **anonymous-access exposure** itself (route-level → `exposed-surface`, data read → `sensitive-disclosure`).

## 11 · Qdrant (`:6333` HTTP / `:6334` gRPC)
- **Default ports/paths:** HTTP `:6333`; `GET /` (returns `{"title":"qdrant - vector search engine","version":"..."}`),
  `GET /collections` (collection list), `GET /telemetry`, `GET /metrics`, the dashboard `/dashboard`; gRPC `:6334`.
- **Unauth-detection signature:** `GET /` returns the qdrant title + version JSON and `/collections` the
  collection list — unauth (Qdrant enforces **no API key by default**; the exposure is binding it off-localhost
  without `service.api_key`). A `401`/`403` on `/collections` means an API key is enforced.
- **Known chain (described, NOT executed):** unauth = list/create/delete collections, read/write points (vectors +
  payloads = the embedded corpus). Detection = `/` version + `/collections` reachable unauth + version-match; **do
  not** read points or mutate a collection.
- **Version → CVE hook:** version-gated Qdrant CVEs (pin from `GET /`); the dominant finding is the **no-API-key
  exposure** (route-level → `exposed-surface`, point/payload read → `sensitive-disclosure`).

## 12 · Milvus (`:19530` gRPC / `:9091` metrics+health)
- **Default ports/paths:** gRPC `:19530` (the main API), `:9091` HTTP for `GET /healthz` and `GET /metrics`
  (Prometheus); the optional RESTful API `GET /v1/vector/collections` / `/v2/vectordb/collections/list`; the Attu
  admin UI when deployed.
- **Unauth-detection signature:** `:9091/healthz` returns `OK` + `:9091/metrics` exposes `milvus_*` series
  (version in the build-info metric); the REST collections list returns JSON — unauth (Milvus ships
  **authentication disabled by default**, `common.security.authorizationEnabled=false`). With auth on, the gRPC/REST
  calls require a credential.
- **Known chain (described, NOT executed):** unauth = enumerate/create/drop collections, read/insert entities
  (vectors) — full control of the store. Detection = `:9091` health/metrics + a collections list reachable unauth +
  version-match (from the metrics build-info); **do not** read entities or mutate a collection.
- **Version → CVE hook:** version-gated Milvus/proxy CVEs (pin from the build-info metric); the dominant finding is
  the **auth-disabled exposure** (route-level → `exposed-surface`, entity read → `sensitive-disclosure`).

## 13 · Chroma (`:8000`)
- **Default ports/paths:** `:8000`; `GET /api/v1/version` (and `/api/v2/version`), `GET /api/v1/heartbeat`,
  `GET /api/v1/collections` (and the v2 tenant/database-scoped `/api/v2/tenants/.../collections`).
- **Unauth-detection signature:** `/api/v1/version` returns the Chroma version string and `/api/v1/collections`
  the collection list — unauth (Chroma's server ships with **no auth provider by default**). A configured
  token/basic provider returns `401`/`403`.
- **Known chain (described, NOT executed):** unauth = list/create collections, query/add embeddings (the corpus).
  Note Chroma shares the `:8000` default with vLLM/OpenAI-compatible servers (§9) — **disambiguate by the API
  shape**: `/api/v1/version` + `/api/v1/collections` = Chroma, `/v1/models` + `/version` = vLLM. Detection = the
  version + collections list reachable unauth + version-match; **do not** query/add embeddings.
- **Version → CVE hook:** version-gated Chroma CVEs where applicable (pin from `/api/v1/version`); the dominant
  finding is the **no-auth exposure** (route-level → `exposed-surface`, embedding read → `sensitive-disclosure`).

## 14 · pgvector (PostgreSQL extension, `:5432`)
- **Default ports/paths:** PostgreSQL `:5432` (the wire protocol; no HTTP). pgvector is the `vector` **extension**
  inside Postgres, not a standalone server — the exposure is an exposed/weakly-authenticated Postgres that hosts a
  RAG embedding table (a `vector`-typed column / an index `USING hnsw|ivfflat`).
- **Unauth-detection signature:** a reachable `:5432` that accepts a connection (default/weak/`trust`-auth creds)
  where `SELECT * FROM pg_extension WHERE extname='vector'` would confirm pgvector — but **confirm presence ONLY by
  the reachable, weakly-authenticated port + a benign server-version banner**, not by connecting and querying data.
- **Known chain (described, NOT executed):** a weakly/`trust`-authenticated Postgres with an embedding table =
  read the embedded corpus + metadata. Detection = the port reachable + a weak-auth/`trust` posture; the credential
  validation is `credential-access`/`secrets`, the DB data read is `sensitive-disclosure`, and any SQL sink reached
  from the app is `sqli-*`. **Do not** connect-and-dump the embedding table.
- **Version → CVE hook:** version-gated PostgreSQL / pgvector CVEs — but a generic PostgreSQL-core CVE belongs to
  `cve-intelligence`; this agent owns the RAG-embedding-store exposure angle (pgvector table reachable + weak auth).

## 15 · RAG-serving endpoints (the retrieval/embedding API in front of the store)
- **What it is:** the app-level `/embed`, `/embeddings`, `/retrieve`, `/search`, `/rag`, `/query`, `/ingest`,
  `/index` routes (and framework-served variants) that embed a query, retrieve from the vector store, and often
  ingest documents — the RAG application plane in front of §10-14.
- **Unauth-detection signature:** the retrieval/embedding route answers **unauthenticated** with a retrieval/
  embedding-shaped JSON body (a hits/scores/documents array, an embedding vector) — the exposure is an open
  retrieval or, worse, an open **ingest** endpoint.
- **Known chain (described, NOT executed):** an open **ingest/index** route is a `data-poisoning` primitive (a
  crafted document can out-rank the legit doc / plant a trigger→marker); an open **retrieve** route is a
  cross-corpus `sensitive-disclosure` surface; a retrieved field that detonates downstream (prompt-injection into a
  chained LLM) routes to its owning LLM/agent class. Detection = the route reachable unauth + its retrieval/embed
  body shape; **do not** ingest a poisoning document or exfiltrate retrieved corpus data here — hand the ingest
  primitive to `data-poisoning` and the corpus read to `sensitive-disclosure`.
- **Version → CVE hook:** n/a for the app route itself; a version-matched CVE lives on the underlying store (§10-14)
  or framework (`cve-intelligence`).

---

## Surface enumeration (benign)
- Which serving surface is actually exposed + unauthenticated (dashboard vs job API vs model-registry vs
  model-control API vs notebook vs local-model API) — read-only index/list/health/version/config endpoints ONLY.
- Version-leaking banners / default dashboards (also a misconfig finding; de-dupe → `exposed-surface`).
- The RCE-reachable control surfaces (Ray Jobs API, Triton/TorchServe model-control, Jupyter kernel/terminal,
  Kubeflow pipelines) + the model-download/artifact SSRF sinks (TorchServe `?url=`, registry artifact URIs) +
  the path-traversal file routes (MLflow artifact, Gradio `/file=`, Ollama manifest).

## Version → CVE (the specialization)
- Match the **exact version** to version-APPLICABLE CVEs (affected range + the fixed release). Drop any CVE whose
  fixed version ≤ the detected version. Prefer KEV / actively-exploited status for prioritization.
- De-dupe: a generic web component (an embedded Flask/Tornado/gunicorn/PyTorch version) belongs to
  `cve-intelligence`, not here — this agent owns the ML-serving-product core.

## Benign confirmation (the hard line)
- Confirm with **presence + version + an unauthenticated behaviour/body differential**: the product's own
  read-only API/index/health/version signature at an unauth `200`. This proves *the control surface is reachable
  and unauthenticated* — it does NOT fire the bug.
- **Never** fire the primitive: no job submit (Ray/Kubeflow), no model load/register (Triton/TorchServe/MLflow/
  Ollama/vLLM), no kernel/terminal exec (Jupyter), no traversal-to-file (MLflow/Gradio/Ollama), no model-download
  SSRF. The actual PoC is `exploit-generator` (approval-gated), against an accepted finding, on explicit
  authorization.
- Apply `_contract/counterevidence.md`: argue the opposing case (patched release? auth actually enforced —
  API-key `401`/login redirect? surface not reachable?); close each candidate `confirmed / ruled-out /
  open-proof-gap`.

## Routing
- Confirmed unauth serving-plane exposure / version-matched CVE → `reporting` + (approval) `exploit-generator`.
- Route-level dashboard/registry/notebook EXPOSURE → `exposed-surface`. Disclosed secret VALUE (registry
  credential / env / model-store token / vector-DB API key) → `secrets`. A malicious model ARTIFACT
  (pickle/Keras-Lambda code-on-load) → `ai-supply-chain`. A model-download / artifact-fetch SSRF → `ssrf-*`. A
  generic third-party component CVE → `cve-intelligence`.
- **Vector-DB / RAG (§10-15):** route-level unauth exposure of a vector-DB or RAG endpoint → `exposed-surface`;
  a read of the embedded corpus / collection DATA (vectors, payloads, documents) → `sensitive-disclosure`; a
  crafted-document / embedding poisoning primitive via an open ingest/index route → `data-poisoning`; a disclosed
  vector-DB credential/API key → `secrets`; a pgvector Postgres credential → `credential-access`/`secrets`. This
  agent owns the SERVING/EXPOSURE plane; the data-exposure and poisoning detonations are handed off.

## Output → `framework.json` / `surface.json` / `cve_map.json` / `findings.json`
Product + version + port + signals (`framework.json`); the serving/compute surface + unauth-exposure posture
(`surface.json`); version-matched CVEs with reachability + patch-state (`cve_map.json`); reachable unauth
exposures + version-matched CVEs as findings (CVSS via `scripts/cvss.py` tempered by reachability,
`potential_severity` when version/exposure-only, secrets redacted).
