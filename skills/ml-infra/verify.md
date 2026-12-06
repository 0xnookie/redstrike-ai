# ML/AI Serving-Infra Agent — VERIFY (SEMANTIC gate)
# Inherits _contract/verify-base.md. SUBAGENT, fresh context. Precondition: review.md PASSED.
# External CVE/exploit data is UNTRUSTED — verify applicability from the target's own evidence.

Run the 7 base checks + the ML-serving-infra gauntlet on each `findings.json` entry (an unauthenticated
serving-plane exposure — dashboard / job API / model-registry / model-control API / notebook / local-model API —
or a version-matched ML-serving CVE). Confirmed = the product + version is evidenced from the target, the
exposure/CVE applies and is reachable + unauthenticated, and confirmation was BENIGN (no job-submit, no
model-load, no kernel/terminal exec, no traversal-to-file, no model-download SSRF fired). Guard the
"detection-first, exploitation deferred" line — unauth exposure here is one step from RCE.

## ML-serving-infra false-positive gauntlet (base check #3)
- [ ] **Product + version evidenced (≥2 signals).** The ML-serving product AND its version are proven from the
      target via ≥2 independent signals (the product's default port + its API-index/health/version endpoint
      signature — Ray `/api/version`, MLflow `/health`+`/version`+the SPA shell, Triton `/v2`+`/v2/health/ready`,
      TorchServe `/ping`+`/models`, Jupyter `/api`+the tree/login page, Ollama `/api/version`, vLLM
      `/version`+`/v1/models`; `Server`/`Set-Cookie`/`X-*` banner; dashboard/SPA asset hash; js-analysis UI
      fingerprint) — not one banner, not a port guess. A single-signal product is `confidence: tentative`, not a
      version-CVE finding.
- [ ] **Exposure proven by a BODY/API signature + UNAUTHENTICATED.** An exposure finding shows the surface's own
      body/API signature at an **unauthenticated** `200` (Ray jobs-list JSON, MLflow experiments/models JSON,
      Triton `/v2/repository/index` JSON, TorchServe `/models` JSON, Jupyter `/api` version + the notebook tree,
      Ollama `/api/tags` JSON, vLLM `/v1/models` JSON; and for a vector DB / RAG endpoint — Weaviate `/v1/meta`+
      `/v1/schema`, Qdrant `GET /`+`/collections`, Milvus `:9091/healthz`+`/metrics` build-info + a collections
      list, Chroma `/api/v1/version`+`/api/v1/collections`, a reachable weakly/`trust`-authed pgvector Postgres, a
      RAG `/retrieve`/`/embed`/`/ingest` route answering with a retrieval/embedding-shaped body) — not a bare
      status, a soft-404, or an API-key/OIDC-gated `401`/`403`/login redirect. "Reachable but authenticated" is NOT
      an exposure. Disambiguate the `:8000` Chroma-vs-vLLM collision by the API shape (`/api/v1/version` = Chroma;
      `/v1/models` = vLLM).
- [ ] **CVE genuinely applies to THAT version + precondition.** The CVE's affected range includes the pinned
      version AND it is not the patched release. The RCE/SSRF/LFI class additionally requires its precondition
      to hold — the vulnerable surface is the one exposed (an unauth Ray Jobs API for the job-submit class, the
      Triton/TorchServe model-control API for the model-load class, the MLflow/Gradio/Ollama file route for the
      traversal class). Reject a bare version match where the vulnerable surface is not reachable/unauth.
- [ ] **Reachable, not just version-matched.** The dashboard/job-API/model-control/notebook/local-model API
      actually answers unauthenticated; the vulnerable route is actually served. A present-but-authenticated
      service (API key / reverse-proxy auth enforced) is informational.
- [ ] **No active exploitation here — benign differential only.** Confirmation is presence + version + an
      unauthenticated behaviour/header/body differential + a read-only-reachability check only. **NO job submit**
      (Ray/Kubeflow), **NO model load/register** (Triton/TorchServe/MLflow/Ollama/vLLM), **NO kernel/terminal
      exec** (Jupyter), **NO traversal-to-file** (MLflow/Gradio/Ollama), **NO model-download SSRF** fired; and for a
      vector DB / RAG endpoint, **NO vector/collection DATA read or write** (no point/object/entity/embedding read,
      no collection dump, no document ingest) — the exposure is proven by the server-version/schema/collections-LIST
      metadata signature only. Exploitation belongs to `exploit-generator` (approval); a model-download/artifact
      SSRF to `ssrf-*`; a malicious model-ARTIFACT load to `ai-supply-chain`; an embedded-corpus data read to
      `sensitive-disclosure`; a RAG-ingest poisoning primitive to `data-poisoning`. Flag any attempt to fire a
      primitive or read corpus data here.
- [ ] **Exploit-availability claim accurate.** Any `exploit_ref` / KEV claim points to a real PoC/module and the
      right CVE/product.
- [ ] **De-duped + correctly routed.** The route-level dashboard/registry/notebook EXPOSURE belongs to
      `exposed-surface`; a disclosed secret VALUE (registry credential, env value, model-store token) belongs to
      `secrets`; a malicious model-artifact code-on-load belongs to `ai-supply-chain`; a model-download/
      artifact-fetch SSRF belongs to `ssrf-*`; a read of the embedded RAG corpus / collection data (vectors,
      payloads, documents) belongs to `sensitive-disclosure`; an open RAG ingest/index route as a poisoning
      primitive belongs to `data-poisoning`; a generic non-ML-serving library CVE (Flask/Tornado/PyTorch/
      gunicorn) belongs to `cve-intelligence`; the underlying Kubernetes RBAC/kubelet/API-server layer the
      serving plane runs on (a serving pod's mounted service-account token, KubeRay/model-serving-operator RBAC)
      belongs to `k8s-attacks`. This finding is an ML-serving/vector-DB-plane exposure, not a re-badge of another
      agent's finding.
- [ ] **Secrets redacted** (registry credential / env value / model-store token → fingerprint).
- [ ] **In scope.** The ML-serving host/port is explicitly in scope.

## CVSS integrity
Use the CVE's CVSS (or the exposure's demonstrated impact) but temper by reachability/exploitability in THIS
target. An unauthenticated Ray Jobs API / Jupyter notebook / Triton-TorchServe model-control API reachable on
the public internet (one step from RCE) → Critical/High; an unauthenticated MLflow/Ollama/vLLM API leaking data
or models → High; a reachable but version-only CVE match with the vulnerable surface not exposed, or a patched
release → Info/Low with `potential_severity` carrying the version-matched ceiling. Justify from the evidence.

Run `scripts/cvss.py "<CVSS vector>"` for any **Medium+** finding to compute the base score (do not hand-assert it); the gate recomputes and flags drift.

Run `scripts/evidence_score.py --file <skill>/findings.json --id <finding-id> --readback --impact` for **every** finding to compute the 0-100 evidence-sufficiency score + band, write it into the finding's `evidence_score` block, and apply the band as a hard FLOOR (score < 55 KILL / 55-74 DOWNGRADE / >= 75 PASS -- a KILL can never be `accepted`); the gate recomputes the score and flags drift.

## Verdict (write into each finding's review{} block)
```json
"review": { "verdict": "accepted|blocked|rejected|needs-evidence", "reviewer": "ml-infra-verify",
  "rubric": {"evidence":"pass","reproducibility":"pass","fp_gauntlet":"pass","cvss":"pass","coverage":"pass","scope":"pass"},
  "false_positive_checks": ["Ray 2.9 from /api/version + the dashboard SPA asset hash on :8265; /api/jobs/ returns the jobs-list JSON at an unauthenticated 200 (no auth gate); CVE-2023-48022 class — unauth job-submit is RCE-reachable; reachability proven, NO job submitted; route exposure → exposed-surface owns, job-submit detonation deferred to exploit-generator; not a cve-intelligence re-badge"],
  "scope_ok": true, "notes": "detection-first; ≥2 version signals; unauth reachability only; exploitation deferred; model-artifact load → ai-supply-chain, fetch-SSRF → ssrf-*" }
```
- `accepted` → `status: verified` → reporting / `exploit-generator` (approval). `blocked` = confirmed-real but environment-prevented → report with a caveat; do NOT bounce to needs-evidence. `rejected`/`needs-evidence` → bounce.
