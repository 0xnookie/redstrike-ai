# IaC / Serverless Context (white-box attack-path feeder)

> RECON / white-box feeder. Given AUTHORIZED Infrastructure-as-Code / serverless source, parses the IaC
> declarations and derives **source → reachable cloud-misconfig attack PATHS**, then emits a ROUTED candidate
> map (`file:line` → misconfig class → the `cloud` / `k8s-attacks` / `secrets` executor that CONFIRMS it live).
> STATIC + read-only (never executes or applies the IaC) → honors `_contract/roe-gate.md`. Emits NO findings →
> `review.md` only. Output: `iac_context.json` (schema `_contract/iac_context.schema.json`). The orchestrator
> runs this ONLY when `scope.yaml` grants authorized IaC/serverless source access; a pure black-box run skips it.

## Interview
- **STEPS:** ingest IaC/serverless source (provided repo / fetched) → detect artifact types + provider → per-type declaration parse for the attack-path classes (over-permissive IAM · PassRole · public storage · unauthenticated function URL / API-gateway route · secrets in vars/state · over-broad security-group/network rule · privileged k8s workload) → rank each as a candidate PATH (declared-primitive = high, conditional/guarded = lower) → map each to the executor that can PROVE it against the running environment (`cloud` / `k8s-attacks` / `secrets`) → emit the ranked `attack_paths[]` + secret candidates → review.
- **TOOLS:** `rg`/grep (declaration patterns), structured parse of IaC docs (HCL / JSON / YAML via `jq`/`yq`), dependency-free text scan; secret VALUES redacted to fingerprints. Tool-first — `_contract/tooling.md`.
- **GOAL:** Turn authorized IaC/serverless source into a routed attack-PATH map — WHERE the over-permissive / public / unauthenticated / privileged declarations are and WHICH executor should confirm each against the live environment — so white-box cloud leads get PROVEN by the executors, never asserted from a parse hit. Done = checklist `- [x]`, review passes.
- **OUTPUT:** `iac_findings.jsonl`, `iac_context.json`, `summary.md`, `logs/`.
- **DATA / RAG:** inputs = authorized IaC/serverless source (`scope.yaml` source ref) — Terraform (`*.tf`/`*.tf.json`), CloudFormation / SAM templates (`*.yaml`/`*.json` + `Transform: AWS::Serverless`), AWS CDK / Pulumi program source, Kubernetes manifests + Helm charts, Serverless Framework (`serverless.yml`), ARM/Bicep. `refs/` = `iac_surface.md` (the per-type declaration → attack-path recipe). Chains FROM `scope` (IaC source ref) + `source-audit` (a repo already cloned white-box); chains TO `cloud` (IAM/storage/function-URL/network paths on AWS/Azure/GCP), `k8s-attacks` (privileged workload / RBAC / exposed service paths), `secrets` (secrets in IaC vars/state/outputs — value redacted). Each consumer reads `iac_context.json` as optional higher-confidence leads for its own live confirmation pass.
- **DECOMPOSITION:** n/a (white-box feeder). Black-box cloud recon → `host-discovery`/`osint` (`asset:cloud`); the runtime confirmation of every path here → `cloud`/`k8s-attacks`/`secrets`.

## Goal
Produce the routed IaC attack-path map (over-permissive / public / unauthenticated / privileged / secret-bearing
declarations → executors). DONE = `checklist.md` `- [x]` · `review.md` PASS (`iac_context.json` validates against
the schema).

## What do we want
- **Artifact types + provider** — what IaC/serverless the repo declares (routes the parse set + the provider)
- **Attack-path candidates** — `file:line` + the declared resource + the misconfig class it implies + the executor to route it to (a parse hit is a LEAD, not a finding). The classes:
  - **Over-permissive IAM** — wildcard `Action`/`Resource` (`"*"`), `*:*`, `AdministratorAccess`, broad `Allow` with no condition → `cloud` (confirm the principal's ACTUAL effective permissions live).
  - **PassRole** — `iam:PassRole` grants (especially `Resource: "*"`) that let a lower principal hand a high-priv role to a service → `cloud` (a privilege-escalation primitive — confirm the pass target).
  - **Public storage / bucket exposure** — S3 `acl = public-read`/`public-read-write`, a public bucket policy / disabled public-access-block, a public GCS/Azure blob container → `cloud` (confirm an anonymous read live).
  - **Unauthenticated function URL / API-gateway route** — a Lambda Function URL with `authorization_type = NONE`, an API Gateway method with `authorization = NONE` / `api_key_required = false`, an Azure Function `authLevel: anonymous` → `cloud` (confirm the route answers unauthenticated).
  - **Secrets in IaC vars/state** — a hardcoded key/token/password in a variable default, a `*.tfvars`, a committed state file, or an output → `secrets` (value redacted to a fingerprint; the live-check is the secrets executor's).
  - **Over-broad security-group / network rule** — `0.0.0.0/0` ingress to a sensitive port (22/3389/the DB ports), an NSG `Any`-source rule, an overly open firewall → `cloud` (confirm the exposure reaches a live service).
  - **Privileged k8s workload** — `privileged: true`, `hostNetwork`/`hostPID`/`hostPath`, a `cluster-admin` RoleBinding, an automounted default service-account token, `allowPrivilegeEscalation` → `k8s-attacks` (confirm the workload + RBAC live).
- **Ranked confidence** — a declared primitive with no guard is high; a conditional / parameterized / commented-out one is lower (lead QUALITY for routing, never a severity claim)
- **Secret candidates** — hardcoded keys/tokens in IaC vars/state/outputs (value redacted) → `secrets`
- **Routing** — executor hints so `cloud` / `k8s-attacks` / `secrets` fan out to prove each path live

## Steps  (action · tool · output)
1. Ingest + detect IaC/serverless artifact types + provider · `rg --files` + ext/signature map · (seed)
2. Per-type declaration parse for the attack-path classes (IAM / storage / function-URL / network / k8s / secrets) · `rg` + `jq`/`yq` + `refs/iac_surface.md` · `iac_findings.jsonl`
3. Secret candidates in vars/state/outputs (redact VALUES to fingerprints) · `rg` + redact · `iac_findings.jsonl`
4. Map each candidate → misconfig class → executor (`cloud` / `k8s-attacks` / `secrets`); rank confidence (declared-primitive = high, guarded/conditional = lower); dedupe · synth · (into context)
5. Attach a benign `runtime_check` hint per path (what the routed executor should run to confirm — a hint, never a command) · synth · `attack_paths[]`
6. Consolidate + validate vs schema · synth · `iac_context.json`
7. Emit summary · synth · `summary.md`
8. /REVIEW SKILL · `review.md`

## Tools
- `rg`/grep (declaration patterns per `refs/iac_surface.md`), `jq`/`yq` (structured HCL-JSON / YAML parse), text scan for secret candidates
- **Fetch ladder:** `_contract/anti-automation-ladder.md`

## Inputs
- authorized IaC/serverless source (`scope.yaml` source ref): Terraform · CloudFormation / SAM · CDK · Pulumi · Kubernetes manifests + Helm · Serverless Framework · ARM/Bicep
- `refs/iac_surface.md` (the per-type declaration → attack-path recipe)
- `_contract/counterevidence.md` (don't dismiss a real candidate — a guard may be invisible to a static parse) · `_contract/severity-calibration.md`

## Outputs
`iac_findings.jsonl` · `iac_context.json` · `summary.md` · `logs/`

## Phases
- **Phase 1 (generic):** artifact-type detection + per-type declaration parse for the attack-path classes.
- **Phase 2 (target-specific):** provider-aware ranking + executor routing + secret surface + benign runtime-check hints.

## Safety
**Read-only static review — NEVER execute, `plan`, or `apply` the IaC, and never deploy or mutate any cloud/cluster
resource from here.** White-box: requires authorized IaC/serverless source access (scope). A parse/grep hit is a
**CANDIDATE** to be confirmed by the routed executor (`cloud` / `k8s-attacks` / `secrets`) against the running
environment, not a finding on its own (no runtime proof here). A static declaration can't see a guard applied
elsewhere (an SCP, a permission boundary, a deny policy, a WAF, a network path that doesn't actually reach the
service), so a candidate is never promoted to a finding here — the executor's live confirmation is the proof.
Redact secret **values** to fingerprints (hand the live-check to `secrets`). Scope-gate; audit-log.
