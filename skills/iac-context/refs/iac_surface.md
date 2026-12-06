# IaC / serverless surface — source → reachable cloud-misconfig attack PATHS (white-box feeder)

The iac-context feeder reads authorized Infrastructure-as-Code / serverless source and derives candidate
**attack paths**: a declared primitive (an over-permissive grant, a public resource, an unauthenticated entry
point, a privileged workload, a bundled secret) that, if the live environment matches the declaration, hands an
attacker a concrete primitive. Each path is a **LEAD** routed to the executor that proves it against the running
environment — `cloud` (AWS/Azure/GCP), `k8s-attacks` (Kubernetes), or `secrets`. A parse hit is **never** a
finding: a static declaration cannot see an SCP / permission-boundary / deny-policy / WAF / absent network path
that neutralizes it, nor a drift between code and the deployed resource. **Read-only — never `plan`/`apply`/deploy.**

## 0. Artifact-type detection (route the parse set)
Detect by filename + content signature:
- **Terraform** — `*.tf`, `*.tf.json`, `*.tfvars`, `.terraform.lock.hcl`, a `provider "aws|azurerm|google"` block; state `*.tfstate` (treat as secret-bearing).
- **CloudFormation / SAM** — `*.yaml`/`*.json` with `AWSTemplateFormatVersion` or `Resources:`; SAM adds `Transform: AWS::Serverless-2016-10-31`.
- **AWS CDK / Pulumi** — a program (TS/Python/Go) importing `aws-cdk-lib` / `@pulumi/*` / `pulumi_*`; CDK also emits `cdk.out/*.template.json`.
- **Kubernetes manifests / Helm** — `kind:` + `apiVersion:` YAML docs; Helm `Chart.yaml` + `templates/`.
- **Serverless Framework** — `serverless.yml`/`serverless.yaml` with `provider:` + `functions:`.
- **ARM / Bicep** — `*.bicep`, or ARM `*.json` with `$schema` referencing `deploymentTemplate`.
Record `path` + `kind` + `provider` + a resource count into `iac_sources[]`.

---

## 1 · Over-permissive IAM → `cloud`
- **Terraform/CFN/SAM/CDK:** an IAM policy document with `Action = "*"` or `"<service>:*"` and/or `Resource = "*"`,
  an `Effect = "Allow"` with no `Condition`, an attached managed `AdministratorAccess`, a role `assume_role_policy`
  with a `Principal` of `"*"` (any-account trust).
- **Why it is a path:** a principal with wildcard actions/resources can read/modify arbitrary resources — the
  classic cloud-privesc root. A `"*"` trust policy is cross-account assumption.
- **Route → `cloud`.** Benign confirmation: enumerate the principal's EFFECTIVE permissions live (e.g. an
  `sts:GetCallerIdentity` + a read-only policy-simulate / `iam:GetPolicy`), never a mutating call — the live
  effective set may be narrowed by an SCP / permission boundary the IaC can't see.

## 2 · PassRole → `cloud`
- **Signatures:** `Action` includes `iam:PassRole` (especially with `Resource = "*"` or a broad role ARN), paired
  with a service that assumes the passed role (Lambda / EC2 / Glue / CodeBuild / ECS task role).
- **Why it is a path:** a lower principal that can pass a high-priv role to a service it controls escalates to
  that role — a top cloud-privesc primitive.
- **Route → `cloud`.** Confirm the pass TARGET exists and the caller can actually invoke the assuming service
  (benign describe-only); the detonation (launch + assume) is the `cloud` executor's gated step, not here.

## 3 · Public storage / bucket exposure → `cloud`
- **AWS:** `aws_s3_bucket_acl` = `public-read`/`public-read-write`, a bucket `Policy` granting `Principal: "*"`
  on `s3:GetObject`, a disabled/absent `aws_s3_bucket_public_access_block` (all four flags not `true`), an ACL
  grant to `AllUsers`/`AuthenticatedUsers`.
- **GCP:** an `google_storage_bucket_iam_member` with member `allUsers`/`allAuthenticatedUsers`.
- **Azure:** a storage container with `container_access_type = "container"`/`"blob"`.
- **Route → `cloud`.** Confirm an **anonymous** read of a list/HEAD (no object exfil) — the live bucket may have
  an account-level public-access-block that overrides the per-bucket setting.

## 4 · Unauthenticated function URL / API-gateway route → `cloud`
- **AWS:** `aws_lambda_function_url` with `authorization_type = "NONE"`; an API Gateway method / route with
  `authorization = "NONE"` / `authorization_type = "NONE"` / `api_key_required = false`; a SAM/Serverless event
  of type `HttpApi`/`Api` with no `Authorizer`.
- **Azure:** a Function with `authLevel: anonymous`.
- **GCP:** a Cloud Function / Cloud Run service with `allUsers` invoker binding (public invocation).
- **Why it is a path:** an unauthenticated entry point into application/back-office logic; also a reachable sink
  for the downstream web classes.
- **Route → `cloud`.** Confirm the route answers **unauthenticated** by a benign request (status + a body/shape
  differential), no state change; a downstream-detonating payload routes to its owning web class.

## 5 · Secrets in IaC vars / state / outputs → `secrets`
- **Signatures:** a hardcoded key/token/password in a Terraform `variable` default or `locals`, a value in a
  committed `*.tfvars`, a plaintext value in a committed `*.tfstate` (state stores resolved secrets), a
  CloudFormation `Parameter` default / `Outputs` value, a Serverless `environment:` literal, a k8s `Secret`
  `stringData`/base64 `data`, a hardcoded credential in a CDK/Pulumi program.
- **Route → `secrets`.** Record only a **fingerprint** (never the value); the secrets executor validates
  liveness/impact and redacts.

## 6 · Over-broad security-group / network rule → `cloud`
- **AWS:** an `aws_security_group`/`ingress` with `cidr_blocks = ["0.0.0.0/0"]` (or `::/0`) to a sensitive port
  (22 SSH, 3389 RDP, 3306/5432/1433/27017/6379 DB/cache, or `from_port = 0 / to_port = 0` = all); a NACL `Allow`
  from any.
- **Azure:** an NSG rule `source_address_prefix = "*"`/`"Internet"` to a sensitive port.
- **GCP:** a `google_compute_firewall` with `source_ranges = ["0.0.0.0/0"]` to a sensitive port.
- **Route → `cloud`.** Confirm the exposure actually reaches a live service (benign reachability check); the SG
  may front nothing, or a higher-layer firewall may block it.

## 7 · Privileged Kubernetes workload → `k8s-attacks`
- **Pod/container security context:** `privileged: true`, `allowPrivilegeEscalation: true`, `hostNetwork`/
  `hostPID`/`hostIPC: true`, a `hostPath` volume mounting the node filesystem, a capability add of `SYS_ADMIN`/
  `NET_ADMIN`/`ALL`, `runAsUser: 0` with no restriction.
- **RBAC:** a `ClusterRoleBinding` to `cluster-admin` for a service account, a Role/ClusterRole granting
  `verbs: ["*"]` on `resources: ["*"]`, `secrets` read across namespaces, `create pods`/`pods/exec`.
- **Service account:** `automountServiceAccountToken: true` on a workload with a broad bound role.
- **Why it is a path:** a privileged/hostPath pod is a node/container-escape primitive; a cluster-admin-bound SA
  token is cluster takeover.
- **Route → `k8s-attacks`.** Confirm the workload + the RBAC edge live (a benign `auth can-i`), never exec a
  container-escape here.

---

## Ranking (lead QUALITY for routing — never a severity claim)
- **high** — a declared primitive with no guard: `"*"` action+resource, a public ACL, `authorization = NONE`,
  `0.0.0.0/0` to SSH/RDP/DB, `privileged: true` / `cluster-admin`, a plaintext secret in state.
- **medium** — the primitive is present but conditional/parameterized (a variable-driven CIDR, a `Condition` on
  the IAM statement, a count/for_each gate) or scoped to one resource ARN.
- **low** — commented-out / in a disabled module / behind a feature flag likely off, or a narrow grant that only
  crosses a same-principal boundary.
The routed executor confirms or refutes every lead against the running environment regardless of rank.

## Routing (the whole point)
- IAM / PassRole / public-storage / unauth-function-URL+API-route / over-broad-network → `cloud`.
- Privileged workload / RBAC edge / exposed cluster service → `k8s-attacks`.
- A hardcoded secret in vars/state/outputs → `secrets` (fingerprint only).
Emit each as an `attack_paths[]` entry with `route`, `confidence`, a redacted `snippet`, a `rationale`, and a
benign `runtime_check` hint — then `routing[]` summarizes the per-executor fan-out.

## Benign confirmation is the EXECUTOR's job (the hard line)
This feeder NEVER touches the cloud/cluster. It states, per path, the benign check the routed executor should run
(`sts:GetCallerIdentity` / read-only policy simulate, an anonymous bucket HEAD/list, an unauthenticated
function-URL probe, a benign `kubectl auth can-i`) as a `runtime_check` HINT — a hint, not a command. The live
confirmation (and any gated detonation) belongs to `cloud` / `k8s-attacks` / `secrets`. Apply
`_contract/counterevidence.md`: a static declaration may be neutralized live (SCP / permission boundary / deny
policy / account public-access-block / absent network path / code-vs-deployed drift), so keep every path a
candidate until the executor proves it.

## Output → `iac_context.json`
`iac_sources[]` (artifact + kind + provider + resource count); `attack_paths[]` (file:line + misconfig class +
resource + provider + route + confidence + redacted snippet + rationale + runtime_check hint); `secret_candidates[]`
(fingerprint only); `routing[]` (per-executor fan-out). Validates against `_contract/iac_context.schema.json`.
