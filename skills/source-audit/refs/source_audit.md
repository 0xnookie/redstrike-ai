# Source audit — dangerous-sink grep arsenal + routing

White-box static review. Each hit is a **candidate** routed to the executor that proves it against the running
target. Read-only — never execute the source. Redact secret values; hand deps to `cve-intelligence`.

## Taint-reachability pass (run FIRST — reachability beats presence)
The grep passes below find sinks *wherever they appear*. The taint packs in `refs/taint/` only fire when attacker
**input reaches a sink unsanitized** — the difference between a scanner and a reachability-aware feeder. Run them
first and carry the result on each candidate (`taint.reachable`), then use grep to catch sinks the taint packs
don't model yet (Go/Ruby/Rust/C, and framework-specific sources).
```bash
semgrep --config skills/source-audit/refs/taint/ --json -o logs/semgrep-taint.json .   # PHP/Python/JS-TS/Java taint
```
- taint **reachable** (source→sink, unsanitized) → candidate `confidence: high`, `taint.reachable: true`
- sink grep found but **no** taint flow → `confidence: low`, present-but-unproven (still a lead — say so)
- flow broken by a **sanitizer** (`taint.sanitized: true`) → drop, or keep `low` with a note
See `refs/taint/README.md` for the rule contract and how to add a language.

## Cross-language first pass
```bash
semgrep --config auto --json -o logs/semgrep.json .     # security + language rulesets
rg -n --no-heading -S "(api[_-]?key|secret|token|password|BEGIN (RSA|EC|OPENSSH) PRIVATE KEY)" .   # secret candidates → secrets
# dependency manifests → cve-intelligence
rg --files -g '{package.json,package-lock.json,yarn.lock,requirements*.txt,Pipfile.lock,composer.lock,go.mod,Gemfile.lock,pom.xml,Cargo.toml}'
```

## JavaScript / TypeScript
```bash
rg -n "eval\(|new Function\(|setTimeout\(\s*['\"]|document\.write|\.innerHTML\s*=|insertAdjacentHTML|dangerouslySetInnerHTML" .   # → xss-dom / xss-reflected
rg -n "child_process|\.exec\(|execSync|spawn\(" .                      # → command-injection
rg -n "__proto__|constructor\s*\[|Object\.assign\(|_\.merge\(|\bmerge\(|setValue\(" .   # → prototype-pollution
rg -n "addEventListener\(\s*['\"]message|\.postMessage\(" .           # → xss-dom (postMessage)
rg -n "require\(\s*[^'\"]|import\(\s*[^'\"]" .                        # dynamic require → command/path
```
CWE-79 / CWE-94 / CWE-1321 (proto-pollution).

## Python
```bash
rg -n "pickle\.loads?|cPickle|yaml\.load\((?!.*SafeLoader)|jsonpickle" .   # → deserialization
rg -n "\beval\(|\bexec\(|__import__\(" .                               # → command-injection / ssti
rg -n "subprocess\.(call|run|Popen|check_output)\(.*shell\s*=\s*True|os\.(system|popen)\(" .   # → command-injection
rg -n "render_template_string|Template\(|Environment\(" .             # → ssti (Jinja)
rg -n "\.execute\(\s*[f\"'].*%|\+\s*request\.|cursor\.execute\(.*%" . # → sqli-*
rg -n "open\(\s*.*request\.|send_file\(|os\.path\.join\(.*request" . # → path-traversal-lfi
```
CWE-502 / CWE-94 / CWE-78 / CWE-89.

## PHP
```bash
rg -n "unserialize\(|__wakeup|__destruct|phar://" .                  # → deserialization
rg -n "\binclude(_once)?\s*\(|\brequire(_once)?\s*\(|fopen\(|file_get_contents\(" .   # → path-traversal-lfi / rfi
rg -n "\beval\(|assert\(|system\(|exec\(|passthru\(|shell_exec\(|popen\(|`" .   # → command-injection
rg -n "==[^=]|!=[^=]" .                                               # type juggling (triage) → auth-bypass/logic
rg -n "extract\(|\\\$\\\$|\bmysql_query\(|->query\(\s*[\"'].*\\\$" .  # mass-var / sqli → sqli-*
```
CWE-502 / CWE-98 / CWE-78 / CWE-697 (type juggling).

## Go
```bash
rg -n "template\.HTML\(|text/template" .                             # → xss (unescaped)
rg -n "exec\.Command\(|os/exec" .                                    # → command-injection
rg -n "fmt\.Sprintf\(.*(SELECT|INSERT|UPDATE|DELETE)|db\.(Query|Exec)\(\s*[\"'].*\+" .   # → sqli-*
rg -n "http\.Get\(|http\.NewRequest\(.*\+" .                         # → ssrf-*
```
CWE-79 / CWE-78 / CWE-89.

## Ruby
```bash
rg -n "YAML\.load\((?!.*safe)|Marshal\.load|Oj\.load" .              # → deserialization
rg -n "\.send\(|\.public_send\(|eval\(|system\(|%x\(|`|Open3" .      # → command-injection / logic
rg -n "render\s+inline:|ERB\.new\(" .                                # → ssti
rg -n "permit!|params\.require.*permit\s*\(\s*\)" .                  # mass assignment → idor/privesc
```
CWE-502 / CWE-78 / CWE-915 (mass assignment).

## Rust
```bash
rg -n "\.unwrap\(\)|\.expect\(|panic!\(" .                           # DoS on attacker input (triage)
rg -n "unsafe\s*\{|transmute|from_raw" .                             # memory-safety → exploit-dev/fuzzing
rg -n "Command::new\(|process::Command" .                            # → command-injection
```
CWE-248 / CWE-787.

## Java
```bash
rg -n "ObjectInputStream|readObject\(|XMLDecoder|readUnshared\(" .   # → deserialization
rg -n "Runtime\.getRuntime\(\)\.exec|ProcessBuilder\(" .            # → command-injection
rg -n "createQuery\(\s*[\"'].*\+|Statement.*executeQuery\(\s*[\"'].*\+" .   # → sqli-*
rg -n "DocumentBuilderFactory|SAXParserFactory|XMLReader" .         # → xxe-* (check FEATURE flags)
```
CWE-502 / CWE-78 / CWE-89 / CWE-611.

## C / C++
```bash
rg -n "\b(strcpy|strcat|sprintf|gets|scanf|memcpy|alloca)\(" .       # memory-safety → fuzzing / exploit-dev
rg -n "\bsystem\(|popen\(|execl?p?\(" .                              # → command-injection
rg -n "format.*%n|printf\(\s*[a-z]" .                                # format string → exploit-dev
```
CWE-120 / CWE-134 / CWE-78.

## Infrastructure-as-Code (Terraform / CloudFormation / Kubernetes & Helm manifests)
IaC is source too: a static misconfig in a `.tf` / CFN / k8s manifest is a candidate like any sink hit — grep it
here, then route it to the executor that PROVES it against the running account/cluster (`cloud` / `k8s-attacks`),
or to `code-audit` to confirm reachability white-box. A grep hit is a lead, never a finding. The three high-yield
classes: public exposure, over-broad IAM, and plaintext secrets.
```bash
# --- public exposure: a resource opened to the world ---
rg -n "0\.0\.0\.0/0|::/0" -g '*.tf' -g '*.tf.json' -g '*.yaml' -g '*.yml' -g '*.json' .   # SG/NSG/firewall any-source → cloud
rg -n "acl\s*=\s*\"public-read(-write)?\"|BlockPublicAcls\s*[:=]\s*false|ignore_public_acls\s*=\s*false" .   # public S3/bucket → cloud
rg -n "allUsers|allAuthenticatedUsers" -g '*.tf' -g '*.yaml' -g '*.yml' .                  # public GCS/IAM binding → cloud
rg -n "associate_public_ip_address\s*=\s*true|publicly_accessible\s*=\s*true|PubliclyAccessible\"?\s*[:=]\s*true" .  # public RDS/EC2 → cloud
rg -n "type:\s*LoadBalancer|hostNetwork:\s*true|nodePort:" -g '*.yaml' -g '*.yml' .        # exposed k8s service/host net → k8s-attacks
# --- over-broad IAM / RBAC ---
rg -n "\"Action\"\s*:\s*\"\*\"|\"Resource\"\s*:\s*\"\*\"|Effect\"?\s*[:=]\s*\"?Allow\"?.*\"\*\"" .   # wildcard IAM policy → cloud
rg -n "iam:PassRole|sts:AssumeRole|\*FullAccess|AdministratorAccess" .                     # privesc-prone grants → cloud
rg -n "verbs:\s*\[?\s*[\"']?\*|resources:\s*\[?\s*[\"']?\*|kind:\s*ClusterRoleBinding" -g '*.yaml' -g '*.yml' .   # wildcard RBAC → k8s-attacks
rg -n "privileged:\s*true|allowPrivilegeEscalation:\s*true|runAsUser:\s*0|hostPID:\s*true|hostPath:" -g '*.yaml' -g '*.yml' .   # pod escape surface → k8s-attacks / container-escape
# --- plaintext secrets in IaC ---
rg -n "(password|secret|api[_-]?key|access[_-]?key|token|private[_-]?key)\s*[:=]\s*[\"'][^\"'$\{]{6,}" -g '*.tf' -g '*.tf.json' -g '*.yaml' -g '*.yml' -g '*.json' .   # hardcoded → secrets (redact)
rg -n "kind:\s*Secret" -A4 -g '*.yaml' -g '*.yml' . | rg -n "stringData:|data:"            # k8s Secret with inline value → secrets
rg -n "user_data\s*=|metadata_startup_script\s*=" -g '*.tf' .                              # creds often baked into bootstrap → secrets
# --- encryption / logging / TLS disabled (posture) ---
rg -n "encrypted\s*=\s*false|encryption\s*=\s*\"?none|StorageEncrypted\"?\s*[:=]\s*false|enable_key_rotation\s*=\s*false" .   # → cloud (posture note)
rg -n "insecure\s*=\s*true|skip_verify\s*=\s*true|minimum_protocol_version\s*=\s*\"TLSv1(\.0|\.1)?\"" .   # weak TLS → tls-attacks
```
CWE-16 / CWE-284 (misconfig) · CWE-732 (over-broad perms) · CWE-798 (hardcoded creds) · CWE-269 (privesc grant).
- **Default-module caveat (don't over-flag):** a provider/module DEFAULT or a variable-driven value is not a
  misconfig on its own — a `0.0.0.0/0` guarded by a `var.allowed_cidrs` default, or a secret pulled from a
  variable/Vault data source, is safe. Record the hit + whether the value is a literal or a reference, and let
  `cloud`/`k8s-attacks`/`code-audit` confirm the EFFECTIVE value against the deployed account.
- Routing: public-exposure + over-broad IAM + encryption/posture → `cloud` (confirm against the live account);
  k8s manifest/RBAC/pod-security → `k8s-attacks` (confirm with `can-i` + a benign action) or `container-escape`;
  a hardcoded secret value → `secrets` (validate live, redacted); a reachable-from-the-app misconfig → `code-audit`.
  Emit each as a candidate with `category: iac-misconfig` + the specific `route` so the executor proves it live.

## Routing table (candidate → executor)
| Sink pattern class | Route to |
|---|---|
| HTML/DOM write, template unescaped | `xss-dom` / `xss-reflected` / `xss-stored` |
| native deserializer (pickle/unserialize/ObjectInputStream/Marshal/YAML) | `deserialization` |
| shell/exec/command builder | `command-injection` |
| template engine eval | `ssti` |
| string-built SQL | `sqli-inband` / `sqli-blind` |
| include/open on user path | `path-traversal-lfi` |
| proto-pollution merge/assign | `prototype-pollution` |
| XML parser w/o hardening | `xxe-inband` / `xxe-blind` |
| server-side fetch on user URL | `ssrf-inband` / `ssrf-blind` |
| mass assignment / permit! | `idor` / `privesc` |
| memory-unsafe / format string | `fuzzing` / `exploit-dev` |
| hardcoded secret | `secrets` (value redacted) |
| pinned dependency version | `cve-intelligence` / `supply-chain` |
| IaC public exposure / over-broad IAM / encryption-off (Terraform/CFN) | `cloud` (confirm live) / `code-audit` |
| k8s manifest / wildcard RBAC / privileged pod | `k8s-attacks` / `container-escape` |
| plaintext secret in IaC (`.tf`, k8s Secret, user_data) | `secrets` (value redacted) |

Emit each candidate into `source_findings.jsonl` (`file`, `line`, `language`, `pattern`, `category`, `route`,
redacted `snippet`) and consolidate the routed map + `routing[]` into `source_context.json`. The executor then
PROVES it against the running target — a grep hit alone is never a finding.
