# Credential-collection spine (authorized post-exploitation)
# In-scope, landed host, approval-gated. Collection is the step BEFORE the crack/guess: it gathers the
# material that refs/credential_access.md then cracks offline / tests within policy. Same ethos throughout:
# lowest-risk vector first, be EDR-aware, touch as little as possible, REDACT every value to a fingerprint,
# DELETE collected material afterward (record in cleanup.md), prove the exposure with ONE benign check — never
# mass-harvest. This is the twin of the linux-privesc / windows-privesc enumeration.md spine, for credentials.
# Goal: produce cred_enum.json (the surface map: what stores exist, where, reachable-how) + the redacted
# material that feeds cred_tests.jsonl — NOT a dump of plaintext secrets.

## Collection picker (lowest-risk -> highest-risk)
# 1. Read-only files already readable as the current user  (configs, .env, ~/.ssh, token caches)     LOW
# 2. Offline export of a local secret store you are authorized+privileged to read (hives, keyrings)   MED
# 3. Ticket / keytab / session-token material on disk (ccache, keytab, browser session)               MED
# 4. Live process memory (LSASS, agent sockets, core dumps)                                           HIGH — avoid unless approved
# Pick the lowest row that yields a provable exposure. STOP once ONE weak/recoverable credential is confirmed.

## 0. Before you collect — frame it
# - Confirm the host + store are in scope and that you hold the privilege the store requires (local admin /
#   SYSTEM / root). Collecting a store you cannot lawfully read is out of bounds even on an in-scope host.
# - Prefer OFFLINE: export the protected blob, carry it off-host, crack there. Online guessing is the
#   fallback and is lockout-first (see credential_access.md §1).
# - EDR awareness: memory-touching collection (LSASS) is the single most-flagged action. Catalogue its
#   feasibility; do not fire it on a production host without explicit approval. File/registry reads and
#   offline parsing are far quieter — reach for them first.
# - Record WHERE each item came from in cred_enum.json so the finding's reach can be rated honestly.

## 1. Linux — local hashes & on-disk secrets (read -> offline)
# /etc/shadow (needs root): `unshadow /etc/passwd /etc/shadow > h` -> OFFLINE crack (credential_access.md §2).
# SSSD / cached domain logons:   /var/lib/sss/db/   (cached creds -> offline).
# Session keyring / libsecret / gnome-keyring:   `secret-tool search --all`  (names first; values redacted).
# App secrets on the box:  grep -RIlEi 'password|secret|api[_-]?key|token|BEGIN .*PRIVATE KEY' /etc /opt /srv
#   /var/www 2>/dev/null — read the HIT, fingerprint it, do not echo the value into logs.
# SSH material:  ~/.ssh/ (id_*, config, known_hosts). Encrypted key -> `ssh2john id_rsa > h` -> offline.
# History / env:  ~/.bash_history, ~/.zsh_history, /proc/<pid>/environ (readable ones) often hold a pasted
#   password or token. REDACT.

## 2. Windows / AD — local secret stores (export hives OFFLINE, then delete)
# SAM + SYSTEM (local account NT hashes) and SECURITY (LSA secrets + DCC2 cached domain creds) live in the
# registry hives. The quiet path is backup-semantics export, then OFFLINE parse off-host — NOT live tooling:
#   reg save HKLM\SAM sam & reg save HKLM\SYSTEM system & reg save HKLM\SECURITY security   (needs admin)
#   # locked live files -> Volume Shadow Copy snapshot read, or SeBackup (see windows-privesc ext. C)
#   # off-host, offline: secretsdump.py -sam sam -system system -security security LOCAL
# DCC2 (service-account passwords, from SECURITY) -> hashcat -m 2100 (credential_access.md §2). DELETE the
# hives after parsing; keep ONLY redacted fingerprints. GPP cpassword / LAPS / DPAPI: windows-privesc ext. D/E.
# LSASS live memory (highest-risk, EDR-flagged): catalogue feasibility; do not dump on prod without approval.

## 3. Kerberos ticket & keytab material (capability-only)
# Tickets are CAPABILITIES, not crackables (unless roastable — then hand to ad-kerberos / -m 13100/18200).
# Linux ccache:   $KRB5CCNAME, /tmp/krb5cc_*   ->  klist to inventory (names only).
# Linux keytab:   /etc/krb5.keytab, app keytabs  ->  contains long-term keys; REDACT, treat as capability.
# Windows:        ticket material is in LSASS (§2 caveat) — inventory feasibility, do not harvest on prod.
# A recovered ticket/keytab is a reuse capability: hand to ad-lateral-movement UNDER APPROVAL, do not re-use it
# yourself beyond a single documented proof. See credential_access.md "ticket & token reuse".

## 4. Application / service credential files (read-only)
# Connection strings & app configs:  web.config, appsettings*.json, application*.yml/properties,
#   wp-config.php, settings.py, .env, docker-compose.yml, *.tfvars, k8s Secret manifests.
# CI / build secrets:  CI job logs, pipeline env, mounted secret files, .netrc, .git-credentials.
# These are the richest low-risk source on an app host. Read the file, fingerprint the secret, note the
# reach (what service it unlocks). A live DB/API cred here commonly reuses to another service (see §6 / the
# cross-protocol matrix).

## 5. Cloud & orchestration token caches (read-only -> ONE benign call -> hand off)
# ~/.aws/credentials, ~/.aws/sso/cache/, ~/.config/gcloud/, ~/.azure/, ~/.kube/config, ~/.docker/config.json.
# Read-only review; at most ONE benign identity call to prove the token is live (aws sts get-caller-identity /
# az account show / gcloud auth list), then REDACT and hand to the cloud / k8s skill. Never enumerate or move
# resources from here — that is the cloud skill's job under its own approval.

## 6. Browser & OS secret managers (names first, one proof)
# Browser logins: per-profile credential store (DPAPI / keychain / libsecret-protected). Enumerate the entry
#   NAMES to show exposure; decrypt ONE to prove it, fingerprint it, stop.
# macOS keychain: `security dump-keychain` lists items; `security find-generic-password` reads one.
# Windows Credential Manager / UWP PasswordVault: enumerate names; windows-privesc ext. D for the DPAPI path.

---
## Extended arsenal — handling discipline (applies to everything above)
# Redaction fingerprint: store `sha256:<first-12-hex>…len=<n>` (or a 4-char prefix + length) — enough to prove
#   you had it and to de-dupe, never enough to reconstruct. NEVER write a plaintext password / full hash /
#   private key / token into cred_enum.json, cred_tests.jsonl, poc/, report.md, or logs/.
# Delete checklist (record each in cleanup.md): exported hives (sam/system/security), *2john output files,
#   hashcat/john potfiles, any copied keytab/ccache, any gcore/minidump, wordlists you generated.
# NEVER (without separate approval): dump LSASS on a production host; mass-export a store ("all browser
#   creds", "every DCC2 hash") when ONE proof suffices; exfiltrate collected material off the engagement;
#   reuse a recovered REAL credential beyond the single documented proof.

## Extended arsenal — collection -> crack/guess hand-off (the feed contract)
# cred_enum.json  = the surface map, one record per store found:
#   {"store":"windows-sam","host":"<id>","reachable":"local-admin","privilege_held":true,"material":"nt-hash",
#    "count_available":N,"collected":false,"note":"export-offline"}
# cred_tests.jsonl = one record per guess/crack ATTEMPT or result, secrets redacted:
#   {"ts":"…","kind":"offline-crack","mode":13100,"input":"krbtgs","result":"cracked",
#    "credential":{"principal":"svc_web","secret_fp":"sha256:9f1c…len=11"},"reuse_scope":"host-local"}
#   {"ts":"…","kind":"online-guess","service":"ssh","attempts":3,"policy":"lockout=5/15m","result":"no-hit"}
# A collected-but-uncracked blob is an EXPOSURE note, not a confirmed credential — rate it as exposure until a
# secret is actually recovered and shown to work once.

## Extended arsenal — where plaintext hides even without a store (awareness)
# Memory / swap / core dumps, terminal scrollback & tmux/screen buffers, shell history, editor swap/undo files
# (.*.swp), log files that echo a POST body, clipboard managers, and backup archives. Awareness-level: note
# that plaintext may reside here; do not harvest memory/swap on prod — catalogue the risk in the finding.
