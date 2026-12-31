# Credential access reference (authorized testing)
# Offline cracking only; online guessing is rate-limited + lockout-aware. REDACT every real secret to a
# fingerprint. Benign proof = ONE weak/test credential. Delete collected hash material afterward.

## 1. Online guessing (rate-limited, lockout-aware — policy FIRST)
Read the account-lockout / rate policy before any attempt; keep attempts well under the threshold and
spread over time. `hydra` / `medusa` support the common services (SSH, FTP, RDP, SMB, HTTP form,
databases). For an HTTP login, model the success/failure condition on the app's own response string.
Prefer a tiny, targeted list (known-weak defaults + a handful of policy-shaped guesses) over bulk spraying.
On AD, do policy-first spraying (one password across users, spaced) — never iterate many passwords per user.

## 2. Offline hash cracking
Identify the hash type first (`name-that-hash` / `hashid`). Then crack with `hashcat` or `john`, escalating:
wordlist → wordlist+rules → mask → targeted.

Common `hashcat` modes (reference):
| mode | hash |
|---|---|
| 0 | MD5 |  100 | SHA1 |  1400 | SHA256 |  1700 | SHA512 |
| 1000 | NTLM |  3200 | bcrypt |  1800 | sha512crypt |  500 | md5crypt |
| 13100 | Kerberos TGS-REP (RC4) |  18200 | Kerberos AS-REP |  5600 | NetNTLMv2 |  2100 | DCC2/MsCache2 |
| 22000 | WPA-PBKDF2/PMKID |  16500 | JWT |

Rules: `best64.rule` first, then `OneRuleToRuleThemAll`. Masks: `?u?l?l?l?l?d?d?s` style for policy-shaped
passwords. `john --format=<fmt> --wordlist=<w> --rules`. Keep a cracked value only as a fingerprint.

## 3. Credential stores on a landed host (authorized)
On an authorized, in-scope host you may review credential stores to show exposure. Techniques (described,
not scripted here): dumping the local account database / cached logon secrets, reading the directory
database on a domain controller, reading OS credential vaults, and recovering keys/tokens from user
profiles. Use the standard tooling for the platform; **redact** everything recovered, demonstrate the
exposure with a single benign proof, and delete any dumped material (record in `cleanup.md`). This step is
approval-gated and must stay within the engagement's host scope.

## 4. Benign proof + hygiene
Prove exactly ONE weak/recovered credential (authenticate once with it, or match it to a known test
account). Store secrets as fingerprints (e.g. a hash prefix + length), never plaintext. Rate the finding by
what the credential unlocks (reuse across hosts/services, privilege). Hand confirmed creds to
`ad-lateral-movement` only under approval. Delete wordlists/hash files you created.

---
## Extended arsenal — hashcat mode reference (expanded)
Identify the hash first (`name-that-hash` / `hashid`), then pick the mode. Crack is OFFLINE; recover ONE
proof credential, store it REDACTED, then delete the hash file + potfile.

Windows / Active Directory:
| mode | hash | mode | hash |
|---|---|---|---|
| 1000 | NTLM | 3000 | LM |
| 5500 | NetNTLMv1 | 5600 | NetNTLMv2 |
| 13100 | Kerberos TGS-REP RC4 (Kerberoast) | 18200 | Kerberos AS-REP (RC4) |
| 19600 | Kerberos TGS-REP AES128 | 19700 | Kerberos TGS-REP AES256 |
| 1100 | Domain Cached Creds (DCC / MS-Cache v1) | 2100 | Domain Cached Creds 2 (DCC2 / MS-Cache v2) |

*nix / generic / KDF:
| mode | hash | mode | hash |
|---|---|---|---|
| 0 | MD5 | 100 | SHA1 |
| 1400 | SHA256 | 1700 | SHA512 |
| 500 | md5crypt ($1$) | 400 | phpass / WP / Joomla |
| 7400 | sha256crypt ($5$) | 1800 | sha512crypt ($6$) |
| 3200 | bcrypt ($2*$) | 8900 | scrypt |
| 34000 | argon2 (recent builds — verify: `hashcat --help \| grep -i argon`) | | |

Archives / documents / managers:
| mode | hash | mode | hash |
|---|---|---|---|
| 13400 | KeePass 1/2 (.kdb/.kdbx) | 11600 | 7-Zip |
| 13600 | WinZip AES | 17200/17210/17220/17225 | PKZIP variants |
| 12500 | RAR3-hp | 13000 | RAR5 |
| 9400 | Office 2007 | 9500 | Office 2010 |
| 9600 | Office 2013/2016/2019 | 9700-9810 | legacy Office 97-2003 (RC4) |
| 10400 | PDF 1.1-1.3 | 10500 | PDF 1.4-1.6 |
| 10600 | PDF 1.7 L3 | 10700 | PDF 1.7 L8 (Acrobat X) |

Disk / OS / keys / directory:
| mode | hash | mode | hash |
|---|---|---|---|
| 14600 | LUKS (newer builds split into 29511-29543) | 16700 | FileVault 2 / APFS |
| 7100 | macOS 10.8+ (PBKDF2-SHA512) | 22911-22951 | SSH private key (sub-mode by cipher) |
| 111 | {SSHA} LDAP (SSHA-1, base64) | 1411 | {SSHA256} |
| 1711 | {SSHA512} | 16500 | JWT (HS*) |
| 22000 | WPA-PBKDF2 / PMKID | | |

---
## Extended arsenal — john the ripper format notes
```
# john uses NAMED formats (not numeric). List then crack:
john --list=formats | tr ',' '\n' | grep -i <keyword>
john --format=netntlmv2 --wordlist=<w> --rules=best64 hashes.txt
john --format=krb5asrep ...      # AS-REP          john --format=krb5tgs ...   # Kerberoast
john --format=NT ...  (NTLM)     john --format=mscash2 ...   # DCC2
# Extractors ("*2john") turn a protected file into john/hashcat input — REDACT & delete the file after:
zip2john a.zip > h   ;  rar2john a.rar > h  ;  7z2john.pl a.7z > h
office2john doc.docx > h  ;  pdf2john.pl f.pdf > h  ;  keepass2john db.kdbx > h
ssh2john id_rsa > h  ;  luks2john disk.img > h  ;  bitlocker2john -i disk.img > h
john --show hashes.txt            # recover after a crack; keep ONLY a fingerprint, then delete h + potfile
```

---
## Extended arsenal — rule + mask escalation strategy
```
# Escalate cost gradually; STOP as soon as ONE proof credential is recovered.
# 1) Fast wordlist pass:
hashcat -m <mode> h.txt <wordlist>
# 2) Wordlist + rules (cheap, high yield):
hashcat -m <mode> h.txt <wordlist> -r rules/best64.rule
hashcat -m <mode> h.txt <wordlist> -r rules/<large-ruleset>.rule        # bigger ruleset = more time
# 3) Targeted masks for policy-shaped passwords:
hashcat -m <mode> h.txt -a 3 '?u?l?l?l?l?l?d?d?s'                       # Upper+5lower+2digit+symbol
hashcat -m <mode> h.txt -a 3 '<Company>?d?d?d?d'                         # company name + 4 digits
hashcat -m <mode> h.txt -a 6 <wordlist> '?d?d?s'                         # hybrid: word + suffix
# 4) Custom charsets / keyspace shaping:
hashcat -m <mode> h.txt -a 3 -1 '?u?l' '?1?l?l?l?l?d?d!'
# Benign discipline: OFFLINE on authorized material; recover ONE proof; record REDACTED; delete hash file +
# potfile (cleanup.md).
```

---
## Extended arsenal — host credential-store locations (where to look -> redact everything)
Descriptive map only. Use the PLATFORM'S OWN standard tooling, require the proper authorization/privilege,
REDACT every value to a fingerprint, and prove exposure with ONE benign check — do NOT mass-dump.

| Store | Where it lives | Retrieve with | Handling |
|---|---|---|---|
| Local accounts (SAM) + system secrets (LSA) | registry hives (SAM/SECURITY/SYSTEM) | OS's standard secrets tooling; needs local admin/SYSTEM | redact; single-proof, no bulk export |
| Live logon secrets | LSASS process memory (in-memory only) | standard, EDR-aware tooling; highly sensitive | avoid touching memory unless approved; demonstrate, don't harvest |
| Cached domain logons (DCC2) | SECURITY hive | export -> OFFLINE crack (-m 2100) | redact; delete material after |
| Windows stored creds / DPAPI blobs | Credential Manager / Vault; master keys under the user profile | standard DPAPI/vault tooling | redact; one proof |
| Browser credentials | per-profile credential store (DPAPI/keychain-protected) | the browser's own credential tooling | redact; one proof |
| SSH keys / config | `~/.ssh/` (id_*, config, known_hosts) | read-only review; encrypted keys -> OFFLINE crack | redact passphrases |
| Linux secret service | session keyring / libsecret / gnome-keyring | `secret-tool` (standard) | redact |
| macOS keychain | `login.keychain-db` | `security(1)` (standard) | redact |
| Local *nix hashes | `/etc/shadow` (root) | read -> OFFLINE crack (`unshadow`) | redact |
| Cloud CLI token caches | `~/.aws/credentials`, `~/.aws/sso/cache`, `~/.config/gcloud/`, `~/.azure/` | read-only review | redact; ONE benign identity call max -> hand to cloud skill |
| Kube config | `~/.kube/config` (tokens/certs) | read-only review | redact; hand to k8s skill |
| Git / registry creds | `~/.git-credentials`, `~/.netrc`, `~/.docker/config.json` | read-only review | redact |
| CI / env secrets | environment variables, CI job logs, `.env`, mounted secret files | read-only review | redact; note exposure |
| Memory / swap / core dumps | process memory, swap, crash dumps | awareness-level | don't harvest; note that plaintext may reside here |

---
## Extended arsenal — online-guessing service matrix (lockout-safe)
```
# POLICY FIRST — read lockout/rate limits; keep attempts WELL under threshold; spread over time; use a tiny
# targeted list (known defaults + a few policy-shaped guesses), NOT bulk. Prefer ONE password across users.
hydra -L users.txt -p '<OneGuess>' -t 4 -W 5 <service>://<t>        # one password, many users; slow, few threads
hydra -l <user> -P tiny.txt -t 1 ssh://<t>                          # a HANDFUL of guesses only
# HTTP form — model success/failure on the app's OWN response string:
hydra -L u.txt -p '<OneGuess>' <t> http-post-form "/login:user=^USER^&pass=^PASS^:F=Invalid credentials"
medusa -h <t> -U u.txt -p '<OneGuess>' -M <module> -t 1            # medusa equivalent (one password sweep)
```

| Service | hydra module | medusa module | lockout note |
|---|---|---|---|
| SSH | `ssh` | `ssh` | key-auth may bypass; still rate-limited |
| FTP | `ftp` | `ftp` | often no lockout — still go slow |
| RDP | `rdp` | `rdp` | AD lockout applies — prefer policy-first spray |
| SMB | `smb` | `smbnt` | HIGH lockout risk — prefer `nxc` policy-first spray |
| HTTP basic | `http-get` / `http-head` | `http` | app/WAF rate limits |
| HTTP form | `http-post-form` / `https-post-form` | `web-form` | model on response string |
| LDAP | `ldap2` / `ldap3` | — | AD lockout applies |
| MSSQL | `mssql` | `mssql` | SQL + AD lockout |
| MySQL | `mysql` | `mysql` | — |
| PostgreSQL | `postgres` | `postgres` | — |
| VNC | `vnc` | `vnc` | often blacklists on fails |
| SMTP/POP3/IMAP | `smtp`/`pop3`/`imap` | `smtp`/`pop3`/`imap` | provider throttling |
| SNMP | `snmp` | `snmp` | community-string guessing, go slow |
| Telnet | `telnet` | `telnet` | slow; banner-based success |

Benign close-out: confirm exactly ONE weak credential (authenticate once), store it as a fingerprint, and
delete the lists/logs you created (record in `cleanup.md`).

---
## Extended arsenal — hash identification fast path (name the format BEFORE you pick a mode)
Cracking the wrong mode wastes the whole budget. Identify first, then map to the table above.
```
name-that-hash -t '<hash>'            # best single-hash identifier (ranked guesses)
hashid -m '<hash>'                    # prints the hashcat -m for each candidate
hashcat --identify h.txt              # hashcat's own guess for a file of hashes
```
Shape cues when a tool is unavailable:
- `$1$`=md5crypt(500) · `$5$`=sha256crypt(7400) · `$6$`=sha512crypt(1800) · `$2[aby]$`=bcrypt(3200) ·
  `$y$`/`$7$`=yescrypt/scrypt · `$argon2`=argon2(34000).
- 32 hex = MD5(0) **or** NTLM(1000) — context decides (a Windows SAM line `user:RID:LM:NT:::` -> the NT half
  is 1000); 40 hex = SHA1(100); 64 hex = SHA256(1400); 128 hex = SHA512(1700).
- `$krb5tgs$23$`=Kerberoast RC4(13100) · `$krb5asrep$23$`=AS-REP(18200) · `$krb5tgs$17/18$`=AES(19600/19700).
- `user::DOMAIN:...`=NetNTLMv2(5600) · `$DCC2$`/`$mscash2$`=DCC2(2100) · `{SSHA}`=LDAP SSHA(111) ·
  `$pbkdf2-sha256$`=Django/PBKDF2 · leading `$P$`/`$H$`=phpass/WP/Joomla(400) · three dot-separated b64 = JWT(16500).
Record the identified type in `cred_tests.jsonl` so a failed crack is "wrong budget", not "uncrackable".

## Extended arsenal — ticket & token reuse (capability-only; NOT a crack)
Some material is used by REPLAY, not by cracking: a Kerberos TGT/TGS, an NTLM hash (pass-the-hash), a session
cookie (pass-the-cookie), a cloud/OAuth/API bearer token. These are CAPABILITIES — treat each like a
recovered credential: confirm exactly ONE benign proof that it is live, store it REDACTED, then STOP.
| Material | Benign proof it is live | Hand-off (under approval) | Never |
|---|---|---|---|
| NTLM hash | one authenticated read on ONE in-scope host (`nxc smb <h> -u u -H <hash>` → a benign `whoami`) | ad-lateral-movement | spray the hash across the estate |
| Kerberos TGT/TGS (ccache) | `klist` shows it valid; ONE benign authenticated action | ad-lateral-movement | mint/alter tickets; reuse beyond the proof |
| Keytab | derive that it authenticates once | ad-lateral-movement | long-term reuse |
| Session cookie | replay once → the victim's own authenticated view returns (read-only) | the owning web class | act as the victim beyond a read |
| Cloud/OAuth/API token | ONE identity call (`sts get-caller-identity` / token introspection) | cloud / the API skill | enumerate or move resources |
Rate by what the capability reaches (one host vs domain vs tenant). A replayed capability that changes state
belongs to the class that owns that action, under that class's approval — credential-access proves it is LIVE,
it does not operate it.

## Extended arsenal — cross-protocol credential-reuse matrix (the pivot)
People reuse one password everywhere; a credential recovered in one place is the key to a DIFFERENT service.
Once you have ONE recovered credential (user+secret, or a hash), map where it is LIKELY to reuse, then prove
exactly ONE reuse benignly (authenticate once, read one benign thing), store it redacted, and hand the rest to
the owning skill under approval — never bulk-spray a recovered real credential.
| Recovered on | Try next (common reuse) | Benign one-shot proof |
|---|---|---|
| Web/app (config, `/source` leak, `.git`) | SSH on another port, DB, admin panel, VPN | `ssh -p <port> u@host` → read the flag/loot (SKILL.md step 5 askpass trick) |
| SSH / shell | sudo (`sudo -l`), DB sockets, the same user in AD, mail | one benign command as the reached principal |
| Local Windows account | SMB/RDP/WinRM on peer hosts, the same name in the domain | one authenticated `whoami` on ONE peer |
| Service account (DCC2 / Kerberoast) | the service it runs + SMB/SQL as that account | one benign authenticated action |
| DB credential | the DB, then app admin reusing the same secret, cloud if it is an IAM DB auth | one read-only query / one identity call |
| Cloud/API token | the cloud control plane, CI, container registry | ONE identity call → hand to cloud |
Spray discipline when testing reuse of ONE secret across many hosts/users: policy-first (read lockout),
one secret at a time, spaced, well under threshold — this is the §1 online-guessing discipline applied to a
KNOWN secret. Log every reuse attempt in `cred_tests.jsonl` with its `reuse_scope`.
