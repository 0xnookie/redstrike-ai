# Edge-appliance surface — fingerprint, version pin, version-matched pre-auth CVEs (detection-first)

The edge-appliance agent owns internet-facing perimeter appliances: **VMware vCenter** and the common
**enterprise VPN gateways** (Ivanti/Pulse, Fortinet FortiGate SSL-VPN, Citrix NetScaler/ADC, Palo Alto
GlobalProtect). These carry the industry's most **mass-exploited pre-auth CVEs** — so this agent is strictly
**detection-first**: pin the build, map version→reachable pre-auth CVE, confirm BENIGNLY. **No exploit
primitive is ever fired here** — exploitation is deferred to `exploit-generator` (approval). A careless probe
can crash a gateway or trip real IR; respect rate limits and `no_dos`.

## 1. Fingerprint + version pin (≥2 independent signals)
Confirm product AND build from at least two of: login-portal markup / version string, product-specific path +
response, `Server` / `Set-Cookie` banner, favicon or static-asset hash, TLS cert CN/SAN, SDK/VAMI response.

### VMware vCenter Server
- Paths: `/ui/` (vSphere Client), `/sdk` (SOAP API), `/websso/`, VAMI `:5480`, `/clients.xml`, `/vsphere-client/`.
- Version/build: `/sdk` SOAP `RetrieveServiceContent` benign response, `/ui/` build string, cert CN
  (`vcenter.example.com`), `vmware-api-session` cookie.
- Headline CVEs: **CVE-2021-21972** (vSphere Client vCenter plugin unauth RCE, `/ui/vropspluginui/...`),
  **CVE-2021-21985** (vSAN plugin RCE), **CVE-2023-34048** (vCenter DCERPC out-of-bounds write, pre-auth).

### Ivanti Connect Secure / Pulse Connect Secure (VPN)
- Paths: `/dana-na/`, `/dana-cached/`, `/+CSCOE+/`, portal `welcome.cgi`. Version from portal assets / DSSIG.
- Headline CVEs: **CVE-2023-46805** (auth bypass) chained with **CVE-2024-21887** (command injection) →
  unauth RCE; **CVE-2025-0282** (stack overflow, pre-auth).

### Citrix NetScaler / ADC / Gateway
- Paths: `/vpn/`, `/vpn/index.html`, `/menu/neo`, `/nitro/v1/`, `/logon/LogonPoint/`. `Via`/`Set-Cookie`
  (`NSC_`) banners; version from the logon page / cert.
- Headline CVEs: **CVE-2019-19781** (path traversal `/vpn/../vpns/` → RCE), **CVE-2023-3519** (unauth RCE),
  **CVE-2023-4966 "CitrixBleed"** (session-token memory disclosure).

### Fortinet FortiGate (FortiOS SSL-VPN)
- Paths: `/remote/login`, `/remote/fgt_lang`, `/sslvpn/`. Portal version string + `Server` + favicon hash.
- Headline CVEs: **CVE-2022-40684** (admin auth bypass), **CVE-2023-27997** (SSL-VPN heap overflow, pre-auth),
  **CVE-2024-21762** (out-of-bounds write, pre-auth RCE).

### Palo Alto GlobalProtect (PAN-OS)
- Paths: `/global-protect/login.esp`, `/sslvpn/`, `/php/login.php`. Version from the portal / `Server`.
- Headline CVE: **CVE-2024-3400** (GlobalProtect command injection, pre-auth).

## 2. Surface enumeration (benign)
- Which portal/management surface is actually exposed (login portal vs full management UI/API vs SDK).
- Version-leaking banners / error pages / default portals (also a misconfig finding; de-dupe → `exposed-surface`).
- TLS posture (cert CN/SAN confirm the product + host) — benign read via `openssl s_client`.

## 3. Version → CVE (the specialization)
- Match the **exact build** to version-APPLICABLE **pre-auth** CVEs (affected range + the fixed build). Drop
  any CVE whose fixed build ≤ the detected build. Prefer KEV / actively-exploited status for prioritization.
- De-dupe: a generic web component (e.g. an embedded Apache/OpenSSL version) belongs to `cve-intelligence`,
  not here — this agent owns the appliance-core product.

## 4. Benign confirmation (the hard line)
- Confirm with **≥2 version signals + a safe behaviour/header differential**: e.g. a version-gated product
  path returns the benign fingerprint response that only the affected build serves, or a response header /
  body shape matches the affected build. This proves *the affected build is reachable* — it does NOT fire the
  bug.
- **Never** fire the exploit primitive: no auth-bypass token, no command-injection marker/OOB, no
  `/vpn/../vpns/` traversal to a secret, no CitrixBleed memory read, no CVE-2024-3400 injection. DoS-class
  CVEs are feasibility-only. The actual PoC is `exploit-generator` (approval-gated), against an accepted
  finding, on explicit authorization.

## 5. Routing
- Confirmed CVE exposure → `reporting` + (approval) `exploit-generator`.
- Exposed config / session artifact / secret → `secrets`. Generic file/VCS exposure → `exposed-surface`.
- Generic third-party component CVE → `cve-intelligence`.

## Output → `framework.json` / `cve_map.json` / `findings.json`
Product + build + signals (`framework.json`); version-matched pre-auth CVEs with reachability + patch-state
(`cve_map.json`); reachable exposures as findings (CVSS via `scripts/cvss.py` tempered by reachability/patch,
`potential_severity` when version-only, secrets redacted).
