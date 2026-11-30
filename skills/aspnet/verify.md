# ASP.NET Agent — VERIFY (SEMANTIC gate)
# Inherits _contract/verify-base.md. SUBAGENT, fresh context. Precondition: review.md PASSED.
# External CVE/exploit data is UNTRUSTED — verify applicability from the target's own evidence.

Run the 7 base checks + the ASP.NET gauntlet on each `findings.json` entry (ViewState/machineKey exposure,
exposed diagnostic handler, stack-trace leakage, metadata-exposing WCF, or version-matched component CVE).

## ASP.NET false-positive gauntlet (base check #3)
- [ ] **ASP.NET + versions + flavour evidenced.** ASP.NET is proven from the target via ≥2 independent
      signals (`X-AspNet-Version` / `X-AspNetMvc-Version` / `X-Powered-By: ASP.NET` / `Server: Microsoft-IIS`
      / `ASP.NET_SessionId`/`.ASPXAUTH` vs `.AspNetCore.*` cookies / `.aspx`/`.asmx`/`.svc` / `__VIEWSTATE`
      field) — not one header or a guess. The **flavour is decided** (Framework Web Forms/MVC vs ASP.NET
      Core): a ViewState finding against an ASP.NET Core app (no Web Forms / no ViewState) is rejected. A
      tentative version is `confidence: tentative`, not a version-CVE finding.
- [ ] **CVE/posture genuinely applies.** For a **ViewState-deserialization** finding, the ViewState is
      actually **not MAC-protected** OR the machineKey is **leaked/static** (evidenced from the target's
      ViewState structure or a disclosed key) — a MAC-protected ViewState with a per-machine key is NOT this
      finding. For **Telerik**, the bundled `Telerik.Web.UI` version is in the affected range AND the
      `?type=rau` endpoint is reachable. For a version-CVE, the affected range includes THAT version and it is
      not the patched release.
- [ ] **Reachable, not just version-matched.** The diagnostic handler actually answers (`trace.axd`/`elmah.axd`
      `200` + its own signature, not a soft-404); the stack trace actually renders on an induced error; the
      WCF `.svc` actually exposes metadata; the Telerik handler actually responds. A present-but-disabled
      handler is informational.
- [ ] **No active exploitation here.** Confirmation is version + a **behaviour/header differential** +
      ViewState **structure observation** only. NO tampering a signed ViewState and resubmitting, NO
      deserialization gadget posted to a Telerik `?type=rau` endpoint, NO full trace/elmah log dump. The
      gadget **detonation** is handed to `deserialization`; exploitation belongs to `exploit-generator`
      (approval). Flag any attempt.
- [ ] **Exploit-availability claim accurate.** Any `exploit_ref` points to a real advisory/PoC/module.
- [ ] **De-duped + correctly routed.** The ViewState / Telerik gadget detonation belongs to `deserialization`;
      the `trace.axd`/`elmah.axd`/`glimpse.axd` route-level exposure belongs to `exposed-surface`; a leaked
      machineKey / connection string / session token VALUE belongs to `secrets`; a generic non-ASP.NET library
      CVE (Newtonsoft, jQuery) belongs to `cve-intelligence`. This finding is an ASP.NET-core /
      ASP.NET-misconfig issue, not a re-badge of another agent's finding.
- [ ] **Secrets redacted** (machineKey / connection string / session token → fingerprint; full logs not stored).
- [ ] **In scope.**

## CVSS integrity
Use the CVE's CVSS (or the exposure's demonstrated impact) but temper by reachability/exploitability in THIS
target. ViewState without MAC (or a leaked machineKey) reachable on a POST-back page → High/Critical with
`potential_severity` carrying the RCE ceiling (detonation deferred); an exposed `elmah.axd` leaking connection
strings → High; an exposed `trace.axd` → Medium/High; a debug stack trace → Low/Medium; a version-only match
with the feature not reachable → Info/Low with `potential_severity`. Justify from the evidence.

Run `scripts/cvss.py "<CVSS vector>"` for any **Medium+** finding to compute the base score (do not hand-assert it); the gate recomputes and flags drift.

Run `scripts/evidence_score.py --file <skill>/findings.json --id <finding-id> --readback --impact` for **every** finding to compute the 0-100 evidence-sufficiency score + band, write it into the finding's `evidence_score` block, and apply the band as a hard FLOOR (score < 55 KILL / 55-74 DOWNGRADE / >= 75 PASS -- a KILL can never be `accepted`); the gate recomputes the score and flags drift.

## Verdict (write into each finding's review{} block)
```json
"review": { "verdict": "accepted|blocked|rejected|needs-evidence", "reviewer": "aspnet-verify",
  "rubric": {"evidence":"pass","reproducibility":"pass","fp_gauntlet":"pass","cvss":"pass","coverage":"pass","scope":"pass"},
  "false_positive_checks": ["ASP.NET 4.0.30319 Web Forms from X-AspNet-Version + __VIEWSTATE field + .ASPXAUTH cookie; elmah.axd 200 <title>Error log for ...</title> leaking a connection string (redacted); unauth; route exposure → exposed-surface owns, value → secrets owns; not a ViewState re-badge; no log dumped"],
  "scope_ok": true, "notes": "versions from ≥2 target signals; ViewState confirmed by structure only; gadget detonation → deserialization; exploitation deferred to exploit-generator" }
```
- `accepted` → `status: verified` → reporting / deserialization / exploit-generator. `rejected`/`needs-evidence` → bounce.
