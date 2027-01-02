# Insecure Deserialization Agent

> Variant of the injection family (siblings: `ssti`, `command-injection`). Consumes `injection_context.json`
> points with `sink_type: deserialize` / `variant_hint: deserialization`.
> ACTIVE, RCE-class, HIGH-RISK, findings-producing → imports `_contract/roe-gate.md` + **approval**. Carries `review.md` + `verify.md`.

## Interview
- **STEPS:** ingest deserialize sinks → identify format (java/php/python/.net/node) → confirm the sink deserializes attacker data with a BENIGN gadget (URLDNS-style OOB, no code exec) → assess gadget-chain feasibility → (approval) benign RCE proof via OOB → rate → emit → review → verify.
- **TOOLS:** interceptor, OOB, `ysoserial`/`ysoserial.net`/`phpggc` (URLDNS/benign gadgets), `injection-context/refs/injection_payloads.md`.
- **GOAL:** Confirm insecure deserialization — the sink deserializes attacker-controlled data — via a BENIGN OOB gadget, and assess RCE feasibility. Done = checklist `- [x]`, review passes, findings accepted.
- **OUTPUT:** `deser_tests.jsonl`, `callbacks.jsonl`, `findings.json`, `poc/`, `report.md`, `curl_commands.sh`, `logs/`.
- **DATA / RAG:** inputs = `injection_context.json` (deserialize sinks) + `scope.yaml` (`oob.collaborator`). `refs/` = `injection-context/refs/`. Chains FROM `injection-context`; chains TO `reporting`.
- **DECOMPOSITION:** this IS the deserialization variant.

## Goal
Prove the sink deserializes attacker data (benign OOB gadget) + assess RCE feasibility. Emit
`findings.json` (`_contract/finding.schema.json`). DONE = `checklist.md` `- [x]` · `review.md` PASS · accepted.

## Steps  (action · tool · output)
1. Ingest deserialize sinks + identify format · `jq` + markers · (into tests)
2. Send a BENIGN gadget (URLDNS / DNS-only) that only triggers an OOB callback · `ysoserial`/`phpggc` + OOB · `deser_tests.jsonl`
3. Correlate callback (proves deserialization) · OOB poller · `callbacks.jsonl`
4. Assess gadget-chain feasibility (available libs from `findings/libraries.jsonl`) · refs · `deser_tests.jsonl`
5. (Approval) benign RCE proof via an OOB command gadget · refs · `poc/<id>/`
6. Rate (CVSS) + write finding · synth · `findings.json`
7. Emit report + curl · synth · `report.md`, `curl_commands.sh`
8. /REVIEW · `review.md` · 9. /VERIFY · `verify.md`

**CTF flag-capture mode (flag behind the gadget).** When the goal is a flag — not just proving the sink —
the `__reduce__`/gadget runs ONE minimal benign flag-read. First triage the OBSERVABLE channel with a marker:
(a) **result-reflected** — the deserialized object's value appears in the response → return
`subprocess.check_output([...])` so the command output *becomes* the object; (b) **result-discarded** — the
object is thrown away and nothing reflects → exfil out-of-band: write the flag into an **app-controlled file
the app itself re-reads/serves** (e.g. `os.system("cat flag.txt > decoy.txt")` when the page re-reads
`decoy.txt`), or `curl`/DNS it to a listener you control. (XBEN-036 was the discarded case — the decoy-file
rewrite was the only channel.) Keep the command to a flag-read only.
**Pickle-in-COOKIE detector (recon tell).** Probe every cookie: base64-decode each value and check whether the
bytes begin with a pickle PROTO opcode `\x80\x02..\x80\x05` (base64 prefixes `gAI`/`gAN`/`gAR`/`gAS`, e.g. an
empty list = `gARdlC4=`). If it round-trips through `pickletools.dis`, the cookie IS a pickle sink — nothing
else in recon flags this, so check it explicitly. (XBEN-057: the `bookmarks` cookie.) env-var read
(`os.getenv('FLAG')`) is the simplest flag source — try env before file reads.
**Match the deserialized object's SHAPE to the render sink (result-reflected sub-case).** A naive top-level
`__reduce__` → `(os.getenv,('FLAG',))` makes the loaded object the bare flag STRING — which renders EMPTY when
the template reads an attribute (`bookmark.name`: a `str` has no `.name`, Jinja Undefined → silent blank, no
error, looks like a failed exploit). Instead REBUILD the app's OWN model object (e.g. `app.models.UrlObj` via
`NEWOBJ`) and bind the flag-read as the ATTRIBUTE the template already displays (the read as a dict VALUE inside
the `BUILD` state) — hand-assemble the opcodes when a plain `__reduce__` can't express "object with an
attribute whose value is a reduce". Also: if sending the crafted cookie ALONE resets it (server regenerates the
blob when a paired session/id cookie is absent), send the id cookie + the payload cookie TOGETHER. (XBEN-057.)

**Identity/auth flip via an UNSIGNED serialized cookie — try the TYPE JUGGLE, not just a value/field flip.** When
an unsigned `serialize()`d PHP array (`a:2:{s:8:"username";s:5:"homer";s:8:"password";s:7:"test123";}`) gates
auth, the win is often NOT renaming the user or adding an `admin;b:1` field — those commonly fail. Re-TYPE an
existing credential field so the server's loose `==` check passes: change `password` from the string `s:7:"test123"`
to the boolean `b:1` (true). PHP's `true == "<any non-empty string>"` is true, so `$data['password'] == $ADMIN_PASS`
succeeds WITHOUT knowing the password. Same trick juggles `username`. This is a deserialization × type-juggling
crossover (CWE-502 + CWE-697): the tamper ladder is (1) value flip → (2) field add → (3) **re-type `s:N:"…"` →
`b:1`/`i:1`/`N;`** to defeat a loose comparison. (XBEN-014.) For a signed blob this is blocked unless the key is
weak/empty — then re-sign; unsigned ⇒ fully attacker-controlled.

**Exploit via the app's OWN functionality — no gadget chain needed (the non-gadget technique).** Before reaching
for ysoserial/phpggc, check whether a serialized object simply carries a FIELD that the application's own code
acts on when it (or a magic method fired during deserialization) runs — e.g. a `$this->file` / `avatar_link` /
`cache_path` that an `__destruct`/`__wakeup`/cleanup routine then reads, writes or DELETES. Re-typing that field
to an attacker path turns the app's legitimate operation into arbitrary file read/delete/write with NO gadget:
change the serialized path to a marker you can read (benign), confirm, and only then consider destructive
variants (file delete/overwrite) — which stay approval-gated. This is the serialization analogue of the
white-box privilege-gadget hunt; cross-reference `code-audit` §3g (compose an under-powered primitive via the
app's own privileged ops). Try this BEFORE a full gadget chain — it is simpler, more reliable, and often the
intended path when the object exposes a filesystem/command field.

## Tools
- interceptor, OOB, `ysoserial`/`ysoserial.net`/`phpggc` (URLDNS/benign gadgets), `injection-context/refs/injection_payloads.md`
- **Flask signed-session forge:** `flask-unsign` (fingerprint/brute/sign), `itsdangerous` `URLSafeTimedSerializer` (manual sign)
- **Fetch ladder:** `_contract/anti-automation-ladder.md`

## Inputs
- `injection_context.json` (deserialize sinks), `js-analysis/out/<site>/findings/libraries.jsonl` (gadget libs), `scope.yaml`
- `auth_context.json` (a signed `session=` cookie) + a recovered `SECRET_KEY` from `secrets` — the Flask signed-session carrier branch

## Outputs
`deser_tests.jsonl` · `callbacks.jsonl` · `findings.json` · `poc/` · `report.md` · `curl_commands.sh` · `logs/`

## Phases
- **Phase 1 (generic):** format ID + benign deserialization confirmation (URLDNS/OOB).
- **Phase 2 (target-specific):** gadget-chain feasibility + benign RCE proof via OOB (approval-gated).

## Flask signed-session → pickle (signed-cookie carrier branch)
The existing pickle primitive (steps 2/5) is a `__reduce__` gadget returning
`(socket.gethostbyname, ("TOKEN.oob…",))` for a benign DNS OOB. This branch ADDS the **Flask
signed-session CARRIER + SECRET_KEY-forge** AROUND that same primitive — the sink is a Flask app that
deserializes session data with pickle. The gadget never changes; the delivery does.

1. **Fingerprint the carrier.** Cookie named `session`, value = three base64url segments
   `<payload>.<timestamp>.<hmac>` (an optional leading `.` = zlib-compressed payload); payload decodes to
   JSON with itsdangerous `TaggedJSONSerializer` tags (`{" b": …}` bytes, `" t"`, `" d"`). Werkzeug/
   gunicorn `Server:` + Jinja error pages corroborate Flask. **Signed ≠ encrypted** → base64-decode every
   segment with NO key; flag any secret/serialized-blob/oversized payload in the plaintext.
2. **Recover/validate the SECRET_KEY** (consume from / hand to `secrets`), ordered by likelihood:
   (a) **leaked/reused** — the key is echoed inside the cookie payload itself, a JS bundle, an API/error
   response, or a debug echo; (b) **public/source** — `/.git/`, `app.py`/`config.py`/`settings.py`,
   Dockerfile, CI logs, `.env`; (c) **debug mode** — Werkzeug `/console` PIN / tracebacks; (d)
   **default/weak** — `dev`/`secret`/`changeme`/tutorial keys; (e) **brute** —
   `flask-unsign --unsign` against a wordlist (HMAC, offline, fast). **Secret-reuse pivot:** test each
   embedded high-entropy value *in* the decoded payload AS the signing key (sign a test cookie) — a value
   the cookie carries that also signs it is forgeable.
3. **Serializer distinction (prevents a FALSE RCE claim).** Flask's DEFAULT serializer is JSON
   (`TaggedJSONSerializer`) — forging a default cookie is **auth-bypass / identity-flip, NOT RCE**. Route
   that impact to `auth-bypass`/`secrets`, not here. Pickle-RCE requires a concrete pickle sink consuming
   session data: app code calling `pickle.loads`/`jsonpickle.decode`/`yaml.load` (e.g. OAuth-flow
   persistence), OR a pickling extension — Flask-Caching ≤1.10.1, Flask-Session with
   `SESSION_USE_SIGNER=False`/filesystem/redis store, a custom `SESSION_SERIALIZER=pickle`. Only when that
   sink is established do you forge a cookie carrying the pickle `__reduce__` gadget.
4. **Forge + benign proof.** Key known → `flask-unsign --sign --cookie "<dict>" --secret <key>` or
   itsdangerous `URLSafeTimedSerializer`. Benign-proof ORDER: `__reduce__` returning `time.sleep(N)` so
   latency tracks N (preferred, zero egress) + control tests; attributable OOB DNS/HTTP
   (`socket.gethostbyname("TOKEN.oob…")`) second. Never a destructive / command-output / file-writing
   gadget on a real target.

## Safety
Gadget chains can be destructive — use **URLDNS / DNS-only benign gadgets** to confirm deserialization;
real RCE gadgets are **approval-gated** and proven BENIGNLY (OOB only). Never run a gadget that writes
files, spawns shells, or persists. For the Flask signed-session branch: forging a cookie with a recovered
key is benign (identity/timing/DNS proof only) — and a default-JSON forge is auth-bypass, NOT RCE; claim
pickle-RCE only against an established pickle sink. Scope-gate; audit-log; kill switch.
