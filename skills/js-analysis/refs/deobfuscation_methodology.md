# JS deobfuscation + identifier recovery methodology
# Our-own AST-safe un-minification playbook for js-analysis steps 5-7.
# Goal: turn `a,b,n,t,e` back into readable names WITHOUT changing semantics, so every
# downstream consumer of `beautified/` (xss-dom taint, content-discovery wordlist, secrets,
# source-audit, cve-intelligence) reads meaningful code. Read-only: we transform our LOCAL
# analysis copy, never the target.

## Precedence ladder (do them in this order — cheaper + more truthful first)
1. **Source maps first (free ground truth).** If step 3 restored original sources from a
   `.map` / `sourceMappingURL` / webpack `sourcesContent`, those are the REAL names + file
   tree — skip the rename pass for those files. A recovered map beats any model guess.
2. **Structural deobfuscation (semantics-preserving transforms).** Reverse the *structure*
   before naming: webpack unbundle (`webcrack`), then — only when the bundle is genuinely
   obfuscated — string-array / decoder inlining, proxy-function inlining, control-flow
   unflattening (switch-dispatcher → structured blocks), constant folding, and
   opaque-predicate + dead-code elimination. These REVERSE transforms; they do not invent names.
3. **Identifier rename (recover meaning).** Only after 1-2, run the AST-safe rename pass
   below to restore human-readable identifier names on whatever is still minified.

Keep the three passes SEPARATE — compose, don't conflate. Structural decode changes
structure; rename changes only names. A renamer that also edits structure is how you break code.

## The rename invariant (the load-bearing rule)
**The model only SUGGESTS a name string; a deterministic AST transform PERFORMS the rename.**
- Rename through the parser's **scope / binding table** — the binding symbol AND every one of
  its references, keyed by symbol id. Never text / regex substitution (that merges unrelated
  same-named vars across scopes, renames properties / globals, and silently breaks semantics).
- Because each binding is keyed by symbol id, **shadowed variables rename independently**.
- Anchor the whole pass on `ast/symbols.json` (step 7) — it already enumerates every
  identifier + its definition site. The rename map extends that catalog.
- **The worst a hallucinated suggestion can do is produce a *worse name*, never broken code** —
  the engine, not the model, makes the edit, and only within proven scope.

## Rename pass — procedure
1. **Collect renameable bindings**, sorted **largest-enclosing-scope first** (outer /
   widely-referenced names before inner ones) so later prompts already contain humanized
   context. EXCLUDE object properties and unresolved globals / host-provided names — you can't
   prove a safe rename for those.
2. **Per-identifier model call.** Build a context window = the enclosing scope's source, capped
   to a fixed char budget (~500 chars), centered on the symbol when truncated; use the whole
   program for top-level symbols. One identifier per call; the model returns ONE name.
   (Per-identifier, not per-scope-batch — cost scales with identifier count; see Budget below.)
3. **Constrain the output** to a single valid identifier (JSON-schema / grammar-constrained /
   tool-call), so every call yields a usable name or a clean failure — never free prose.
4. **Normalize + collision-resolve, then rename via the scope table.** Reject a candidate that
   (a) redeclares in the same scope, (b) shadows / captures an **ancestor** binding, (c)
   captures a binding in a **descendant** scope, or (d) collides with an unresolved global /
   host name; on collision append / increment a numeric suffix (`index` → `index2`). Normalize
   to a valid identifier; `_`-prefix reserved words.
5. **Fail closed.** Any model error, empty, or invalid name → keep the ORIGINAL name. Never
   block the run on a naming miss.

## Where the output goes
Rewrite names **in place into `beautified/`**, reusing the EXACT raw filename stem (same rule
as step 5). Every downstream consumer reads `beautified/` by directory, so renaming there is a
**zero-wiring, universal uplift** — no new output artifact, no consumer change.
(An OPTIONAL persisted `ast/rename_map.json` + `renamed/` audit tree is a possible future
extension for traceability; it is not required for the recall win.)

## Verify the rename is safe
Re-parse each file after the rename and confirm it still parses, and that the AST is
structurally identical to the pre-rename AST **except** for binding identifier names
(semantics-preserving). A rename that changed anything but names is a bug — discard it and fall
back to the pre-rename beautified file.

## Budget / when to skip
- Cost scales with identifier count. When constrained, prioritize **largest-scope and
  high-value files** (auth clients, API SDK modules, config) over leaf utilities.
- A **local on-box model** keeps code private and is adequate because each task is narrow (name
  one identifier from ~500 chars of context); a cloud model is faster / higher-quality but
  sends the analysis copy off-box — honor the engagement's data-handling rules either way.
- Skip entirely for files a source map already restored.

## Why it pays off (recall)
Readable names restore recall that minification destroyed:
- **Secrets** — the context-dependent patterns in `refs/secret_regexes.yaml`
  (`generic-assigned-secret`, `bearer-authorization`) key off names like `apiKey` /
  `authorization`; restoring them lets those patterns fire, and a high-entropy string next to a
  renamed `stripeSecretKey` becomes classifiable instead of noise. (No regex edits needed —
  recall rises automatically.)
- **Endpoints / routes** — dynamically-assembled routes (`` `${base}/v${n}/users` ``) and SPA
  router tables behind mangled dispatchers are where extraction dies; readable identifiers + a
  legible call graph recover them.
- **Taint (xss-dom), source-audit** — source→sink reasoning is far stronger on
  `userInput → setHtml` than on `e → n`.

## Webpack chunk-map walking — reconstruct EVERY lazy chunk URL (incl. never-triggered)

A webpack runtime knows how to build the URL of every lazy/async chunk it can load — even ones no user
interaction ever triggers, and ones the asset-manifest and a runtime crawl both miss. Reconstruct those URLs
from the runtime so their endpoints/params don't escape extraction.

Locate these three in the runtime/entry bundle (search the beautified runtime chunk):
1. **`__webpack_require__.u`** — the `id → filename` function. It maps each chunk id to its on-disk filename,
   usually a `{id: hash}` lookup inside (e.g. `"static/js/" + id + "." + {37:"a1b2c3", 52:"d4e5f6"}[id] + ".chunk.js"`).
2. **the `{id: hash}` object** — the full chunk-id → content-hash map (every lazy chunk the app knows about).
3. **`__webpack_require__.p`** — the `publicPath` prefix prepended to every chunk filename.

Reconstruct + fetch (in-scope only), then re-run endpoint/param extraction over the fetched chunks:
```
# conceptually, for every id in the {id:hash} object:
#   chunk_url = publicPath + __webpack_require__.u(id)
# → enumerate ALL chunk URLs (not just the ones the running app happened to request), fetch each in-scope,
#   beautify + AST + re-run steps 8-12 (endpoints / params / apis / secrets / gadgets) over them.
```
- Catches endpoints that **neither** the asset-manifest **nor** the runtime crawl reaches (a route guarded
  behind a feature flag, an admin-only lazy route, a dead-but-deployed chunk). Fetch honors `roe-gate.md`
  (scope + rate); a chunk off the in-scope origin is recorded, not fetched.
- Modern webpack 5 may inline the map differently (`__webpack_require__.u` built from `.miniCssF`/`.f.j`); the
  invariant holds — find the id→filename function + the id→hash object + publicPath, and you can name every
  chunk. A restored source map (ladder step 1) already gives the file tree — skip the walk for those.
