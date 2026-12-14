# Content discovery + custom wordlist building
# In-scope, rate-limited. Prefer a smart TARGET-SPECIFIC wordlist over mega-lists on prod.

## Crawl
- `katana -jc -jsl -d 3` (JS-aware), `hakrawler`, `gospider`. Authed crawl with `auth.env` cookies.
- Historical: `gau`, `waymore`, `github-endpoints`. Merge + dedupe + de-scope.

## Building the custom wordlist (the point)
A target-specific list finds what generic lists miss. Combine:
1. **OSINT terms** (`osint/terms.txt`) — product/feature names, employee handles, internal hostnames.
2. **Crawled path segments** — split crawled URLs into path tokens (`/admin/users/export` → admin, users, export).
3. **JS strings** — identifiers, routes, API paths from `js-analysis/out/<site>/beautified/` + `findings/endpoints.jsonl`.
4. **A base list** — `seclists` (raft/dirb) as the backbone.
5. **Mutations** — add extensions seen on the target (`.php`,`.json`,`.bak`), case variants.
```
cat osint/terms.txt crawl_tokens.txt js_tokens.txt base.txt | sort -u > custom_wordlist.txt
# cewl the site for more terms:  cewl -d 2 -m 5 https://TARGET -w cewl.txt
```

## Brute-force
- `ffuf -w custom_wordlist.txt -u https://HOST/FUZZ -mc 200,204,301,302,307,401,403 -rate <scope rps>`
- `feroxbuster -u https://HOST -w custom_wordlist.txt --rate-limit <rps>` (recursive, careful).
- `gobuster dir -u https://HOST -w custom_wordlist.txt -b 404,403 -q` · `dirsearch -u https://HOST -w custom_wordlist.txt` (alternatives — same job, pick per host).
- Extensions: `-e .php,.json,.bak,.old,.zip,.config`. Filter noise (size/word count). Tool-first: never hand-roll a brute-forcer (`_contract/tooling.md`).

## Parameters
- `arjun -u https://HOST/endpoint`, `paramspider -d HOST`, `x8` — active param mining.
- From crawl: extract query keys + body fields + JS-referenced params.

## Outputs feed
`endpoints.txt` + `params.txt` + `custom_wordlist.txt` feed `js-analysis` and every `<class>-context`
feeder (which consume params/endpoints). The custom wordlist is reusable across fuzzing steps.

---
## Extended arsenal — wordlist catalogue (pick per phase; scope-gated, rate-limited)

| Category | Representative list (seclists) | Use when |
|---|---|---|
| Quick dirs | `Discovery/Web-Content/raft-small-directories.txt` | first fast sweep |
| Full dirs | `raft-large-directories.txt` / `directory-list-2.3-medium.txt` | deeper dir brute |
| Files | `raft-large-files.txt` (+ `-e` exts) | file-name brute |
| API routes | `api/api-endpoints.txt` | REST/JSON apps |
| High-signal | `quickhits.txt` / `RobotsDisallowed/top10000.txt` | one-shot, low-noise |
| Backups | `Discovery/Web-Content/BackupFiles.txt` | backup/temp hunt |
| Params | `burp-parameter-names.txt` / curated param megalists | param mining |
| Tech-specific | `CMS/*`, `Programming-Language-Specific/*` | after tech fingerprint |
| Auto-generated backbone | Assetnote/commonspeak2 automated wordlists (content + subdomain) | escalation **beyond** SecLists — HIGH ban-risk, gate to the two-pass |

Prefer `custom_wordlist.txt` first; escalate to large lists only inside the rate budget.
Assetnote/commonspeak2 automated lists are the escalation **backbone beyond SecLists** — larger + fresher, so
HIGHER ban-risk: **gate them to the existing two-pass** (small-wide across all hosts → large-deep on ALIVE
hosts/dirs only), rate-capped and soft-404-calibrated. Never a first-rung mega-blast on prod.

---
## Extended arsenal — fuzzer flag recipes (scope-gated, rate-limited)

```
# ffuf — calibrated auto-filter + rate cap + recursion + extensions + JSON out
ffuf -w custom_wordlist.txt:FUZZ -u https://HOST/FUZZ \
  -mc 200,204,301,302,307,401,403,405 -ac -recursion -recursion-depth 2 \
  -e .php,.json,.bak,.old,.zip,.config -t 20 -rate <rps> -timeout 10 -o ffuf.json -of json
#   -ac auto-calibrates soft-404; add -fs/-fw/-fl to drop a fixed noise size/word/line count.
```
```
feroxbuster -u https://HOST -w custom_wordlist.txt -x php,json,bak -d 2 \
  --rate-limit <rps> --scan-limit 2 -C 404,403 --filter-size <n> -o ferox.txt
gobuster dir -u https://HOST -w custom_wordlist.txt -x php,json,bak -b 404,403 -t 20 -q -o gob.txt
dirsearch -u https://HOST -w custom_wordlist.txt -e php,json,bak -r -R 2 -t 20 --exclude-status 404,403
```

---
## Extended arsenal — recursion & extension strategy

- Every newly found directory is a new brute root — recurse (bounded depth) or re-queue it.
- Tie extensions to the fingerprinted stack (`.php`/`.phtml`, `.aspx`/`.asmx`, `.jsp`, `.json`/`.yaml`); don't fuzz all exts on every host (wastes rate budget).
- Two-pass: small list wide (all hosts) → large list deep (only hosts/dirs that looked alive).
- Always calibrate soft-404 (random-path baseline) before trusting any 200.

---
## Extended arsenal — backup / temp / source-leak patterns

For each discovered `file.ext`, also request on-host:
```
file.ext~   #file.ext#   .file.ext.swp   file.ext.bak  file.ext.old  file.ext.save
file.ext.1  file.ext.orig  file.ext.tmp  file.ext.copy  file.ext.txt  file.zip  file.tar.gz
```
High-signal exposures: `/.git/HEAD` (+ dumpable `.git/`), `/.svn/`, `/.env`, `/.DS_Store`, `/backup.sql`, `/db.sql.gz`, `/wp-config.php.bak`, `/web.config.bak`, source maps `*.js.map`, `/.well-known/`.
```
# content-discovery GENERATES backup candidates — it does NOT claim the exposure here. A bare -mc 200 is NOT
#   proof: soft-404s / placeholder / login pages also return 200. Calibrate, then emit candidates for handoff:
scripts/backup_candidates.py --engagement <dir>                          # permutation set per discovered file/dir → candidates
ffuf -w BackupFiles.txt:FUZZ -u https://HOST/FUZZ -mc all -ac -acc -ach  # candidate generation (calibrated), NOT confirmation
```
**Generate-and-handoff (not confirm here):** content-discovery emits the candidate list
(`scripts/backup_candidates.py`) and hands it to **`exposed-surface`**, which CONFIRMS each exposure by
response-BODY signature (VCS tree, archive magic bytes, config keys — not a status code). Validating any secret
found inside a confirmed file defers to the `secrets` agent.

---
## Extended arsenal — dev-tool & admin-panel paths (always add to the wordlist)

Exposed developer/admin tooling is among the highest-impact dir-brute hits and is often wired at the
**web-server level** (alias/proxy), so it is absent from application routes and generic lists — add these to
EVERY custom wordlist, especially on a `*-dev`/`dockware`/docker target:
```
/adminer  /adminer.php  /phpmyadmin  /pma  /dbadmin  /mailcatcher  /mailhog  /mailpit  /messages
/logs  /pimpmylog  /_profiler  /_profiler/phpinfo  /_wdt  /_ignition  /telescope  /horizon  /debug
/phpinfo.php  /info.php  /server-status  /server-info  /.env  /app_dev.php  /web/app_dev.php
```
Once the stack is fingerprinted, add its console (`/admin`, `/wp-admin`, `/administrator`, `/user/login`).
A hit routes to `exposed-surface` (+ `secrets` for any leaked value). White-box, confirm the full
alias/proxy map via `source-audit` (Apache `Alias`/`ProxyPass`/`<Location>`, nginx `location`) — it reveals
tools no brute-force will guess.

---
## Extended arsenal — virtual-host & vhost fuzzing

```
# same IP, different Host → hidden apps DNS doesn't reveal
ffuf -w vhosts.txt:FUZZ -u https://HOST/ -H "Host: FUZZ.TARGET.com" -mc all -ac -t 20 -rate <rps>
#   -fs <default-vhost-size> drops the default-vhost baseline.
gobuster vhost -u https://HOST -w vhosts.txt --append-domain -o vhost.txt
```
Seed `vhosts.txt` from osint `terms.txt` + enumerated subdomains. Storage-bucket guessing stays in cloud/osint scope.

---
## Extended arsenal — historical URL & archive mining

```
gau --subs TARGET.com | anew crawl.txt                 # wayback/otx/commoncrawl union (DON'T re-add otx/commoncrawl separately)
waybackurls TARGET.com | anew crawl.txt
# urlscan.io — PASSIVE: URLs + hostnames from public scans others ran (no contact with TARGET):
curl -s 'https://urlscan.io/api/v1/search/?q=domain:TARGET.com&size=10000' | jq -r '.results[].page.url' | anew crawl.txt
katana -u https://HOST -jc -jsl -kf all -d 3 -aff      # active crawl incl. JS + known-files
gospider -s https://HOST -d 3 --sitemap --robots -a    # crawl + archive sources
# normalize OFFLINE before any ACTIVE re-request (passive-first — uro/qsreplace touch NO target):
cat crawl.txt | uro | anew crawl_norm.txt              # collapse near-duplicate / noisy URLs
cat crawl.txt | qsreplace FUZZ | sort -u > param_slots.txt   # canonicalize param VALUES → fuzz templates
```
- Dedupe + de-scope (`sort -u`, drop out-of-scope hosts, strip `\.(png|jpg|css|woff2?)`).
- Extract params: `grep -oE '[?&][a-zA-Z0-9_]+=' | sort -u` → seeds `params.txt`; path tokens → `custom_wordlist.txt`.
- `urlscan.io` is a genuine PASSIVE source (public-scan corpus); `uro`/`qsreplace` are OFFLINE normalizers you
  run BEFORE active fuzzing (zero target traffic). `gau` already unions commoncrawl + otx — don't add them twice.

---
## Extended arsenal — parameter discovery (expanded)

```
arjun -u https://HOST/endpoint -m GET,POST -oT params.txt     # infers hidden params by diff
arjun -i endpoints.txt -oT params.txt                         # batch over discovered endpoints
x8 -u https://HOST/endpoint -w param-names.txt -X GET POST    # high-signal diffing miner
paramspider -d TARGET.com                                     # params from archived URLs (passive)
```
- Mine from three sources: active (arjun/x8), archived (paramspider/gau), code (JS vars/routes from js-analysis).
- Rate-limit active miners the same as brute-force; discovery only — behavior testing hands to the vuln agents.

---
## Extended arsenal — robots / sitemap / .well-known MINING → seed the wordlist (not just "exists?")

These files are not a yes/no check — they are a **free, high-signal wordlist seed**. The paths an admin
*disallowed* are the ones worth looking at; sitemaps enumerate real routes a crawler may miss; `.well-known`
advertises security + identity endpoints. PARSE them into tokens + candidate routes, don't just note presence.

```
# robots.txt — Disallow/Allow paths are the highest-signal admin/hidden hints; split to tokens + routes:
curl -s https://HOST/robots.txt | awk -F': *' '/^(Dis)?[Aa]llow:/{print $2}' | sort -u > robots_paths.txt
#   robots_paths.txt → candidate routes AND path-token seed for custom_wordlist.txt.
# sitemap.xml (+ sitemap index → recurse each child sitemap) — every <loc> is a real URL:
curl -s https://HOST/sitemap.xml | grep -oE '<loc>[^<]+</loc>' | sed 's/<[^>]*>//g' | sort -u > sitemap_locs.txt
#   a <sitemapindex> points at child sitemaps — fetch each and union. gzip'd .xml.gz: curl … | gunzip.
# .well-known — enumerate the advertised endpoints (one GET each):
for p in security.txt openid-configuration change-password apple-app-site-association assetlinks.json \
         gpc.json dnt-policy.txt ; do curl -s -o /dev/null -w "%{http_code} /.well-known/$p\n" https://HOST/.well-known/$p ; done
```
- Feed robots Disallow/Allow + sitemap `<loc>` path-segments into `custom_wordlist.txt`, and the full paths into
  `routes[]` as candidate surface. `openid-configuration` → OAuth/OIDC surface (route to those classes).
- `security.txt` contacts → osint `terms.txt`. Treat all of this as DISCOVERY input; confirm each route by request.

---
## Extended arsenal — feroxbuster decisive-flag recipe (crawl-derived wordlist + in-tool backups)

A second recipe alongside the ffuf one above — feroxbuster's own flags turn the brute pass into a self-feeding
crawl: it harvests words/extensions from responses, follows links, and generates backup candidates in-tool,
while its auto-tune/auto-bail give a mechanical WAF backoff.

```
feroxbuster -u https://HOST -w custom_wordlist.txt \
  --collect-backups --collect-words --collect-extensions --extract-links \
  --auto-tune --auto-bail --filter-similar-text \
  --rate-limit <rps> --scan-limit 2 -C 404,403 -o ferox.txt
#   --collect-* : harvest backup/word/extension candidates FROM responses (feeds the next rung)
#   --extract-links : pull links out of bodies (crawl-derived surface)
#   --auto-tune : slow down on errors/429 ; --auto-bail : stop a scan dir that's returning garbage
#   --filter-similar-text : drop soft-404 near-duplicates
```
- `--collect-backups` GENERATES backup candidates (same generate-and-handoff rule — a hit is a candidate for
  `exposed-surface` to body-confirm, not proof by status). `--auto-tune`/`--auto-bail` are the WAF-safe
  backoff; still cap `--rate-limit` to `scope.yaml rate_limit_rps`. Pick ffuf OR feroxbuster per host, not both.

---
## Extended arsenal — smart backup / source-permutation methodology (GENERATE → hand to exposed-surface)

For **every** discovered file AND directory, generate the full permutation set below and hand it to
`exposed-surface` for body-signature confirmation. content-discovery **generates candidates**; it does NOT
claim the exposure via a status code. Operationalized by **`scripts/backup_candidates.py`** (reads the
discovered file/dir inventory, emits the candidate URLs).

**Per discovered `file.ext`:**
```
# suffix permutations (editor/temp/backup markers):
file.ext~   file.ext.bak  file.ext.old  file.ext.orig  file.ext.save  file.ext.backup  file.ext.bkp
file.ext.bk  file.ext.tmp  file.ext.copy  file.ext.1  file.ext.new  file.ext.dist  file.ext.sample
file.ext.disabled  file.ext_bak   #file.ext#   .file.ext.swp
# basename-swap archives (same stem, archive extension):  file.zip  file.tar.gz  file.tgz  file.rar  file.7z
# archive-OF-the-file (append archive ext to the whole name):  file.ext.zip  file.ext.gz  file.ext.tar.gz
# dotfile-hide (leading dot):  .file.ext
# config-specific families:  config.php.bak  wp-config.php.bak  web.config.bak  settings.py.bak
#                            .env.bak  .env.example→.env  .env.local  .env.save  database.yml.bak
```
**Per discovered `dir/`:**
```
dir.zip   dir.tar.gz   dir.tgz   dir/.DS_Store   dir/.git/HEAD   dir/.svn/entries   dir/.env   dir/web.config
```
**Broader archive + dated-backup + domain-derived full-app-archive patterns** (host-root level):
```
# DB / app archives:          backup.sql  backup.sql.gz  db.sql.gz  dump.sql  app.war  app.jar  site.sql.gz
# dated backups:              backup_<YYYY>.zip  backup-<YYYY-MM-DD>.tar.gz  www_<YYYY>.zip  site.<YYYY>.bak
# domain-derived full-app:    <domain>.zip  <domain>.tar.gz  <sld>.zip  public_html.tar.gz  htdocs.zip  wwwroot.zip
```
- These are **candidates** → `scripts/backup_candidates.py` → `exposed-surface` confirms by body signature
  (archive magic bytes `PK`/`\x1f\x8b`, a `.git/HEAD` ref line, config keys) — never by a bare `-mc 200`.
- `.env.example`/`.env.sample` that DO return content are themselves leads (they reveal the var NAMES to try in
  `.env`). Secret validation of anything inside defers to `secrets`.

---
## Extended arsenal — source-map (.js.map / .css.map) CANDIDATE generation

For every discovered JS/CSS asset — including hashed build-chunk names — GENERATE the `.map` candidate and probe
it; a served source map reconstructs the original source + routes.
```
# append .map to each asset path (handles hashed chunks like  main.9f3a2b.js → main.9f3a2b.js.map):
sed -E 's/\.(js|css)(\?.*)?$/.\1.map/' discovered_assets.txt | sort -u > map_candidates.txt
#   also try sourceMappingURL comments already in the asset body (js-analysis extracts these).
```
- content-discovery only GENERATES + confirms the `.map` is *served* (a candidate route). The actual source
  **RECONSTRUCTION** (unpack `sources`/`sourcesContent` → routes, endpoints, secrets) stays in **`js-analysis`**
  (`refs/deobfuscation_methodology.md`, sourcemap step) — xref, do not rebuild it here.

---
## Extended arsenal — fingerprint → wordlist + extension decision table (cut wasted requests)

Tie the list + extensions to the fingerprinted backend so you don't fuzz `.php` on a Node app (wasted rate
budget + noise). After the host tech fingerprint (host-discovery / js-analysis):

| Stack signal | Wordlist bias | Extensions to fuzz |
|---|---|---|
| PHP (`X-Powered-By: PHP`, `.php`, Laravel/Symfony) | `CMS/*`, raft + `Programming-Language-Specific/PHP` | `.php .phtml .php5 .inc .phar` |
| ASP.NET / IIS (`X-AspNet-Version`, `.aspx`) | `Programming-Language-Specific/ASP*`, IIS lists | `.aspx .asmx .ashx .asax .config .svc` |
| Java (Tomcat, Spring, `JSESSIONID`) | Java/Spring lists, `api/api-endpoints.txt` | `.jsp .jspx .do .action .war .jar` |
| Node / Express (`X-Powered-By: Express`) | `api/*`, JS route lists | `.js .json .map` (NOT `.php`) |
| Python (Django/Flask, `wsgi`) | `api/*`, framework lists | `.py .pyc .json .wsgi` |
| Ruby (Rails, `_session_id`) | Rails route lists | `.rb .erb .json` |
- Backend unknown → start language-agnostic (dirs + `.bak/.old/.zip/.json/.txt`), fingerprint, THEN bias. A
  decision made here avoids multiplying every extension across every host.

---
## Extended arsenal — tighter soft-404 / wildcard calibration for the brute rung

A wildcard/soft-404 route 200s on everything — un-calibrated, the brute rung reports phantom hits. Calibrate
HARD before trusting any 200:
```
# ffuf — auto-calibrate, incl. per-host (-acc) and per-directory (-ach) calibration, match ALL then filter:
ffuf -w custom_wordlist.txt:FUZZ -u https://HOST/FUZZ -ac -acc -ach -mc all \
  -fs <size> -fw <words> -fl <lines> -fr '<error-regex>' -rate <rps> -o ffuf.json -of json
#   -mc all + filters (not -mc 200) so you SEE the soft-404 shape, then subtract it by size/word/line/regex.
# N≥3 random control paths first — confirm they 404 (or all share ONE 200 shape = soft-404 to filter):
for i in 1 2 3; do curl -s -o /dev/null -w "%{http_code} %{size_download}\n" "https://HOST/zzz-$RANDOM-$i"; done
```
- Compare the JSON **error-shape** too: a soft-404 often returns a stable `{"error":...}` body — filter on it
  (`-fr`). A "hit" whose size/words/lines match the random-control baseline is a soft-404, not a find.
- Re-calibrate **per directory** (`-ach`) — a sub-app can have its own soft-404 page the host baseline misses.

---
## Extended arsenal — naming-convention sibling extrapolation (REASON about siblings, then fuzz them)

When a route or param is discovered (e.g. `/cmd/openInternalBrowser?url=`), REASON about its siblings in the
same naming convention instead of stopping at the one you found — an app that exposes one verb+object almost
always exposes its siblings. These are **CANDIDATES / leads** — generated, fuzzed, then confirmed by request;
never assumed to exist. Operationalized by **`scripts/route_siblings.py`** (reads
**`skills/content-discovery/refs/route_vocab.txt`** — both built alongside this ref) which emits candidates to
the fuzzer.

**Mechanical backbone (what `scripts/route_siblings.py` does):**
1. **Detect casing** of the discovered token: `camelCase` / `PascalCase` / `snake_case` / `kebab-case`.
2. **Split verb + object:** `openInternalBrowser` → verb `open` + object `InternalBrowser`.
3. **Swap the verb** across a CRUD/action bank:
   `open↔close`, `get list create update delete execute run invoke redirect forward enable disable reset
   import export download upload`.
4. **Swap the object** across a bank SEEDED FROM this target's discovered objects + common nouns:
   `user account admin session token config command browser file`.
5. **Apply antonym pairs:** `internal↔external`, `add↔remove`, `start↔stop`, `lock↔unlock`.
6. **Re-apply the detected casing** to each generated verb+object (so `close`+`InternalBrowser` →
   `closeInternalBrowser`, snake-case targets get `close_internal_browser`, etc.).
7. **Keep + vary the base path** `/cmd/` (try the siblings under the same mount, and under sibling mounts).

**The "intelligent thinking" layer (domain commonsense the generator can't encode) — the executor ADDS:**
- a **devtools-style** API (`openInternalBrowser`, `evaluate`) → brainstorm `evaluateScript`,
  `captureScreenshot`, `openDevtools`, `reload`, `navigate`;
- an **auth** API (`login`, `register`) → `resetPassword`, `verifyEmail`, `refreshToken`, `revokeSession`,
  `impersonate`;
- a **file/admin** API → `listUsers`, `exportData`, `importConfig`, `runCommand`.
- Use the discovered app's OWN vocabulary (object bank step 4) as the seed — real siblings share the target's
  nouns, not a generic list.

**Discipline:** siblings are leads — fuzz them (rate-capped, soft-404-calibrated) and confirm by request/body.
A generated name that 404s is a dead candidate, not a finding; a 200 is surface to route to the owning class.
