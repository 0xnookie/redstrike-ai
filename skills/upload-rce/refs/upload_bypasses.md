# Upload-to-RCE — validation-bypass refinements (RTLO filename · null-byte truncated extension)
# RCE-class, APPROVAL-GATED, benign-first. These ADD to the ext / magic-byte / content-type / double-ext /
# .htaccess bypasses the SKILL already names — same flow, same discipline: a bypass only STORES an executable at a
# web-reachable path; the actual code-exec detonation stays BENIGN (marker-webshell / OOB) and APPROVAL-GATED
# exactly like the current step-3/step-4 flow. Never deploy a live shell. Record + remove every uploaded artifact.

## 1. RTLO filename (U+202E Right-to-Left Override)
Embed the Unicode RIGHT-TO-LEFT OVERRIDE control (U+202E) inside the filename so the DISPLAYED extension is
disguised while the STORED / effective extension differs. A name that RENDERS as a benign image can be stored as an
executable — the bytes after U+202E are reversed for display, so e.g. a crafted name shows `...gpj.php` as a
`.jpg`-looking tail to a human reviewer while the server keeps the real `.php`.
- **Why it bypasses:** it defeats UI / human review and naive last-segment extension checks that read the
  DISPLAYED string rather than the raw bytes.
- **BENIGN proof:** upload a HARMLESS file whose DISPLAYED vs REAL extension differ (a marker-only body, not a
  shell). CONFIRM the server stores/serves it by the REAL extension (request the stored path; the real-extension
  handler processed it) — do NOT deploy a live shell. Then record + remove it (cleanup.md + residual ledger).

## 2. Null-byte truncated extension (`file.php%00.jpg` / `file.php\x00.jpg`)
On legacy / native-code stacks (older PHP, C-backed libraries, some string handlers), a NUL byte truncates the
filename: the validator sees the full `...jpg` tail and accepts it, but the storage/path layer truncates at the
null and writes `file.php`. The validator and the filesystem disagree.
- **Encodings to try (benign):** URL-encoded `%00`, a raw `\x00` in the multipart filename field, double-encoded
  `%2500` where a layer decodes twice.
- **BENIGN proof:** confirm the TRUNCATION itself — the stored file carries the PRE-NULL extension (`.php`) while
  the request presented a `.jpg` tail — WITHOUT a working shell. The stored path answering as the pre-null type is
  the evidence; marker body only. Record + remove it.

## 3. How these feed the existing flow (benign + approval-gated + transcode-aware)
Both RTLO and null-byte are validation-bypass VECTORS, not a new exploit — they slot in at the SKILL's
"Bypass type/validation" step alongside ext / magic-byte / content-type / double-ext / .htaccess:
- once a bypass STORES an executable at a web-reachable path, the actual code-exec detonation stays BENIGN (the
  marker-webshell that echoes the marker / calls OOB) and APPROVAL-GATED, exactly as the current step-3/step-4
  flow requires. No real shell, backdoor, or persistence.
- **Transcode-aware caveat (already in the checklist — check the SERVED PATH first):** a backend that re-encodes /
  content-hashes the upload (a `/static/<sha>.png` / CDN-transcode served path, bytes/size/metadata changed)
  DEFEATS these filename tricks — the re-encode strips the crafted name and re-derives the stored path. Diff the
  served bytes against what you uploaded first: raw filename + bytes passthrough ⇒ these vectors stay live; a
  re-encoded / content-hashed served path ⇒ deprioritize them (same signal the SKILL already applies to
  SVG-XSS / polyglot vectors).
- **Cleanup:** every stored artifact goes to `cleanup.md` + the residual ledger and is REMOVED, per the SKILL's
  Safety block. SVG/XML uploads still route to `xxe-*`.
