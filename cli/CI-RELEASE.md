# CI action, release pipeline, and toolchain checks

## GitHub Action: `redstrike-scan`

A reusable composite action lives at `.github/actions/redstrike-scan/action.yml` and wraps
`scripts/action_runner.py`, which drives the existing diff-scoped CI engine (`scripts/ci_scope.py`) and its
SARIF/JUnit exports. No engine, API key, or network access is needed.

```yaml
permissions:
  contents: read
  security-events: write   # only when upload-sarif: 'true'

steps:
  - uses: actions/checkout@v4
    with:
      fetch-depth: 0
  - id: redstrike
    uses: 0xnookie/redstrike-ai/.github/actions/redstrike-scan@v0.1.0
    with:
      engagement: acme-corp-2026-12-22
      redstrike-ref: v0.1.0
      base: ${{ github.event.pull_request.base.sha || github.event.before }}
      head: ${{ github.sha }}
      baseline-findings: engagements/acme-corp-2026-12-22/report/baseline-findings.json
      min-severity: high
      max-new: 0
      budget-seconds: 300
      upload-sarif: 'true'
  - if: always()
    run: exit ${{ steps.redstrike.outputs.exit-code }}
```

See [`examples/github-actions/redstrike-scan.yml`](../examples/github-actions/redstrike-scan.yml) for a complete
PR workflow. From the same repository use `uses: ./.github/actions/redstrike-scan`; from another repository
pin the action tag and `redstrike-ref` together. If no Redstrike checkout is found in the workspace, the
action clones `https://github.com/0xnookie/redstrike-ai.git` at `redstrike-ref` into `.redstrike-ai/`.

### Inputs

| Input | Default | Meaning |
|---|---|---|
| `engagement` (required) | — | Engagement id under `engagements/` or a path to the engagement directory |
| `redstrike-path` | `""` | Local Redstrike checkout path (relative to workspace or absolute); empty = auto-detect, then clone |
| `redstrike-ref` | `main` | Redstrike ref cloned when no local checkout is found |
| `base` / `head` | `""` / `""` | Git refs to diff the source checkout (`head` defaults to `HEAD`) |
| `source-dir` | `""` | Source checkout to diff; when `base` is set the action defaults to the calling repository's workspace root |
| `changed-files` | `""` | Comma/newline-separated changed files (alternative or addition to `base`/`head`) |
| `surface-baseline` | `""` | Prior surface snapshot JSON for the surface diff |
| `baseline-engagement` | `""` | Engagement dir used as the surface baseline |
| `baseline-findings` | `""` | Prior `findings_consolidated.json`; enables the finding-diff gate + SARIF/JUnit exports |
| `min-severity` | `high` | `any`, `critical`, `high`, `medium`, `low`, or `info`; only new/regressed findings at/above this fail |
| `max-new` | `0` | Budget of new/regressed findings at/above the threshold allowed before failing |
| `budget-seconds` | `300` | Wall-clock budget for `ci_scope.py`; exceeding it exits 3 |
| `python-version` | `3.11` | Python used by the runner |
| `upload-sarif` | `false` | Upload `findings.sarif` via `github/codeql-action/upload-sarif@v3` (requires `security-events: write`) |

### Outputs and exit codes

Outputs: `exit-code`, `status` (`pass|fail|error|budget-exceeded`), `reason`, `new-findings`,
`failing-findings`, `sarif-file`, `junit-file`, `ci-scope-file`, `result-file`. The structured result is also
written to `<engagement>/runtime/ci_action.json`; the step summary (`GITHUB_STEP_SUMMARY`) gets a Markdown
table of failing findings when available.

Exit codes: `0` pass (new/regressed findings at/above threshold <= `max-new`), `1` gate fail, `2` usage/input
error, `3` wall-clock budget exceeded. A scope-only run (no `baseline-findings`) always exits 0 after writing
`runtime/ci_scope.json` + `runtime/diff_scope_signals.json`.

Local equivalent:

```bash
python scripts/action_runner.py --repo . --engagement <id> --changed-file src/routes/orders.js \
  --baseline-findings baseline.json --min-severity high --max-new 0 --budget-seconds 300 --json
```

When `--base` is used directly with `action_runner.py`, `--source-dir` defaults to the `--repo` checkout;
pass `--source-dir` explicitly to diff a different checkout.

## Release workflow

`.github/workflows/release.yml` runs on strict SemVer tag pushes (`v*.*.*`) and on manual dispatch with an
existing tag. Jobs:

1. **verify** — `python scripts/release.py check --tag "$TAG"` (strict SemVer 2.0 tag must equal
   `cli/redstrike_cli/__init__.py`), `python scripts/validate.py`, and `python scripts/release.py selftest`.
2. **build** — `python -m build` (wheel + sdist), `redstrike-skills-<version>.tar.gz` (skills + `.claude/agents`
   + `.claude/skills`), `dist/sbom.cdx.json` (CycloneDX 1.5, deterministic UUIDv5 serial, root app + CLI +
   every skill component, zero third-party Python runtime dependencies), release notes from `CHANGELOG.md`
   (fallback: git log since the previous tag, merges excluded), and `dist/SHA256SUMS` verified immediately.
3. **publish** — creates or updates the GitHub Release with all `dist/*` assets and the release notes
   (`gh release create --verify-tag`, or `gh release upload --clobber` + `gh release edit`).
4. **docker** (opt-in: repository variable `PUBLISH_DOCKER=true`) — verifies the tag, then builds and pushes a
   multi-arch (`linux/amd64`, `linux/arm64`) image to `ghcr.io/<owner>/<repo>` with semver tags using
   `docker/Dockerfile`.

Local release checks:

```bash
python scripts/release.py check --tag v0.1.0
python scripts/release.py notes --tag v0.1.0
python scripts/release.py sbom --tag v0.1.0 --out dist/sbom.cdx.json
python scripts/release.py checksums --dir dist
python scripts/release.py verify-checksums --file dist/SHA256SUMS --dir dist
```

`CHANGELOG.md` uses Keep-a-Changelog-style headings (`## [0.1.0] - YYYY-MM-DD`). Matching heading bodies become
the release notes verbatim; if no section exists the workflow falls back to git commit subjects since the
previous tag (and fails only if neither produces content).

## Console tests in CI

The `console` job in `.github/workflows/validate.yml` uses Node 22 and runs `npm test`
(`node --experimental-strip-types --test tests/*.test.ts`, Node's built-in runner with native TypeScript
type stripping) after `tsc --noEmit` and `npm run lint`. No extra test dependency is required.

## Offline verification

```bash
python scripts/release.py selftest
python scripts/action_runner.py --selftest
python scripts/tests/test_action_runner.py
python scripts/tests/test_release_tooling.py
(cd console && npm test)
```
