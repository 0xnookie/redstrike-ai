# Engagement state and provenance hardening

This tightens what an engagement records as its objective state, what a finding must prove, what
methodology it ran on, and what the close-time provenance binds. Everything is stdlib-only and
offline-testable.

## 1. Versioned objective DAG (`scripts/objective_dag.py`)

An opt-in, revision-checked JSON graph at `<engagement>/runtime/objective_dag.json` (no external
graph database):

- **Nodes** have a stable `id`, a `kind` (`objective|fact|hypothesis|evidence|finding|conclusion|task`),
  a `claim`, a `status` (`open|supported|refuted|blocked|achieved|revoked`), and a per-node monotonic
  `revision`. Every mutation is compare-and-swap (`expected_revision`); a stale write raises
  `RevisionConflict`.
- **Prerequisites** are `requires` (AND: every prerequisite must stay available) and `requires_any`
  (OR: at least one must stay available). Cycles are rejected and a rejected update leaves the graph
  unchanged.
- **Typed outcomes** (`outcome`) carry `result` (`observed|confirmed|refuted|inconclusive|success|failure`),
  optional `expected`/`observed`/`note`, and `evidence_refs`. Top-level `evidence_refs` and outcome refs
  must be engagement-relative, non-empty existing files (no absolute paths or `..` traversal).
- **Transitive blocking on revocation.** `revoke_node()` marks every dependent blocked (recursively):
  an AND prerequisite that is revoked/blocked/refuted blocks dependents; an OR group blocks only when
  every alternative is unavailable. A blocked node can never be claimed `supported`/`achieved`.

```bash
redstrike dag add    <eng> --id FACT-1 --kind fact --claim "endpoint is reachable" \
                           --evidence-ref evidence/e.txt --status supported
redstrike dag add    <eng> --id OBJ-1 --kind objective --claim "find auth bypass" --requires FACT-1
redstrike dag update <eng> --id OBJ-1 --expected-revision 1 --status achieved
redstrike dag revoke <eng> --id FACT-1 --reason "refuted"       # transitively blocks OBJ-1
redstrike dag check  <eng> [--json]      # exit 2 when invalid or an objective is blocked
redstrike dag show   <eng> [--json]
```

The completion gate (`verify_completion.py`) checks the DAG when the file exists: a soft warning while
hunting, HARD once the gates arm. No file -> no-op.

## 2. Finding contract hardening

`skills/_contract/finding.schema.json` adds three OPTIONAL additive blocks (backward-compatible for
legacy fixtures) plus a complete CVSS 3.1 base vector: the completion gate requires all four on every
accepted/blocked (reportable) finding (warn mid-hunt, HARD once the gates arm).

| Field | Shape | Meaning |
|---|---|---|
| `positive_poc` | `{description, evidence_refs[], observed?, poc_script?}` | the proof that the claimed effect occurred |
| `negative_control` | `{description, expected, observed, equivalent: true, evidence_refs[], rationale?}` | equivalent benign/inert control differing only in the tested factor |
| `expected_vs_observed` | `{expected, observed, result?}` | the observable named before firing vs what was observed |
| `cvss_vector` | `CVSS:3.1/AV:…/AC:…/PR:…/UI:…/S:…/C:…/I:…/A:…` | all 8 base metrics, valid values, CVSS:3.1 prefix |

Evidence refs in `positive_poc` / `negative_control` must resolve to non-empty files inside the
engagement (no absolute paths / traversal). Failures route to needs-evidence / open-proof-gap, never
reject-FP.

## 3. Workflow / skill / agent SHA pinning (`scripts/workflow_pin.py`)

`launch.prepare_runtime` snapshots SHA-256 hashes of the workflow content (`skills/**` excluding tests,
`.claude/agents/*.md`, `.claude/skills/**`, and the gate scripts in `WORKFLOW_SCRIPTS`) into
`<engagement>/runtime/workflow_pin.json` once at engagement start. The pin is never auto-rewritten.

- **Resume / launch**: `prepare_runtime(resume=True)` verifies the pin and surfaces drift on
  `Prepared.workflow_pin_warning` (printed before launch).
- **Post-run / close**: autonomous teardown (`runloop.py`) and `scripts/close.py` write
  `runtime/workflow_pin_check.json`.
- **Completion gate**: drift is a warning while hunting and HARD once the gates arm; a legacy
  engagement with no pin gets a warning only.
- **CLI / doctor visibility**:
  ```bash
  redstrike workflow pin    <eng> [--force] [--json]   # show baseline / explicit re-pin
  redstrike workflow verify <eng> [--json]             # exit 3 on drift
  redstrike doctor --engagement <eng>                  # prints the workflow-pin status (and includes
                                                       # it in `doctor --json --engagement`)
  ```

## 4. Provenance tightening (`scripts/provenance.py`)

Verdict receipts now additionally bind:

- the finding-contract blocks: `contract.negative_control_sha256`, `positive_poc_sha256`,
  `expected_vs_observed_sha256`, `cvss_vector_sha256`;
- the evidence seal: `evidence_seal_sha256` (the vault manifest digest) and an expanded evidence digest
  that includes `positive_poc.evidence_refs` / `negative_control.evidence_refs`;
- the reviewer model identity: `reviewer_model_family`, `reviewer_vendor`, and `reviewer_dispatch`
  (`model_ledger_entry_sha256` of the matching dispatcher-attested ledger entries + any reviewer-role
  dispatch receipts).

`verify_engagement` recomputes those digests and reports post-attestation drift (negative control
rewritten, control/evidence file altered, seal changed, reviewer ledger identity swapped).

**Same-vendor High/Critical strengthening**: `model_ledger.finding_reviewer_vendor_audit()` resolves
THIS finding's reviewer name(s) and executor category instead of relying only on engagement-level
vendor sets. In `verify_completion._vendor_cross_check`, a High/Critical/composite finding whose OWN
reviewer ran on the same non-anchor vendor as its executor HARD-fails at close (warn mid-hunt) even if
another finding had an anchor reviewer. The default all-Anthropic engagement stays a no-op.

## 5. Verification

- `scripts/tests/test_objective_dag.py` — CAS, AND/OR prerequisites, cycles, evidence/outcome validation,
  transitive blocking, gate escalation.
- `scripts/tests/test_finding_contract.py` — schema backward compatibility + contract gate enforcement.
- `scripts/tests/test_workflow_pin.py` — snapshot/drift/re-pin, gate escalation, `prepare_runtime` pinning.
- `scripts/tests/test_same_vendor_reviewer.py` — per-finding vendor audit and gate behavior.
- `scripts/tests/test_provenance.py` — receipt bindings and post-attestation tamper detection.
- `cli/tests/test_state_provenance_cli.py` — `redstrike dag` / `workflow` commands + doctor visibility.
