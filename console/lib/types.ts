// Data model for the Redstrike console.
// `Finding` / `AttackChain` mirror skills/_contract/*.schema.json so the console
// renders the exact JSON the reporting skill emits. The rest (Engagement, Agent,
// ActivityEvent, Asset) are console-level views over the same engagement.

export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type Confidence = "confirmed" | "probable" | "tentative";
export type FindingStatus = "open" | "verified" | "rejected" | "duplicate" | "remediated";
export type Verdict = "accepted" | "rejected" | "needs-evidence" | "blocked";
export type EvidenceType =
  | "request_response" | "tool_output" | "screenshot" | "dom_capture" | "log" | "poc_script";

export interface Evidence {
  type: EvidenceType;
  ref: string;
  sha256?: string;
}

export interface FindingReview {
  verdict: Verdict;
  reviewer: string;
  reviewed_at?: string;
  rubric?: Record<string, "pass" | "fail" | "n/a">;
  false_positive_checks?: string[];
  scope_ok?: boolean;
  notes?: string;
}

export interface Finding {
  id: string;
  title: string;
  asset: string;
  category?: { owasp?: string; wstg?: string; cwe?: string };
  attack_mapping?: string[];
  severity: Severity;
  potential_severity?: Severity;
  composite?: boolean;
  cvss_vector?: string;
  confidence: Confidence;
  status: FindingStatus;
  evidence: Evidence[];
  reproduction: string[];
  impact?: string;
  remediation?: string;
  references?: string[];
  review?: FindingReview;
  /** console-only: which engagement this finding belongs to */
  engagement_id?: string;
}

export type ChainFeasibility = "demonstrated" | "plausible" | "theoretical";
export interface ChainStep {
  finding_id: string;
  role: string; // entry | pivot | escalation | exfil
  enables?: string;
}
export interface AttackChain {
  id: string;
  title: string;
  steps: ChainStep[];
  preconditions?: string[];
  impact?: string;
  cvss?: string;
  feasibility?: ChainFeasibility;
  evidence?: string;
  notes?: string;
}

export type EngagementStatus = "running" | "paused" | "completed" | "scoping";
export interface Engagement {
  id: string;
  name: string;
  target: string;
  goal: string;
  status: EngagementStatus;
  authorized_by: string;
  window: { start: string; end: string };
  in_scope: { domains: string[]; cidrs: string[]; urls: string[] };
  out_of_scope: { domains: string[]; cidrs: string[]; urls: string[] };
  rules: {
    no_dos?: boolean;
    no_destructive?: boolean;
    rate_limit_rps?: number;
    prod_touch_requires_approval?: boolean;
    approval_required_phases?: string[];
  };
  phase_progress?: { done: number; total: number };
  /** White-box SOURCE-CODE audit grant from scope.source (repo_url/commit/branch). Present ⇒ this is
   *  a source audit, not a black-box web engagement — the console branches its recon views on it. */
  source?: { repo_url?: string; local_path?: string; commit?: string; branch?: string };
  /** the autonomous-run log: present? last written when? (liveness for runs we didn't launch) */
  run?: { log: boolean; updated?: string | null };
  /** the final consolidated report exists (the reporting phase ran) */
  report?: boolean;
  /** status came from scope.yaml (an operator override) — never re-derived */
  status_explicit?: boolean;
  starred?: boolean;
  /** summary counts for the engagements list (active engagement is computed live) */
  summary?: { findings: number; critical: number; high: number; medium: number; low: number; chains: number };
}

export type AgentFamily =
  | "Recon" | "Web" | "AI / LLM" | "Active Directory" | "Identity" | "Post-Exploitation"
  | "Cloud / Container" | "Smart Contract" | "Mobile / IoT" | "Binary / Fuzzing"
  | "Social Engineering" | "Capabilities";
export type AgentTier = "Tier-1" | "Tier-2" | "Tier-3" | "Feeder" | "Capability";
export type AgentStatus = "idle" | "running" | "done" | "blocked";

export interface Agent {
  slug: string;         // e.g. "xss-reflected"
  name: string;         // human label
  family: AgentFamily;
  tier: AgentTier;
  summary: string;
  reviewer: string;     // the independent verify agent, e.g. "xss-reflected-verify"
  status: AgentStatus;
  produced: number;     // findings emitted
  accepted: number;     // findings accepted by its reviewer
  rejected: number;     // findings rejected by its reviewer
  approvalGated?: boolean;
}

export type ActivityKind =
  | "recon" | "tool_use" | "finding" | "review" | "approval" | "chain" | "report" | "note";
export interface ActivityEvent {
  id: string;
  ts: string;
  actor: string;        // agent slug or "orchestrator"
  kind: ActivityKind;
  title: string;
  detail?: string;
  refId?: string;       // finding id / chain id
  severity?: Severity;
  verdict?: Verdict;
}

export type AssetKind = "domain" | "subdomain" | "ip" | "cidr" | "service" | "endpoint";
export type AssetScope = "in" | "out";
export type AssetCoverage = "tested" | "in-progress" | "untested";
// Transport reliability of the run reaching this host, from runtime/diagnostics.json. DISTINCT from the
// finding-verdict "blocked" (demonstration-limited): this is whether testing could reach the host AT ALL.
export type TransportClass = "healthy" | "degraded" | "blocked";
export interface Asset {
  id: string;
  value: string;
  kind: AssetKind;
  scope: AssetScope;
  coverage: AssetCoverage;
  findings: number;
  tech?: string[];
  parent?: string;
  // recon detail carried from host_discovery's live_hosts entry (shown in the asset drawer)
  status?: number;      // HTTP status observed
  server?: string;      // Server header / gateway banner
  title?: string;       // page / portal title
  tier?: number;        // recon priority tier (1 = highest-value)
  note?: string;        // recon note, e.g. "health-sensitive: liveness-only, no scan"
}

// Open port + service, built from host-discovery's host_discovery.json
// (current `{ live_hosts: [{ url, ip, port, scheme, service, stack, title }] }`,
//  or the older `{ hosts: [{ host, ip, ports: [...] }] }`).
export type PortState = "open" | "filtered" | "closed";
export interface Service {
  id: string;
  host: string;
  ip?: string;
  port: number;
  proto?: "tcp" | "udp";
  service: string;        // http · https · ssh · smtp …
  product?: string;       // nginx · OpenSSH · Tomcat …
  version?: string;
  state: PortState;
  tls?: string;           // e.g. "TLS 1.3"
  title?: string;         // HTTP title / banner
  findings?: number;      // findings attributed to this service
  flagged?: string;       // short note when notable: outdated · exposed · edge · out-of-scope
}

// API endpoint surfaced by host-discovery (host_discovery.json `api_endpoints`).
export interface ApiEndpoint {
  host: string;
  url?: string;
  method?: string;
  evidence?: string;      // why it's interesting (e.g. "Service API (401 auth-protected)")
}

// One JS file recon pulled + analyzed, from the console launcher's js_analysis.json
// listing (scripts/console.py scans <eng>/js-analysis/**). `dir` is the per-host subdir
// (a subdomain label), `rel` the path under js-analysis/ used to fetch the raw file.
export interface JsFile {
  dir: string;
  name: string;
  rel: string;
  bytes?: number | null;
}

// JS Recon — the js-analysis skill's FINDINGS, parsed from each out/<site>/findings/*.jsonl
// into /e/<id>/js_recon.json by scripts/console.py (see js_recon_report). Every row shape is
// loose by design (recon emits what it found); the view tolerates partial/legacy records and
// the extra enrichment fields the skill may add (kind/guard/category/origin_check/provider_meta).
// Secrets arrive already redacted at the source (match_redacted) — the console never sees raw.
export type JsEndpointState = "live" | "historical" | "unauthed" | string;
export interface JsEndpoint { url: string; method?: string; source_file?: string; line?: number; state?: JsEndpointState; kind?: string; guard?: string; }
export interface JsParam { name: string; context?: string; source_file?: string; line?: number; likely_vuln?: boolean; kind?: string; }
export interface JsApi { path: string; group?: string; version?: string; method?: string; source_file?: string; }
export interface JsSecret { type: string; match_redacted?: string; entropy?: number; source_file?: string; line?: number; severity?: string; provider_meta?: string; }
export interface JsGadget { sink: string; snippet?: string; source_file?: string; line?: number; category?: string; origin_check?: string; }
export interface JsLibrary { name: string; version?: string; cves?: string[]; source_file?: string; }
export interface JsReconSite {
  site: string;
  endpoints?: JsEndpoint[];
  params?: JsParam[];
  apis?: JsApi[];
  secrets?: JsSecret[];
  gadgets?: JsGadget[];
  libraries?: JsLibrary[];
  counts?: Record<string, number>;      // total valid rows per stream (may exceed the rows shown)
  truncated?: Record<string, boolean>;  // stream -> true when counts > rows returned
  summary_md?: string;                  // analysis/site-summary.md, verbatim
  has_report?: boolean;                 // report.md exists for this site
}
export interface JsRecon {
  sites: JsReconSite[];
  totals?: Record<string, number>;
  site_count?: number;
}

// A discrete pentest run — feeds the Testing Activity heatmap + the Recent Tests list.
export type TestStatus = "running" | "completed" | "failed" | "queued";
export interface TestRun {
  id: string;
  target: string;          // host / scope the run was pointed at
  profile?: string;        // e.g. "Full web assessment", "XSS hunt"
  status: TestStatus;
  startedAt: string;       // ISO
  durationMin?: number;
  findings?: number;       // findings produced by the run
  topSeverity?: Severity;  // highest-severity finding of the run
  engagement_id?: string;
}

// Global CVE feed for the "What's New in Cyber" dashboard section. Not engagement-
// scoped; a deployment may override the demo feed by serving `cve_feed.json`.
export interface CveItem {
  id: string;              // e.g. "CVE-2026-9589"
  summary: string;
  severity?: Severity;     // when the record carries a qualitative rating
  cvss?: number;           // base score
  published: string;       // ISO date
}
export interface CveFeed {
  generated_at: string;
  count_7d: number;        // detections in the last 7 days
  count_30d: number;       // detections in the last 30 days
  items: CveItem[];        // newest detections, most-recent first
}

// Category coverage ledger (coverage_ledger.json from scripts/coverage.py): which vuln
// categories were attempted vs skipped-with-reason vs out-of-phase. Makes "not attempted" a
// first-class, visible state instead of indistinguishable from "ran and found nothing".
export type CoverageStatus = "pending" | "attempted" | "blocked" | "skipped" | "n/a" | "pipeline";
export interface CoverageCategory {
  id: string;
  name?: string;
  phase: string;
  status: CoverageStatus;
  reason?: string;
  findings_count?: number;
  skills?: string[];
  triggers_matched?: string[];
}
export interface CoverageLedger {
  engagement?: string;
  generated_at?: string;
  map_version?: number;
  active_phases?: string[];
  categories: CoverageCategory[];
}

// runtime/diagnostics.json — the run engine's per-engagement health log (schema owned by the producer:
// skills/_contract/diagnostics.schema.json). Phase-2 reliability: makes "we were blocked / produced
// nothing" visible so the console never shows a degraded/blocked run as a green 100%. The console reads
// the LATEST runs[] entry. Loose by design — every field but the shape below is optional.
export type RunOutcome = "produced-findings" | "clean-tested" | "degraded-empty" | "failed";
export type RunMode = "interactive" | "autonomous";
export interface TransportHost {
  host: string;
  requests?: number;
  blocks?: number;
  block_rate?: number;            // 0..1
  statuses?: Record<string, number>;
  challenges?: number;
  waf?: string | null;
  classification: TransportClass; // healthy | degraded | blocked
}
export interface TransportOverall {
  block_rate?: number;
  worst_host?: string | null;
  status: TransportClass;
}
export interface TransportHealth {
  hosts?: TransportHost[];
  overall?: TransportOverall;
}
// The structured, machine-readable reason the whole autonomous resume loop stopped (KEYSTONE B,
// Wave 2). Present only on an autonomous looped run record; the console branches a "resumable?" hint
// on it instead of parsing the prose degraded_reason.
export type LoopReason =
  | "done" | "budget-exhausted" | "max-invocations" | "wall-clock"
  | "blocked-on-approval" | "no-progress" | "engine-crash" | "blocked-on-transport";
export interface ToolFailure { tool: string; exit_code?: number | null; phase?: string | null; count: number; }
export interface RunException { where: string; message: string; }
export interface ToolCapability { capability: string; primary: string; present: boolean; fallback?: string | null; status: "ok" | "degraded"; }
export interface ToolingHealth {
  capabilities?: ToolCapability[];
  overall?: { degraded_count: number; status: "ok" | "degraded" };
  probed_at?: string | null;
}
export interface EmptyRecon { flag?: boolean; surface_discovered?: number; signals?: number; hosts_live?: number; }
// recon_completeness — a sub-block the run engine folds into gate_summary (schema: diagnostics.schema.json).
// Phase-2 completeness: makes "recon only PARTLY ran" visible so the console never reads a half-run recon as
// a clean green. `pct` is the rolled-up completeness 0-100; `sources_not_run` lists the fully-qualified
// feeder.source ids that never ran; each feeder carries its own declared/run tally + `suspicious_empty` (a
// source that RAN but returned nothing — the false green). The content-discovery feeder uses a host/rung
// coverage tally instead of a named-source list. Loose by design — every field is optional and the console
// degrades to nothing when the block is absent.
export interface ReconFeeder {
  declared?: boolean;
  sources_total?: number;
  sources_run?: number;
  not_run?: string[];
  suspicious_empty?: string[];
  // content-discovery variant (host/rung coverage rather than a named-source list)
  hosts_total?: number;
  hosts_mapped?: number;
  rungs_run?: number;
  rungs_total?: number;
}
export interface ReconCompleteness {
  pct?: number;
  headline?: string;
  sources_not_run?: string[];
  feeders?: Record<string, ReconFeeder>;
}
export interface GateSummary { coverage?: string; surface?: string; recall?: string; findings?: number; recon_completeness?: ReconCompleteness; }
export interface DiagnosticsRun {
  session?: string;
  mode?: RunMode;
  started?: string;
  ended?: string;
  engine_rc?: number;
  gate_rc?: number | null;
  outcome?: RunOutcome;
  degraded_reason?: string | null;
  findings_count?: number;
  transport_health?: TransportHealth;
  // rich reliability fields (schema: diagnostics.schema.json) — surfaced in the console's drill-down
  tool_failures?: ToolFailure[];
  exceptions?: RunException[];
  tooling_health?: ToolingHealth;
  empty_recon?: EmptyRecon;
  gate_summary?: GateSummary;
  loop_reason?: LoopReason;   // autonomous looped run: the structured stop-reason (Wave 2)
  redrivable?: number;        // categories still pending/blocked (re-drivable) when the loop stopped
}
export interface Diagnostics {
  engagement?: string;
  generated_at?: string;
  runs?: DiagnosticsRun[];
}

// Terminal DELIVERABLES served for download by scripts/console.py (deliverables.json): which
// client-grade / machine-interchange artifacts the reporting pipeline produced. `paths` gives each
// one's served sub-path, so the UI builds `/e/<id>/<path>`.
export interface Deliverables {
  pdf: boolean;
  sarif: boolean;
  junit: boolean;
  issues: boolean;
  retest_rollup: boolean;
  scan_diff: boolean;
  paths: Record<string, string>;
}

// Retest / remediation-delta loop (served by console.py as retest.json): the per-finding re-proof
// verdicts (retest/<id>.verdict.json from `redstrike retest`), the overdue-SLA rollup, and the
// scan-diff summary. All read-only — a missing artifact is an empty section.
export type RetestStatus = "still-open-fresh-evidence" | "fixed" | "changed" | "needs-engine" | string;
export interface RetestVerdict {
  finding_id: string;
  class?: string;
  status: RetestStatus;
  generated?: string;
  baseline?: { severity?: string; title?: string; asset?: string };
  retest?: {
    leg_ran?: boolean;
    gate_ran?: boolean;
    reviewer_verdict?: string | null;
    fresh_severity?: string | null;
    fresh_finding_id?: string | null;
    evidence_refs?: string[];
    destructive?: boolean;
    capability_only?: boolean;
  };
  note?: string;
}
export interface RetestOverdue { finding_id: string; severity?: string; due: string; status?: string; }
export interface RetestRollup {
  as_of?: string;
  delta?: { new?: number; fixed?: number; unchanged?: number; severity_changed?: number; net_delta?: number };
  tracked?: number;
  untracked?: number;
  status_counts?: Record<string, number>;
  overdue?: RetestOverdue[];
}
export interface ScanDiffSummary {
  new?: number; fixed?: number; unchanged?: number; severity_changed?: number; net_delta?: number;
}
export interface RetestReport {
  verdicts: RetestVerdict[];
  status_counts: Record<string, number>;
  rollup?: RetestRollup | null;
  scan_diff_summary?: ScanDiffSummary | null;
}

// runtime/reasoning_trace.json — a persisted, entity-keyed lineage of HOW findings came to be
// (schema owned by the producer: skills/_contract/reasoning_trace.schema.json). A graph of reasoning
// steps — goal (objective) → intent (hypothesis) → fact (evidence) → finding — where finding nodes
// CROSS-REFERENCE existing finding ids (finding_id) so the console can link trace → finding. Powers
// the exploration graph's provenance overlay + the "Why this finding" lineage slice. Additive +
// crash-safe: absent/partial trace never breaks the graph.
export type TraceNodeKind = "goal" | "intent" | "fact" | "finding";
export type TraceEdgeRel = "spawns" | "yields" | "proves" | "derived_from";
export interface TraceNode {
  id: string;
  kind: TraceNodeKind;
  label: string;
  parent?: string | null;
  finding_id?: string;        // the EXISTING finding id a fact/finding node cross-references
  category?: string;
  producer?: string;
  evidence_ref?: string | null;
  severity?: Severity;
  status?: string;
  accepted?: boolean;
  ts?: string;
  meta?: Record<string, unknown>;
}
export interface TraceEdge { id: string; source: string; target: string; rel: TraceEdgeRel; }
export interface ReasoningTrace {
  version?: number;
  engagement?: string;
  generated_at?: string;
  nodes: TraceNode[];
  edges: TraceEdge[];
}

// Per-engagement CVE intelligence (cve_intel.json from the cve-intelligence capability):
// detected components mapped to version-matched CVEs, KEV/EPSS-prioritized (scripts/cve_prioritize.py).
// Distinct from the global CveFeed above — this is THIS target's surface. Some runs emit the entry
// array as `entries` rather than the schema's `cves`; readers accept either.
export type Reachable = "yes" | "no" | "unknown";
export interface CveComponent { name: string; version?: string; source?: string; }
export interface CveIntelEntry {
  cve: string;
  component?: string;
  version?: string;
  cvss?: string;
  title?: string;
  exploit_available?: boolean | null;
  exploit_ref?: string;
  reachable?: Reachable;
  confidence?: Confidence;
  source?: string[];
  kev?: boolean;
  epss?: number;
  priority_rank?: number;
  notes?: string;
}
export interface CveIntel {
  target?: string;
  generated_at?: string;
  components?: CveComponent[];
  cves?: CveIntelEntry[];
  entries?: CveIntelEntry[];
}

// content-discovery's content.json — the crawl/content map that feeds the Site Map
// view. One `routes` entry per discovered URL (path + what recon learned about it),
// plus the mined parameter list and the notable interpreter sinks. The shape is loose
// by design (recon emits what it found); every field but `path` is optional and the
// Site Map builder tolerates partial/legacy records.
export interface ContentRoute {
  path: string;
  status?: number;          // HTTP status observed, when the route was actually requested
  type?: string;            // html · form · json · graphql · graphql-ide · websocket · …
  methods?: string[];       // verbs seen (defaults to GET when absent)
  params?: string[];        // parameters this route accepts
  note?: string;            // recon note ("lists pastes flagged private")
  js?: string;              // JS origin hint ("importPaste [SSRF-shaped]")
  introspection?: boolean;  // GraphQL introspection reachable
}
export interface ContentMap {
  engagement?: string;
  target?: string;          // "host" or "host:port" the crawl was pointed at
  generated_at?: string;
  crawl_method?: string;    // how the map was built (tooling / manual note)
  routes?: ContentRoute[];
  params_discovered?: string[];
  notable_sinks?: Record<string, string[]>; // vuln-class -> sink identifiers
}

// proxy-context's http_history.json — the connected interception proxy's captured traffic
// (Caido / Burp / mitmproxy / ZAP), exported into the engagement with secrets redacted. One
// `exchanges[]` record per request/response. Feeds the Site Map: host+path+method are the merge
// keys, status/mime/params drive its facets, and req/res carry the raw message for the viewer.
export interface HttpMessage {
  headers?: [string, string][]; // [name, value] pairs, secrets redacted to ‹redacted›
  body?: string;
}
export interface HttpExchange {
  id: string;
  host: string;                 // hostname (port optional)
  method?: string;              // verb (defaults to GET)
  path: string;                 // pathname (+ query)
  status?: number;
  mime?: string;                // response content-type
  length?: number;
  ms?: number;
  ts?: string;                  // ISO-8601
  params?: string[];
  req?: HttpMessage;
  res?: HttpMessage;
  note?: string;
  finding?: string;             // linked finding id, when the exchange is a confirmation
}
export interface HttpHistory {
  engagement?: string;
  generated_at?: string;
  source?: string;              // caido | burp | mitmproxy | zap | manual
  exchanges?: HttpExchange[];
}

// tasks.json — the engagement TASK BOARD: a run-centric roll-up of every routed category (task),
// its attempt/finding/review state, the models that touched it, the surfaces routed to it, and the
// three operator lanes (awaiting-approval / awaiting-chain / final-gate). Distinct from the
// coverage ledger (which is the routing decision alone) — the task board folds in attempts, model
// provenance, review tallies, surfaces, and the live queues the operator acts on. The task `status`
// reuses CoverageStatus (pending | attempted | blocked | skipped | n/a | pipeline). Loose by design:
// the view tolerates partial rows and a missing board renders an empty state.
export interface TaskRunStatus {
  mode: string | null;          // interactive | autonomous | null
  outcome: string | null;       // produced-findings | clean-tested | degraded-empty | failed | null
  started: string | null;
  ended: string | null;
  findings_count: number;
  degraded_reason: string | null;
  tool_failures: number;
}
export interface TaskFindings { total: number; critical: number; high: number; medium: number; low: number; }
export interface TaskModel { role: string; model: string; ts: string; }   // which model took which role, when
export interface TaskReview { accepted: number; rejected: number; pending: number; }
export interface TaskSurface { id: string; kind: string; value: string; status: string; }
export interface TaskItem {
  id: string;
  name: string;
  phase: string;
  status: CoverageStatus;       // pending | attempted | blocked | skipped | n/a | pipeline
  attempts: number;
  reason: string | null;
  findings: TaskFindings;
  models: TaskModel[];
  review: TaskReview;
  surfaces: TaskSurface[];
  lane: null | "awaiting-chain"; // flags a task parked in the awaiting-chain queue
}
export interface TaskLaneApproval { fingerprint: string; tool_name: string; summary: string; deferred_at: string; }
export interface TaskLaneChain { id: string; class: string; title: string; asset: string; }
export interface TaskFinalGate { verdict: string | null; reviewed_at: string | null; gaps: number; }
export interface TaskLanes {
  awaiting_approval: TaskLaneApproval[];
  awaiting_chain: TaskLaneChain[];
  final_gate: TaskFinalGate;
}
export interface TaskTotals { tasks: number; open: number; attempted: number; blocked: number; findings: number; }
export interface TaskBoard {
  version: number;
  engagement: string;
  generated_at: string;
  run_status: TaskRunStatus;
  tasks: TaskItem[];
  lanes: TaskLanes;
  totals: TaskTotals;
}

// notebook.json (scripts/notebook.py / skills/_contract/notebook.schema.json) — "what an
// engagement gathers that isn't a finding yet": investigative leads (open→testing→promoted/dead),
// aggregated recon intel, the evidence locker, RoE, and test accounts. Cross-links the ledgers +
// findings (a promoted lead carries the RS- finding id) rather than duplicating them. Loose by design
// — every field but the few noted is optional; the view tolerates partial/missing sections.
export type LeadStatus = "open" | "testing" | "promoted" | "dead";
export interface NotebookLead {
  id: string;
  status: LeadStatus;
  priority?: number;            // 1 (highest) .. 3
  title: string;
  host?: string;
  path?: string;
  owner?: string;
  hypothesis?: string;
  observations?: string[];
  next_steps?: string[];
  verdict?: string;             // present on `dead` (why it was closed)
  surface_ref?: string;         // -> surface_ledger.surfaces[].id
  promoted_to?: string;         // -> finding.id (RS-YYYY-NNN), present on `promoted`
  related?: string[];           // related finding ids
  discovered_by?: string;
  updated_at?: string;
}
export type ScopeTag = "in" | "out" | "takeover" | "other";
export interface NotebookSub { host: string; source?: string; resolves_to?: string; http_status?: number; scope?: ScopeTag; note?: string; }
export interface NotebookDns { type: string; name: string; value: string; note?: string; severity?: string; }
export interface NotebookNet { range: string; owner?: string; hosts?: string; ports?: string[]; note?: string; }
export interface NotebookContentRow { path: string; status?: number; type?: string; methods?: string[]; params?: string[]; note?: string; }
export interface NotebookDefense { control: string; where?: string; observed?: string; effect?: string; kind?: "block" | "gap" | "detect"; }
export interface NotebookOsint { source: string; fact: string; use?: string; }
export interface NotebookReconIntel {
  subdomains?: NotebookSub[];
  dns?: NotebookDns[];
  network?: NotebookNet[];
  content?: NotebookContentRow[];
  defenses?: NotebookDefense[];
  osint?: NotebookOsint[];
  sources?: Record<string, string>; // aggregated-from artifact paths
}
export interface NotebookEvidence { id?: string; name: string; kind?: string; size?: number; finding_id?: string; by?: string; captured_at?: string; sha256?: string; }
export interface NotebookRoeRule { allowed: boolean; text: string; }
export interface NotebookRoe {
  approach?: string;
  authorization?: string;
  window?: { from?: string; to?: string };
  in_scope?: string[];
  out_of_scope?: string[];
  rate_limit?: number | string;
  rules?: NotebookRoeRule[];
  contacts?: { label: string; value: string }[];
  egress?: string[];
}
export type AccountStatus = "active" | "expired" | "pending" | "retired";
export interface NotebookAccount { id: string; tenant?: string; role?: string; identity?: string; auth?: string; used_on?: string; status?: AccountStatus; used_for?: string; }
export interface Notebook {
  engagement?: string;
  target?: string;
  generated_at?: string;
  leads?: NotebookLead[];
  recon_intel?: NotebookReconIntel;
  evidence?: NotebookEvidence[];
  roe?: NotebookRoe;
  test_accounts?: NotebookAccount[];
}

/* ──────────────────────────────────────────────────────────────────────────
 * White-box SOURCE-CODE audit artifacts.
 * A source audit has none of the black-box web recon artifacts (host_discovery /
 * content.json / js-analysis). Instead the feeders emit a structural map of the
 * app's real attack surface + the code-asset inventory. These are the white-box
 * analogs the Site Map / Assets views branch to. Every field is loose by design
 * (feeders emit what they found); readers tolerate partial/missing rows.
 * ────────────────────────────────────────────────────────────────────────── */

// surface_ledger.json — the app's real route/attack-surface map (the white-box analog of an HTTP
// sitemap). One `surfaces[]` row per discovered endpoint / form / sink, each routed to the
// executor(s) that should test it. NB: web engagements also emit a surface_ledger (its surfaces are
// URLs/params), so this file alone is NOT a white-box signal — Engagement.source is.
export type SurfaceKind = "endpoint" | "form" | "sink" | "param" | "api-operation" | string;
export interface SurfaceItem {
  id: string;
  kind: SurfaceKind;
  value: string;            // a route path, a form action, or a sink "expr @ file:line [route]"
  discovered_by?: string;
  routed_to?: string[];     // executor slugs this surface was handed to
  status?: string;          // discovered | tested | …
  reason?: string;
}
export interface SurfaceLedger {
  engagement?: string;
  generated_at?: string;
  surfaces?: SurfaceItem[];
}

// source-audit/source_context.json — the structural map + dependency/sink surface the white-box
// feeder emits (the analog of "assets"). Consumed by the code-audit executor; the console reads it
// read-only to populate the Source Map / Source Assets views.
export interface SourceTaint {
  reachable?: boolean; source?: string; sink?: string; sanitized?: boolean; engine?: string; rule_id?: string;
}
export interface SourceCandidate {
  id?: string; file?: string; route?: string; line?: number; language?: string;
  pattern?: string; category?: string; confidence?: string; snippet?: string; taint?: SourceTaint;
}
export interface SourceStructural {
  id?: string; kind?: string; file?: string; line?: number; method?: string;
  route_path?: string; handler?: string; source?: string; note?: string;
}
export interface SourceDependency { manifest?: string; name: string; version?: string; }
export interface SourceSecret { file?: string; line?: number; type?: string; fingerprint?: string; }
export interface SourceChainStep { ref?: string; role?: string; note?: string; }
export interface SourceChain {
  id?: string; title?: string; route_sequence?: string[]; steps?: SourceChainStep[];
  pattern?: string; kind?: string; preconditions?: string[]; impact?: string;
}
export interface SourceContext {
  version?: number; target?: string; generated_at?: string; scope_ref?: string;
  languages?: string[]; candidates?: SourceCandidate[]; secret_candidates?: SourceSecret[];
  dependencies?: SourceDependency[]; structural?: SourceStructural[];
  chain_candidates?: SourceChain[]; routing?: string[];
  coverage?: { files_scanned?: number; status?: string };
}

// ---- Target infrastructure graph (target_infrastructure.json, emitted by scripts/infra_map.py) ----
// A unified, typed node/edge graph of the target's whole infrastructure with stable, joinable ids
// and per-fact provenance. The Infrastructure view renders it. Recon CONTEXT only (never a ledger).
export type InfraNodeKind =
  | "host" | "ip" | "net" | "service" | "tech" | "cve" | "endpoint" | "dns" | "cloud_asset" | "cert" | "finding";
export type InfraEdgeRel =
  | "resolves_to" | "in_range" | "exposes" | "runs" | "secured_by" | "affected_by" | "serves"
  | "has_record" | "owned_by" | "has_finding";
export interface InfraNode {
  id: string;
  kind: InfraNodeKind;
  value?: string;
  scope?: "in" | "out" | "unknown";
  attrs?: Record<string, unknown>;
  surface_ref?: string;
  provenance?: { source?: string; artifact?: string }[];
}
export interface InfraEdge { source: string; target: string; rel: InfraEdgeRel }
export interface TargetInfrastructure {
  version?: number;
  engagement?: string;
  generated_at?: string;
  ledger_owner?: string;
  inputs_seen?: string[];
  nodes: InfraNode[];
  edges: InfraEdge[];
  notes?: string;
}

export interface ConsoleData {
  engagements: Engagement[];
  activeEngagementId: string;
  findings: Finding[];
  chains: AttackChain[];
  agents: Agent[];
  activity: ActivityEvent[];
  assets: Asset[];
  services: Service[];
  tests: TestRun[];
  cveFeed?: CveFeed;
  coverage?: CoverageLedger;
  cveIntel?: CveIntel;
  content?: ContentMap;
  history?: HttpHistory;
  traffic?: HttpHistory;
  tasks?: TaskBoard;
  notebook?: Notebook;
  infrastructure?: TargetInfrastructure;
}
