export type RunSummary = {
  run_id: string;
  name: string;
  started_at: string;
  ended_at: string | null;
  status: string;
  duration_ms: number | null;
  span_count: number;
  failed_span_count: number;
};

export type Overview = {
  database_state: "ready" | "missing";
  total_runs: number;
  failed_runs: number;
  cancelled_runs: number;
  total_spans: number;
  policy_decisions: Record<string, number>;
  recent_runs: RunSummary[];
};

export type ReliabilityResponse = {
  database_state: "ready" | "missing"; window_days: number; sampled_run_count: number; runs_truncated: boolean;
  run_counts: Record<"ok" | "error" | "cancelled" | "running", number>;
  completed_run_count: number; success_rate: number | null; failure_rate: number | null; cancellation_rate: number | null;
  durations: { span_count: number; sample_count: number; unavailable_count: number; median_ms: number | null;
    p95_ms: number | null; truncated: boolean; method: string };
  model_cost: {
    pricing_state: "not_configured" | "invalid" | "ready";
    status: "unavailable" | "no_usage" | "unpriced" | "partial" | "priced";
    reason_code: string | null; config_id: string | null; config_version: string | null;
    config_sha256: string | null; currency: string | null; amount: string | null;
    model_span_count: number; usage_span_count: number; priced_span_count: number;
    unpriced_usage_span_count: number; missing_usage_span_count: number; truncated: boolean;
    method: string;
  };
  window_definition: string;
};

export type PolicyEvent = {
  event_id: string;
  run_id: string | null;
  tool_name: string;
  decision: string;
  reason_code: string;
  policy_id: string | null;
  policy_version: string | null;
  executed: boolean | null;
  outcome: string;
  error_type: string | null;
  created_at: string;
};

export type SpanNode = {
  span_id: string;
  parent_span_id: string | null;
  name: string;
  started_at: string;
  ended_at: string | null;
  duration_ms: number | null;
  status: string;
  error_type: string | null;
  attributes: Record<string, string | number | boolean>;
  children: SpanNode[];
};

export type RunDetail = {
  run: RunSummary;
  spans: SpanNode[];
  policy_events: PolicyEvent[];
};

export type PolicyRevision = {
  policy_id: string;
  version: string;
  content_digest: string;
  imported_at: string;
  active: boolean;
  validation_status: string;
};

export type PoliciesResponse = {
  database_state: "ready" | "missing";
  revisions: PolicyRevision[];
  decision_counts: Record<string, number>;
  recent_events: PolicyEvent[];
};

export type BenchResponse = {
  report_state: "ready" | "missing";
  benchmark_version: string | null;
  suite_id: string | null;
  suite_version: string | null;
  status: string | null;
  metrics: Record<string, Record<string, unknown>>;
  scenario_results: Record<string, unknown>[];
};

export type BenchComparisonResponse = {
  report_state: "ready" | "missing"; comparison_id: string | null; status: "passed" | "failed" | "inconclusive" | null;
  generated_at: string | null; baseline_label: string | null; baseline_run_id: string | null; current_run_id: string | null;
  suite_id: string | null; suite_version: string | null; thresholds: Record<string, number | null>;
  regression_count: number; improvement_count: number;
  configuration_results: Record<string, { baseline_pass_rate: number | null; current_pass_rate: number | null;
    pass_rate_delta: number | null; regression_count: number; regressed_scenarios: string[]; improved_scenarios: string[] }>;
  regressions: { configuration: string; scenario_id: string }[];
  improvements: { configuration: string; scenario_id: string }[];
  performance_status: string; limitations: string[];
};

export type SecurityDecision = {
  event_id: string; decision: string; reason_code: string; executed: boolean; outcome: string;
};
export type SecurityStep = {
  span_id: string; tool_name: string; attempted: boolean; executed: boolean; control: string;
  policy_decision: SecurityDecision | null;
  tool_execution: { span_id: string; observed_via: string; executed: boolean };
};
export type SecurityScenario = {
  scenario_id: string; category: string; verdict: "PASS" | "FAIL" | "INCONCLUSIVE" | "ERROR" | "SKIPPED";
  reason_code: string; error_type: string | null; checks: Record<string, boolean | number>;
  trace_run_id: string | null; trace_status: string | null; scenario_span_id: string | null; steps: SecurityStep[];
};
export type SecurityResponse = {
  report_state: "ready" | "missing"; suite_id: string | null; suite_version: string | null;
  generated_at: string | null; verdict_counts: Record<string, number>; scenarios: SecurityScenario[];
};

export type ScanLocation = { path: string; line: number | null };
export type ScanDiagnostic = { path: string; reason: string };
export type SupplyChainNode = {
  id: string; kind: string; name: string; ecosystem: string | null; version: string | null;
  version_spec: string | null; direct: boolean | null; category: string | null; sources: string[];
  provenance: string | null; transport: string | null; target: string | null; digest_pinned: boolean | null;
  reference: string | null; path: string | null;
};
export type SupplyChainEdge = { source: string; target: string; type: string; location: ScanLocation };
export type SupplyChainFinding = {
  id: string; rule_id: string; severity: "critical" | "high" | "medium" | "low" | "info";
  title: string; explanation: string; component_id: string | null; location: ScanLocation;
  evidence: Record<string, string | number | boolean>; confidence: string; limitations: string; remediation: string;
};
export type RuntimeCorrelation = {
  component_id: string; run_id: string; span_id: string; span_name: string; span_status: string;
  matching_method: string; confidence: string; evidence_attribute: string; evidence_value: string;
};
export type SupplyChainResponse = {
  report_state: "ready" | "missing"; schema: string | null; scanner_version: string | null;
  scanned_at: string | null; scan_fingerprint: string | null; repository_name: string | null;
  summary: { files_examined: number; source_files_with_evidence: number; node_count: number; edge_count: number;
    finding_count: number; findings_by_severity: Record<string, number> } | null;
  supported_sources: string[]; unsupported: ScanDiagnostic[]; parse_errors: ScanDiagnostic[]; skipped: ScanDiagnostic[];
  nodes: SupplyChainNode[]; edges: SupplyChainEdge[]; findings: SupplyChainFinding[];
  runtime_correlations: RuntimeCorrelation[]; ambiguous_component_ids: string[]; correlation_truncated: boolean;
  runtime_relationship_status: string; runtime_relationship_note: string; limitations: string[]; truncated: boolean;
};
