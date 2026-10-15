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
