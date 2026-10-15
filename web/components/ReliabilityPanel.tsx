"use client";

import { useCallback, useState } from "react";
import { api } from "@/lib/api";
import type { ReliabilityResponse } from "@/lib/types";
import { useRemote } from "@/lib/useRemote";
import { EmptyState, ErrorState, LoadingState } from "@/components/StatePanel";

function percentage(value: number | null) {
  return value === null ? "Unavailable" : `${(value * 100).toFixed(1)}%`;
}

function duration(value: number | null) {
  return value === null ? "Unavailable" : `${value.toFixed(2)} ms`;
}

function ModelCost({ cost }: { cost: ReliabilityResponse["model_cost"] }) {
  const title = cost.status === "priced" ? "Configured total"
    : cost.status === "partial" ? "Partial total"
    : cost.status === "unpriced" ? "Unknown · no exact rate"
    : cost.status === "no_usage" ? "No model usage recorded"
    : "Unavailable";
  const amount = cost.amount === null ? title : `${cost.currency} ${cost.amount}`;
  const explanation = cost.reason_code === "pricing_not_configured"
    ? "Set RUNFLECT_PRICING_CONFIG to a versioned local rates file. No costs are estimated."
    : cost.reason_code === "pricing_config_invalid"
      ? "The configured pricing file is invalid. No costs are estimated."
      : cost.reason_code === "database_missing"
        ? "No trace database is connected."
        : cost.status === "partial"
          ? "Amount includes priced spans only; unmatched or incomplete usage is excluded."
          : cost.status === "unpriced"
            ? "No exact provider/model rate matched the observed usage. No amount is estimated."
            : cost.status === "no_usage"
              ? "No explicit model usage was observed in this window; zero cost is not inferred."
              : "Calculated from explicit token usage and the selected local pricing configuration.";

  return <section className="model-cost-summary" aria-label="Model cost attribution">
    <div><span>Model cost</span><strong>{amount}</strong></div>
    <p>{explanation}</p>
    <small>{cost.priced_span_count} priced spans · {cost.unpriced_usage_span_count} with unpriced usage · {cost.missing_usage_span_count} without usage</small>
    {cost.config_id && <small>Rates: {cost.config_id} · {cost.config_version} · SHA-256 {cost.config_sha256}</small>}
    {cost.truncated && <small className="coverage-warning">Cost coverage uses the bounded 10,000-span sample.</small>}
  </section>;
}

export function ReliabilityPanel() {
  const [days, setDays] = useState(30);
  const loader = useCallback(() => api.reliability(days), [days]);
  const { data, error, loading, refresh } = useRemote(loader);
  return <section className="panel reliability-panel" aria-label="Run and span reliability">
    <div className="panel-header"><div><h2 className="panel-title">Reliability</h2><p className="panel-subtitle">Descriptive rates and timings from locally recorded runs and spans.</p></div>
      <label className="reliability-window">Window <select aria-label="Reliability window" value={days} onChange={(event) => setDays(Number(event.target.value))}><option value={7}>7 days</option><option value={30}>30 days</option><option value={90}>90 days</option></select></label>
    </div>
    {loading ? <LoadingState label="Calculating local reliability observations…" />
      : error ? <ErrorState message={error} onRetry={refresh} />
      : !data || data.database_state === "missing" ? <EmptyState title="No reliability data is connected."><p>Record a run to measure its observed status and span durations.</p></EmptyState>
      : data.completed_run_count === 0 && data.durations.span_count === 0 ? <EmptyState title={`No recorded execution data in the last ${data.window_days} days.`}><p>Rates remain unavailable until there are completed runs; timing samples remain unavailable until a span duration is recorded.</p></EmptyState>
      : <>
        <div className="reliability-metrics">
          <div><span>Run success</span><strong>{percentage(data.success_rate)}</strong><small>{data.run_counts.ok} succeeded / {data.completed_run_count} completed</small></div>
          <div><span>Run failure</span><strong>{percentage(data.failure_rate)}</strong><small>{data.run_counts.error} failed · {data.run_counts.cancelled} cancelled</small></div>
          <div><span>Span median</span><strong>{duration(data.durations.median_ms)}</strong><small>{data.durations.sample_count} timing samples</small></div>
          <div><span>Span p95</span><strong>{duration(data.durations.p95_ms)}</strong><small>{data.durations.unavailable_count} unavailable durations</small></div>
        </div>
        {(data.runs_truncated || data.durations.truncated) && <p className="coverage-warning">The response is capped at 10,000 recent records. Rates or duration samples use the bounded subset shown.</p>}
        <p className="reliability-definition">Window: records whose start timestamp is within the rolling UTC interval. Completion rates exclude running executions. Durations use the recorded monotonic value, with timestamp difference only when that value is missing or invalid. These are descriptive local observations, not service-level guarantees.</p>
      </>}
    {!loading && !error && data && <ModelCost cost={data.model_cost} />}
  </section>;
}
