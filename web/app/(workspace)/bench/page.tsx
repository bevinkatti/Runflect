"use client";

import { Activity, ArrowUpRight, ChartNoAxesColumnIncreasing } from "lucide-react";
import { api } from "@/lib/api";
import { useRemote } from "@/lib/useRemote";
import { EmptyState, ErrorState, LoadingState } from "@/components/StatePanel";
import { StatusPill } from "@/components/StatusPill";

type Ratio = { numerator?: number; denominator?: number; value?: number | null };
const modes = [
  { key: "baseline", label: "Baseline", detail: "Control · no policy, audit, or trace recording" },
  { key: "policy_enforcement", label: "Policy enforcement", detail: "ToolGuard evaluation and durable audit" },
  { key: "recording_and_enforcement", label: "Recorded + enforced", detail: "Policy evaluation, audit, and Run/Span recording" },
];

function ratio(value: unknown) {
  if (!value || typeof value !== "object") return "Unavailable";
  const item = value as Ratio;
  if (typeof item.value !== "number") return "Unavailable";
  const pct = `${(item.value * 100).toFixed(1)}%`;
  return typeof item.numerator === "number" && typeof item.denominator === "number" ? `${pct} · ${item.numerator}/${item.denominator}` : pct;
}

function numberValue(value: unknown) {
  return typeof value === "number" ? value.toLocaleString() : "—";
}

export default function BenchPage() {
  const { data, error, loading, refresh } = useRemote(api.bench);
  if (loading) return <LoadingState label="Looking for a configured Bench report…" />;
  if (error) return <ErrorState message={error} onRetry={refresh} />;
  if (!data) return null;
  return <>
    <div className="page-heading"><div><div className="page-eyebrow">Local workspace / Bench</div><h1>Runflect Bench</h1><p>Versioned scenario outcomes from a configured local report.</p></div>{data.report_state === "ready" && <span className="heading-meta">SUITE {data.suite_version}</span>}</div>
    <BenchComparisonPanel />
    {data.report_state === "missing" ? <EmptyState title="No Bench report is connected."><p>Generate a report with the bundled suite, then point the local API at that file. Example reports are not shown as live results.</p><code className="code-line">runflect bench run --output .runflect/bench-report.json</code><code className="code-line">$env:RUNFLECT_BENCH_REPORT = ".runflect/bench-report.json"</code></EmptyState> : <>
      <div className="bench-intro"><div><div className="page-eyebrow">{data.suite_id} · v{data.suite_version}</div><h2>Observed scenario outcomes</h2><p>Actual values from the report file connected to the local API.</p></div><StatusPill status={data.status || "unknown"} /></div>
      <div className="bench-configs">{modes.map((mode) => {
        const metrics = data.metrics[mode.key] || {};
        const pass = metrics.scenario_pass_rate as Ratio | undefined;
        const passValue = pass && typeof pass.value === "number" ? Math.max(0, Math.min(100, pass.value * 100)) : 0;
        return <section key={mode.key} className={`bench-config ${mode.key === "baseline" ? "bench-baseline" : ""}`}><div className="bench-config-header"><div><span className="bench-config-label">{mode.label}</span><p>{mode.detail}</p></div><span className="bench-config-count">{numberValue(metrics.scenario_count)} cases</span></div>
          <div className="bench-score"><div className="bench-score-top"><span>Scenario pass rate</span><strong>{ratio(metrics.scenario_pass_rate)}</strong></div><div className="metric-track"><div className="metric-fill" style={{ width: `${passValue}%` }} /></div></div>
          <div className="bench-mini"><span>Policy accuracy <b>{ratio(metrics.policy_decision_accuracy)}</b></span><span>Trace completeness <b>{ratio(metrics.trace_completeness)}</b></span></div>
        </section>;
      })}</div>
      <section className="panel bench-results"><div className="panel-header"><div><h2 className="panel-title">Scenario results</h2><p className="panel-subtitle">{data.scenario_results.length} report rows · all configured modes</p></div><ChartNoAxesColumnIncreasing size={15} className="panel-icon" /></div>
        {!data.scenario_results.length ? <div className="table-empty">The connected report has no scenario rows.</div> : <div className="table-wrap"><table className="data-table"><thead><tr><th>Scenario</th><th>Category</th><th>Mode</th><th>Expected</th><th>Observed</th><th>Result</th></tr></thead><tbody>{data.scenario_results.map((row, index) => <tr key={`${String(row.scenario_id)}:${String(row.configuration)}:${index}`}><td>{String(row.scenario_id ?? "unknown")}</td><td>{String(row.category ?? "—")}</td><td>{String(row.configuration ?? "—")}</td><td>{String(row.expected_decision ?? "—")}</td><td>{String(row.actual_decision ?? "—")}</td><td><StatusPill status={row.scenario_passed === true ? "passed" : "error"} /></td></tr>)}</tbody></table></div>}
      </section>
      <div className="bench-disclaimer"><Activity size={14} /><p>Baseline intentionally bypasses policy and may run harmless fixture actions. Bench measurements are local observations, not general performance or security guarantees. See the versioned report and metric definitions in the repository docs.</p><ArrowUpRight size={13} /></div>
    </>}
  </>;
}

function BenchComparisonPanel() {
  const { data, error, loading, refresh } = useRemote(api.benchComparison);
  if (loading) return <div className="panel bench-comparison"><LoadingState label="Checking for a Bench baseline comparison…" /></div>;
  if (error) return <div className="panel bench-comparison"><ErrorState message={error} onRetry={refresh} /></div>;
  if (!data || data.report_state === "missing") return <section className="panel bench-comparison"><div className="panel-header"><div><h2 className="panel-title">Regression comparison</h2><p className="panel-subtitle">No persisted baseline comparison is connected.</p></div></div><p>Save a baseline and compare a current report to see scenario changes.</p><code className="code-line">runflect bench baseline save --report .runflect/bench-report.json --output .runflect/bench-baseline.json</code><code className="code-line">runflect bench compare --baseline .runflect/bench-baseline.json --current .runflect/bench-report.json --output .runflect/bench-comparison.json</code></section>;
  return <section className="panel bench-comparison" data-testid="bench-comparison"><div className="panel-header"><div><h2 className="panel-title">Regression comparison</h2><p className="panel-subtitle">{data.baseline_label} · suite {data.suite_id} v{data.suite_version}</p></div><StatusPill status={data.status || "unknown"} /></div>
    <div className="bench-compare-summary"><strong>{data.regression_count} regressions</strong><span>{data.improvement_count} improvements</span><span>Timing: {data.performance_status.replaceAll("_", " ")}</span></div>
    <div className="bench-compare-configs">{Object.entries(data.configuration_results).map(([name, result]) => <div key={name}><strong>{name.replaceAll("_", " ")}</strong><span>{result.baseline_pass_rate === null ? "—" : `${(result.baseline_pass_rate * 100).toFixed(1)}%`} → {result.current_pass_rate === null ? "—" : `${(result.current_pass_rate * 100).toFixed(1)}%`}</span><small>{result.pass_rate_delta === null ? "No pass-rate delta" : `${result.pass_rate_delta >= 0 ? "+" : ""}${(result.pass_rate_delta * 100).toFixed(1)} percentage points`}</small></div>)}</div>
    {data.regressions.length > 0 ? <><h3>Regressed scenarios</h3><ul className="bench-regression-list">{data.regressions.map((item, index) => <li key={`${item.configuration}:${item.scenario_id}:${index}`}><strong>{item.scenario_id}</strong><span>{item.configuration.replaceAll("_", " ")}</span></li>)}</ul></> : <p>No scenario regressions were found under this comparison.</p>}
    <p className="bench-comparison-note">Comparison is based on exact compatible suite identities and persisted scenario outcomes. It does not claim general agent quality or statistical significance.</p>
  </section>;
}
