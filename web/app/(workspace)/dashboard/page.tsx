"use client";

import Link from "next/link";
import { Activity, ArrowRight, Ban, CheckCircle2, CircleHelp, Clock3, Database, ShieldCheck, Sparkles } from "lucide-react";
import { api } from "@/lib/api";
import { useRemote } from "@/lib/useRemote";
import { EmptyState, ErrorState, LoadingState } from "@/components/StatePanel";
import { StatusPill } from "@/components/StatusPill";
import { OverviewEvidence } from "@/components/OverviewEvidence";
import { ReliabilityPanel } from "@/components/ReliabilityPanel";

function duration(value: number | null) {
  if (value === null) return "—";
  return value < 1000 ? `${value.toFixed(1)} ms` : `${(value / 1000).toFixed(2)} s`;
}

function date(value: string) {
  const parsed = new Date(value);
  return Number.isNaN(parsed.getTime()) ? "Unknown time" : parsed.toLocaleString(undefined, { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });
}

export default function DashboardPage() {
  const { data, error, loading, refresh } = useRemote(api.overview);
  if (loading) return <LoadingState />;
  if (error) return <ErrorState message={error} onRetry={refresh} />;
  if (!data) return null;
  const empty = data.database_state === "missing" || data.total_runs === 0;

  return <>
    <div className="page-heading"><div><div className="page-eyebrow">Local workspace / Overview</div><h1>Execution overview</h1><p>Your agent runs, policy decisions, and captured evidence in one place.</p></div><span className="heading-meta">{data.database_state === "ready" ? "LIVE FROM SQLITE" : "WAITING FOR DATABASE"}</span></div>
    {empty ? <div className="onboarding-grid">
      <EmptyState title="Your local workspace is ready for its first trace.">
        <p>Run the quickstart to record a real execution. Refresh this page to load the new local evidence.</p>
        <code className="code-line">python examples/quickstart.py</code>
        <button className="button button-primary" onClick={refresh}>Refresh local data <ArrowRight size={14} /></button>
      </EmptyState>
      <div className="onboarding-notes">
        <div className="info-tile"><Database size={17} /><div><strong>Local database</strong><p>Set RUNFLECT_DB to point the API at a specific SQLite file.</p></div></div>
        <div className="info-tile"><ShieldCheck size={17} /><div><strong>Policy events</strong><p>Wrap a harmless tool with ToolGuard to inspect real decisions here.</p></div></div>
        <div className="info-tile"><CircleHelp size={17} /><div><strong>Nothing is simulated</strong><p>Counts stay at zero until your code creates records.</p></div></div>
      </div>
    </div> : <>
      <div className="metric-grid">
        <div className="metric-card"><div className="metric-label">Total runs <Activity size={15} /></div><div className="metric-value">{data.total_runs.toLocaleString()}</div><div className="metric-foot">Recorded in this SQLite database</div></div>
        <div className="metric-card"><div className="metric-label">Failed runs <Ban size={15} /></div><div className="metric-value">{data.failed_runs.toLocaleString()}</div><div className="metric-foot">Terminal status: error</div></div>
        <div className="metric-card"><div className="metric-label">Recorded spans <Clock3 size={15} /></div><div className="metric-value">{data.total_spans.toLocaleString()}</div><div className="metric-foot">Nested operations observed</div></div>
        <div className="metric-card"><div className="metric-label">Policy decisions <ShieldCheck size={15} /></div><div className="metric-value">{Object.values(data.policy_decisions).reduce((sum, value) => sum + value, 0).toLocaleString()}</div><div className="metric-foot">Audited tool calls</div></div>
      </div>
      <div className="content-grid">
        <section className="panel"><div className="panel-header"><div><h2 className="panel-title">Recent runs</h2><p className="panel-subtitle">Latest recorded executions</p></div><Link className="panel-link" href="/runs">All runs <ArrowRight size={13} /></Link></div>
          <div className="table-wrap"><table className="data-table"><thead><tr><th>Execution</th><th>Status</th><th>Duration</th><th>Spans</th><th>Started</th></tr></thead><tbody>{data.recent_runs.map((run) => <tr key={run.run_id}><td><Link className="run-link" href={`/runs/${encodeURIComponent(run.run_id)}`}>{run.name}</Link>{run.status === "error" && <Link className="failure-review-link" href={`/runs/${encodeURIComponent(run.run_id)}`} aria-label={`Investigate failed run ${run.name}`}>Investigate failure</Link>}<div className="run-id">{run.run_id.slice(0, 8)}</div></td><td><StatusPill status={run.status} /></td><td>{duration(run.duration_ms)}</td><td>{run.span_count}{run.failed_span_count > 0 && <span className="failed-inline"> · {run.failed_span_count} failed</span>}</td><td>{date(run.started_at)}</td></tr>)}</tbody></table></div>
        </section>
        <section className="panel"><div className="panel-header"><div><h2 className="panel-title">Policy decisions</h2><p className="panel-subtitle">Stored tool audit events</p></div><Link className="panel-link" href="/policies">View audit <ArrowRight size={13} /></Link></div><div className="decision-list">
          <div className="decision-row"><span className="decision-name"><i className="decision-color" />Allow</span><strong className="decision-count">{data.policy_decisions.allow ?? 0}</strong></div>
          <div className="decision-row"><span className="decision-name"><i className="decision-color deny" />Deny</span><strong className="decision-count">{data.policy_decisions.deny ?? 0}</strong></div>
          <div className="decision-row"><span className="decision-name"><i className="decision-color approval" />Approval required</span><strong className="decision-count">{data.policy_decisions.approval_required ?? 0}</strong></div>
        </div></section>
      </div>
      <div className="overview-footer"><div className="info-tile"><CheckCircle2 size={17} /><div><strong>Trace evidence stays local</strong><p>Raw span inputs and outputs are omitted from this API. Inspect payloads through the existing CLI when your retention policy allows it.</p></div></div><div className="info-tile"><Sparkles size={17} /><div><strong>Benchmark results</strong><p>Connect a report generated by Runflect Bench to review actual scenario outcomes.</p><Link href="/bench" className="panel-link">Open Bench <ArrowRight size={12} /></Link></div></div></div>
    </>}
    <OverviewEvidence />
    <ReliabilityPanel />
  </>;
}
