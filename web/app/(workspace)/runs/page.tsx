"use client";

import Link from "next/link";
import { ArrowRight, ListFilter } from "lucide-react";
import { api } from "@/lib/api";
import { useRemote } from "@/lib/useRemote";
import { EmptyState, ErrorState, LoadingState } from "@/components/StatePanel";
import { StatusPill } from "@/components/StatusPill";

function date(value: string) {
  const parsed = new Date(value);
  return Number.isNaN(parsed.getTime()) ? "Unknown time" : parsed.toLocaleString();
}

export default function RunsPage() {
  const { data, error, loading, refresh } = useRemote(api.runs);
  return <>
    <div className="page-heading"><div><div className="page-eyebrow">Local workspace / Runs</div><h1>Execution runs</h1><p>Recorded run status, timing, and span completeness.</p></div><span className="heading-meta"><ListFilter size={13} /> LAST 100</span></div>
    {loading ? <LoadingState /> : error ? <ErrorState message={error} onRetry={refresh} /> : !data?.length ? <EmptyState title="No runs recorded yet."><p>Start with the checked-in quickstart, then refresh this list.</p><code className="code-line">python examples/quickstart.py</code><button className="button button-primary" onClick={refresh}>Refresh runs <ArrowRight size={14} /></button></EmptyState> : <section className="panel"><div className="panel-header"><div><h2 className="panel-title">Recent executions</h2><p className="panel-subtitle">Ordered by recorded start time · {data.length} shown</p></div></div><div className="table-wrap"><table className="data-table runs-table"><thead><tr><th>Run</th><th>Status</th><th>Duration</th><th>Spans</th><th>Failed spans</th><th>Started</th></tr></thead><tbody>{data.map((run) => <tr key={run.run_id}><td><Link className="run-link" href={`/runs/${encodeURIComponent(run.run_id)}`}>{run.name}</Link><div className="run-id">{run.run_id}</div></td><td><StatusPill status={run.status} /></td><td>{run.duration_ms === null ? "—" : `${run.duration_ms.toFixed(1)} ms`}</td><td>{run.span_count}</td><td>{run.failed_span_count}</td><td>{date(run.started_at)}</td></tr>)}</tbody></table></div></section>}
  </>;
}
