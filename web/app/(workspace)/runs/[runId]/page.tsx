"use client";

import Link from "next/link";
import { useParams } from "next/navigation";
import { ArrowLeft, CalendarClock, Clock3, GitBranch, ShieldCheck, ChevronDown, ChevronRight } from "lucide-react";
import { useCallback, useState } from "react";
import { api } from "@/lib/api";
import { useRemote } from "@/lib/useRemote";
import { EmptyState, ErrorState, LoadingState } from "@/components/StatePanel";
import { StatusPill } from "@/components/StatusPill";
import type { PolicyEvent, SpanNode } from "@/lib/types";

function SpanTree({ spans, depth = 0 }: { spans: SpanNode[]; depth?: number }) {
  return <>{spans.map((span) => <SpanItem key={span.span_id} span={span} depth={depth} />)}</>;
}

function SpanItem({ span, depth }: { span: SpanNode; depth: number }) {
  const [expanded, setExpanded] = useState(true);
  const hasChildren = span.children.length > 0;
  return <div>
    <div className="span-row" style={{ paddingLeft: `${8 + depth * 19}px` }}>
      <div className="span-name-col">{hasChildren ? <button className="span-toggle" aria-label={`${expanded ? "Collapse" : "Expand"} ${span.name}`} aria-expanded={expanded} onClick={() => setExpanded(!expanded)}>{expanded ? <ChevronDown size={13} /> : <ChevronRight size={13} />}</button> : <span className="span-leaf" aria-hidden="true" />}<span className="span-tree-mark" aria-hidden="true" /><span className="span-name" title={span.name}>{span.name}</span></div>
      <span className="span-duration">{span.duration_ms === null ? "running" : span.duration_ms < 1000 ? `${span.duration_ms.toFixed(1)} ms` : `${(span.duration_ms / 1000).toFixed(2)} s`}</span>
      <StatusPill status={span.status} />
      {span.error_type && <div className="span-detail"><span className="span-detail-label">Error type · message omitted for privacy</span><span className="span-detail-value">{span.error_type}</span></div>}
    </div>
    {Object.keys(span.attributes).length > 0 && <div className="span-attrs" style={{ paddingLeft: `${34 + depth * 19}px` }}>{Object.entries(span.attributes).map(([key, value]) => <span key={key} className="attr-tag">{key}={String(value)}</span>)}</div>}
    {hasChildren && expanded && <SpanTree spans={span.children} depth={depth + 1} />}
  </div>;
}

function PolicyTable({ events }: { events: PolicyEvent[] }) {
  if (!events.length) return <div className="table-empty">No policy events were attached to this run.</div>;
  return <div className="table-wrap"><table className="data-table"><thead><tr><th>Tool</th><th>Decision</th><th>Outcome</th><th>Executed</th><th>Policy</th></tr></thead><tbody>{events.map((event) => <tr key={event.event_id}><td>{event.tool_name}</td><td>{event.decision}</td><td>{event.outcome}</td><td>{event.executed === null ? "pending" : event.executed ? "yes" : "no"}</td><td>{event.policy_id ? `${event.policy_id}${event.policy_version ? ` · ${event.policy_version}` : ""}` : "—"}</td></tr>)}</tbody></table></div>;
}

export default function RunDetailPage() {
  const params = useParams<{ runId: string }>();
  const id = typeof params.runId === "string" ? params.runId : "";
  const loader = useCallback(() => api.run(id), [id]);
  const { data, error, loading, refresh } = useRemote(loader);
  if (loading) return <LoadingState label="Loading recorded trace…" />;
  if (error) return <><Link className="back-link" href="/runs"><ArrowLeft size={14} /> All runs</Link><ErrorState message={error} onRetry={refresh} /></>;
  if (!data) return null;
  const run = data.run;
  return <>
    <Link className="back-link" href="/runs"><ArrowLeft size={14} /> All runs</Link>
    <div className="trace-header"><div className="trace-title"><h2>{run.name}</h2><div className="trace-id">{run.run_id}</div><div className="trace-facts"><span><CalendarClock size={13} />{new Date(run.started_at).toLocaleString()}</span><span><Clock3 size={13} />{run.duration_ms === null ? "In progress" : `${run.duration_ms.toFixed(1)} ms`}</span><span><GitBranch size={13} />{run.span_count} spans</span><span><ShieldCheck size={13} />{data.policy_events.length} policy events</span></div></div><StatusPill status={run.status} /></div>
    <section className="panel trace-panel"><div className="panel-header"><div><h2 className="panel-title">Span hierarchy</h2><p className="panel-subtitle">Parent-child relationships from the recorded trace</p></div><span className="heading-meta">PAYLOADS OMITTED</span></div>
      {data.spans.length ? <><div className="trace-tree"><div className="span-column-head"><span>SPAN / OPERATION</span><span>DURATION</span><span>STATUS</span></div><SpanTree spans={data.spans} /></div><div className="trace-legend"><span><i className="decision-color" />Success</span><span><i className="decision-color deny" />Error</span><span><i className="decision-color approval" />Cancelled / running</span><span>Safe scalar attributes only</span></div></> : <EmptyState title="This run has no recorded spans."><p>The run record exists, but no spans were written.</p></EmptyState>}
    </section>
    <section className="panel policy-events-panel"><div className="panel-header"><div><h2 className="panel-title">Policy audit</h2><p className="panel-subtitle">Durable decisions associated with this run · approval data is not shown</p></div></div><PolicyTable events={data.policy_events} /></section>
  </>;
}
