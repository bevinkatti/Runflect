"use client";

import Link from "next/link";
import { useParams } from "next/navigation";
import { ArrowLeft, CalendarClock, Clock3, GitBranch, ShieldCheck, ChevronDown, ChevronRight } from "lucide-react";
import { useCallback, useEffect, useMemo, useState } from "react";
import { api } from "@/lib/api";
import { useRemote } from "@/lib/useRemote";
import { EmptyState, ErrorState, LoadingState } from "@/components/StatePanel";
import { StatusPill } from "@/components/StatusPill";
import type { PolicyEvent, SpanNode } from "@/lib/types";
import { RelatedEvidence } from "@/components/RelatedEvidence";

function flatten(spans: SpanNode[]): SpanNode[] {
  return spans.flatMap((span) => [span, ...flatten(span.children)]);
}

function SpanTree({
  spans,
  depth = 0,
  selectedSpanId,
  onSelect,
}: {
  spans: SpanNode[];
  depth?: number;
  selectedSpanId: string | null;
  onSelect: (span: SpanNode) => void;
}) {
  return <ul className="span-tree-list" aria-label={depth === 0 ? "Recorded span hierarchy" : undefined}>
    {spans.map((span) => <SpanItem key={span.span_id} span={span} depth={depth} selectedSpanId={selectedSpanId} onSelect={onSelect} />)}
  </ul>;
}

function SpanItem({ span, depth, selectedSpanId, onSelect }: {
  span: SpanNode;
  depth: number;
  selectedSpanId: string | null;
  onSelect: (span: SpanNode) => void;
}) {
  const [expanded, setExpanded] = useState(true);
  const hasChildren = span.children.length > 0;
  const selected = selectedSpanId === span.span_id;
  return <li className="span-tree-item">
    <div id={`span-${span.span_id}`} className={`span-row ${selected ? "span-row-selected" : ""}`} style={{ paddingLeft: `${8 + depth * 19}px` }}>
      <div className="span-name-col">
        {hasChildren ? <button className="span-toggle" aria-label={`${expanded ? "Collapse" : "Expand"} ${span.name}`} aria-expanded={expanded} onClick={() => setExpanded(!expanded)}>{expanded ? <ChevronDown size={13} /> : <ChevronRight size={13} />}</button> : <span className="span-leaf" aria-hidden="true" />}
        <span className="span-tree-mark" aria-hidden="true" />
        <button className="span-select" aria-pressed={selected} aria-label={`Select span: ${span.name}`} onClick={() => onSelect(span)}>{span.name}</button>
      </div>
      <span className="span-duration">{span.duration_ms === null ? "running" : span.duration_ms < 1000 ? `${span.duration_ms.toFixed(1)} ms` : `${(span.duration_ms / 1000).toFixed(2)} s`}</span>
      <StatusPill status={span.status} />
    </div>
    {hasChildren && expanded && <SpanTree spans={span.children} depth={depth + 1} selectedSpanId={selectedSpanId} onSelect={onSelect} />}
  </li>;
}

function safeDate(value: string | null) {
  if (!value) return "Not recorded";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? "Unknown" : date.toLocaleString();
}

function SpanDetails({ span }: { span: SpanNode | null }) {
  if (!span) return <EmptyState title="Select a span to inspect it."><p>Choose any span in the hierarchy to see its safe metadata and recorded timing.</p></EmptyState>;
  const attributes = Object.entries(span.attributes);
  return <section className="panel span-details" aria-label="Selected span details" aria-live="polite">
    <div className="panel-header"><div><h2 className="panel-title">Span details</h2><p className="panel-subtitle">Safe metadata from the recorded trace</p></div><StatusPill status={span.status} /></div>
    <h3>{span.name}</h3>
    <dl className="span-detail-grid">
      <div><dt>Started</dt><dd>{safeDate(span.started_at)}</dd></div>
      <div><dt>Ended</dt><dd>{safeDate(span.ended_at)}</dd></div>
      <div><dt>Duration</dt><dd>{span.duration_ms === null ? "Not recorded" : `${span.duration_ms.toFixed(2)} ms`}</dd></div>
      <div><dt>Span ID</dt><dd className="mono">{span.span_id}</dd></div>
      <div><dt>Parent span</dt><dd className="mono">{span.parent_span_id ?? "Root span"}</dd></div>
      <div><dt>Error type</dt><dd>{span.error_type ?? "None recorded"}</dd></div>
    </dl>
    <div className="span-detail-attributes"><h4>Safe attributes</h4>{attributes.length ? <div className="span-attrs">{attributes.map(([key, value]) => <span key={key} className="attr-tag">{key}={String(value)}</span>)}</div> : <p>No safe attributes were recorded for this span.</p>}</div>
    <p className="span-privacy-note">Inputs, outputs, error messages, credentials, and approval data are not exposed in this view.</p>
  </section>;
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
  const [selectedSpanId, setSelectedSpanId] = useState<string | null>(null);
  const spans = useMemo(() => data ? flatten(data.spans) : [], [data]);
  useEffect(() => {
    const spanId = window.location.hash.startsWith("#span-") ? window.location.hash.slice("#span-".length) : "";
    if (!spanId || !spans.some((span) => span.span_id === spanId)) return;
    setSelectedSpanId(spanId);
    document.getElementById(`span-${spanId}`)?.scrollIntoView({ block: "center" });
  }, [spans]);
  const selectedSpan = spans.find((span) => span.span_id === selectedSpanId) ?? spans[0] ?? null;
  const selectSpan = (span: SpanNode) => setSelectedSpanId(span.span_id);

  if (loading) return <LoadingState label="Loading recorded trace…" />;
  if (error === "Run not found.") return <><Link className="back-link" href="/runs"><ArrowLeft size={14} /> All runs</Link><EmptyState title="Run not found."><p>This run identifier is invalid or no longer exists in the configured local database.</p></EmptyState></>;
  if (error) return <><Link className="back-link" href="/runs"><ArrowLeft size={14} /> All runs</Link><ErrorState message={error} onRetry={refresh} /></>;
  if (!data) return null;
  const run = data.run;
  return <>
    <Link className="back-link" href="/runs"><ArrowLeft size={14} /> All runs</Link>
    <div className="trace-header"><div className="trace-title"><h2>{run.name}</h2><div className="trace-id">{run.run_id}</div><div className="trace-facts"><span><CalendarClock size={13} />{safeDate(run.started_at)}</span><span><Clock3 size={13} />{run.duration_ms === null ? "In progress" : `${run.duration_ms.toFixed(1)} ms`}</span><span><GitBranch size={13} />{run.span_count} spans</span><span><ShieldCheck size={13} />{data.policy_events.length} policy events</span></div></div><StatusPill status={run.status} /></div>
    <section className="panel trace-panel"><div className="panel-header"><div><h2 className="panel-title">Span hierarchy</h2><p className="panel-subtitle">Select a span to inspect recorded status, timing, and safe attributes.</p></div><span className="heading-meta">PAYLOADS OMITTED</span></div>
      {data.spans.length ? <><div className="trace-investigation-grid"><div className="trace-tree"><div className="span-column-head"><span>SPAN / OPERATION</span><span>DURATION</span><span>STATUS</span></div><SpanTree spans={data.spans} selectedSpanId={selectedSpan?.span_id ?? null} onSelect={selectSpan} /></div><SpanDetails span={selectedSpan} /></div><div className="trace-legend"><span><i className="decision-color" />Success</span><span><i className="decision-color deny" />Error</span><span><i className="decision-color approval" />Cancelled / running</span><span>Safe scalar attributes only</span></div></> : <EmptyState title="This run has no recorded spans."><p>The run record exists, but no spans were written.</p></EmptyState>}
    </section>
    <section className="panel policy-events-panel"><div className="panel-header"><div><h2 className="panel-title">Policy audit</h2><p className="panel-subtitle">Durable decisions associated with this run · approval data is not shown</p></div></div><PolicyTable events={data.policy_events} /></section>
    <RelatedEvidence runId={run.run_id} spans={spans} />
  </>;
}
