"use client";

import Link from "next/link";
import { ArrowUpRight, GitBranch, ShieldAlert } from "lucide-react";
import { api } from "@/lib/api";
import { useRemote } from "@/lib/useRemote";
import type { SpanNode } from "@/lib/types";
import { StatusPill } from "@/components/StatusPill";

function flatten(spans: SpanNode[]): SpanNode[] {
  return spans.flatMap((span) => [span, ...flatten(span.children)]);
}

export function RelatedEvidence({ runId, spans }: { runId: string; spans: SpanNode[] }) {
  const security = useRemote(api.security);
  const supplyChain = useRemote(api.supplyChain);
  const spanIds = new Set(flatten(spans).map((span) => span.span_id));
  const scenarios = security.data?.scenarios.filter((item) => item.trace_run_id === runId) ?? [];
  const correlations = supplyChain.data?.runtime_correlations.filter(
    (item) => item.run_id === runId && spanIds.has(item.span_id),
  ) ?? [];
  const waiting = security.loading || supplyChain.loading;

  return <section className="panel related-evidence" aria-label="Related investigation evidence">
    <div className="panel-header"><div><h2 className="panel-title">Related evidence</h2><p className="panel-subtitle">Only explicit identifiers and report references are joined to this run.</p></div><GitBranch size={15} className="panel-icon" /></div>
    {waiting ? <p className="unknown-link">Checking configured security and supply-chain reports…</p> : <>
      <div className="related-evidence-grid">
        <section><h3><ShieldAlert size={14} /> Security scenarios</h3>
          {security.error ? <p className="unknown-link">Security report unavailable: {security.error} <button className="inline-retry" onClick={security.refresh}>Retry</button></p>
            : scenarios.length ? <ul>{scenarios.map((scenario) => <li key={scenario.scenario_id}>
              <div><strong>{scenario.scenario_id}</strong><StatusPill status={scenario.verdict} /></div>
              <small>Report references this trace run. Policy decisions and mock execution remain separate evidence.</small>
              {scenario.scenario_span_id && spanIds.has(scenario.scenario_span_id) && <Link href={`/runs/${runId}#span-${scenario.scenario_span_id}`}>Open scenario span</Link>}
              {scenario.steps.filter((step) => spanIds.has(step.span_id)).map((step) => <small key={step.span_id}>Span {step.span_id} · {step.tool_name} · observed executed: {String(step.tool_execution.executed)}{step.policy_decision ? ` · ${step.policy_decision.decision}/${step.policy_decision.outcome}` : " · no policy record"}</small>)}
            </li>)}</ul> : <p className="unknown-link">No security report record references this trace. No relationship is inferred from tool names.</p>}
        </section>
        <section><h3><GitBranch size={14} /> Component attribution</h3>
          {supplyChain.error ? <p className="unknown-link">Supply-chain report unavailable: {supplyChain.error} <button className="inline-retry" onClick={supplyChain.refresh}>Retry</button></p>
            : correlations.length ? <ul>{correlations.map((item) => <li key={`${item.run_id}:${item.span_id}`}>
              <div><strong>{item.component_id}</strong><StatusPill status={item.span_status} /></div>
              <small>{item.span_name} · {item.matching_method} · {item.confidence} confidence</small>
              <small>Explicit caller attribute: {item.evidence_attribute}={item.evidence_value}. This does not prove causality.</small>
              <Link href={`/runs/${runId}#span-${item.span_id}`}>Open attributed span</Link>
            </li>)}</ul> : <p className="unknown-link">No unique explicit component attribution in the configured scan matches this run. The relationship remains unknown.</p>}
        </section>
      </div>
      <div className="related-evaluation-note"><ArrowUpRight size={13} /><span>Bench regression reports remain separate: they do not contain proven references to this recorder trace.</span><Link href="/bench">Review evaluation evidence</Link></div>
      <p className="investigation-limit">Observed: the nested spans and policy events above are stored for this run. Interpretation: related report evidence appears only when its report carries an exact run/span reference. No root cause or missing edge is inferred.</p>
    </>}
  </section>;
}
