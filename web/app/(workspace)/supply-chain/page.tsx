"use client";

import { ArrowRight, Boxes, CircleAlert, FileSearch, GitBranch, ShieldAlert } from "lucide-react";
import Link from "next/link";
import { api } from "@/lib/api";
import { useRemote } from "@/lib/useRemote";
import { EmptyState, ErrorState, LoadingState } from "@/components/StatePanel";
import type { RuntimeCorrelation, SupplyChainNode } from "@/lib/types";

const powershell = [
  "New-Item -ItemType Directory -Force .runflect | Out-Null",
  "runflect supply-chain scan . --output .runflect/supply-chain-report.json",
  '$env:RUNFLECT_SUPPLY_CHAIN_REPORT = ".runflect/supply-chain-report.json"',
];

function nodeLabel(node: SupplyChainNode | undefined, fallback: string) {
  if (!node) return fallback;
  if (node.kind === "dependency") return `${node.name}${node.version ? `@${node.version}` : node.version_spec ? ` ${node.version_spec}` : ""}`;
  return node.name;
}

function TraceLinks({ matches }: { matches: RuntimeCorrelation[] }) {
  if (!matches.length) return <span className="unknown-link">No explicit runtime relationship is established.</span>;
  return <ul className="runtime-trace-links">{matches.map((match) => <li key={`${match.run_id}:${match.span_id}`}>
    <Link href={`/runs/${match.run_id}#span-${match.span_id}`}>{match.span_name} · {match.span_status} · inspect run</Link>
    <small>Explicit caller attribution via {match.evidence_attribute}; this does not establish causation.</small>
  </li>)}</ul>;
}

export default function SupplyChainPage() {
  const { data, error, loading, refresh } = useRemote(api.supplyChain);
  if (loading) return <LoadingState label="Loading the configured repository scan…" />;
  if (error) return <ErrorState message={error} onRetry={refresh} />;
  if (!data) return null;
  const nodesById = new Map(data.nodes.map((node) => [node.id, node]));
  const correlationsById = new Map<string, RuntimeCorrelation[]>();
  for (const correlation of data.runtime_correlations) {
    correlationsById.set(correlation.component_id, [...(correlationsById.get(correlation.component_id) ?? []), correlation]);
  }
  const ambiguousIds = new Set(data.ambiguous_component_ids);

  return <>
    <div className="page-heading"><div><div className="page-eyebrow">Local workspace / Supply chain</div><h1>Repository evidence</h1><p>Static inventory and explainable configuration findings from one explicitly scanned repository.</p></div>{data.report_state === "ready" && <span className="heading-meta">LOCAL STATIC SCAN</span>}</div>
    {data.report_state === "missing" || !data.summary ? <EmptyState title="No repository scan report is connected."><p>Scan a repository explicitly, then point the local API to the versioned JSON report. The scanner does not download advisory data or run repository code.</p>{powershell.map((command) => <code className="code-line" key={command}>{command}</code>)}<p>Start or restart the API after setting the report path. See <Link href="/runs">recorded traces</Link> separately; static repository evidence is not automatically linked to runtime behavior.</p></EmptyState> : <>
      <section className="supply-summary" aria-label="Scan summary">
        <div className="supply-stat"><span><FileSearch size={14} /> Files examined</span><strong>{data.summary.files_examined.toLocaleString()}</strong></div>
        <div className="supply-stat"><span><Boxes size={14} /> Components</span><strong>{data.summary.node_count.toLocaleString()}</strong></div>
        <div className="supply-stat"><span><GitBranch size={14} /> Evidence edges</span><strong>{data.summary.edge_count.toLocaleString()}</strong></div>
        <div className="supply-stat"><span><ShieldAlert size={14} /> Findings</span><strong>{data.summary.finding_count.toLocaleString()}</strong></div>
      </section>

      <div className="supply-integrity-note"><CircleAlert size={16} /><div><strong>Runtime connection: {data.runtime_relationship_status === "explicit_attribution" ? "explicit attribution recorded" : "unknown"}</strong><p>{data.runtime_relationship_note}</p></div><Link href="/runs">Inspect traces <ArrowRight size={12} /></Link></div>
      {data.correlation_truncated && <p className="coverage-warning">Runtime evidence is limited to the newest 10,000 spans with stored attributes.</p>}

      <section className="panel supply-findings"><div className="panel-header"><div><h2 className="panel-title">Explainable findings</h2><p className="panel-subtitle">Rule, source location, evidence, and a concrete next step</p></div><span className="supply-meta">{data.findings.length} shown · fingerprint {data.scan_fingerprint?.slice(0, 12) ?? "unknown"}</span></div>
        {!data.findings.length ? <div className="table-empty">No configured static rules matched. This is not an advisory scan or proof that the repository is risk-free.</div> : <div className="supply-finding-list">{data.findings.map((finding) => <article className="supply-finding" key={finding.id}>
          <div className="supply-finding-top"><span className={`supply-severity severity-${finding.severity}`}>{finding.severity}</span><code>{finding.rule_id}</code><span className="supply-confidence">confidence {finding.confidence}</span></div>
          <h3>{finding.title}</h3><p>{finding.explanation}</p>
          <div className="supply-evidence"><span>Evidence</span><code>{finding.location.path}{finding.location.line ? `:${finding.location.line}` : ""}</code>{Object.entries(finding.evidence).map(([key, value]) => <code key={key}>{key}: {String(value)}</code>)}</div>
          <div className="supply-remediation"><strong>Suggested review</strong><span>{finding.remediation}</span></div>
          <small>{finding.limitations}</small>
          <div className="finding-runtime"><strong>Runtime evidence</strong>{finding.component_id ? <TraceLinks matches={correlationsById.get(finding.component_id) ?? []} /> : <span className="unknown-link">This finding has no unique component identity, so its runtime relationship is unknown.</span>}</div>
        </article>)}</div>}
      </section>

      <section className="panel runtime-components"><div className="panel-header"><div><h2 className="panel-title">Component runtime evidence</h2><p className="panel-subtitle">Only exact, unique IDs explicitly recorded on spans are shown as links.</p></div><Boxes size={15} className="panel-icon" /></div>
        {!data.nodes.length ? <div className="table-empty">No unique components are available for runtime matching.</div> : <ul className="runtime-component-list">{data.nodes.slice(0, 100).map((node) => <li key={node.id}>
          <div><strong>{nodeLabel(node, node.id)}</strong><code>{node.id}</code></div>
          <div>{ambiguousIds.has(node.id) ? <span className="unknown-link">Identifier collision in report; no link is verified.</span> : <TraceLinks matches={correlationsById.get(node.id) ?? []} />}</div>
        </li>)}</ul>}
        {data.ambiguous_component_ids.length > 0 && <p className="coverage-warning">{data.ambiguous_component_ids.length} duplicate component identifier(s) were excluded from correlation.</p>}
        {data.nodes.length > 100 && <p className="coverage-warning">Showing the first 100 of {data.nodes.length} components.</p>}
      </section>

      <div className="supply-lower-grid">
        <section className="panel"><div className="panel-header"><div><h2 className="panel-title">Dependency relationships</h2><p className="panel-subtitle">Edges extracted from manifests and lockfiles</p></div><GitBranch size={15} className="panel-icon" /></div>
          {!data.edges.length ? <div className="table-empty">No supported dependency edges were found.</div> : <div className="table-wrap"><table className="data-table supply-table"><thead><tr><th>From</th><th>Relationship</th><th>To</th><th>Evidence</th></tr></thead><tbody>{data.edges.slice(0, 80).map((edge, index) => {
            return <tr key={`${edge.source}:${edge.type}:${edge.target}:${index}`}><td>{nodeLabel(nodesById.get(edge.source), edge.source)}</td><td>{edge.type}</td><td>{nodeLabel(nodesById.get(edge.target), edge.target)}</td><td className="mono">{edge.location.path}{edge.location.line ? `:${edge.location.line}` : ""}</td></tr>;
          })}</tbody></table></div>}
        </section>
        <section className="panel"><div className="panel-header"><div><h2 className="panel-title">Scan coverage</h2><p className="panel-subtitle">{data.scanned_at ? new Date(data.scanned_at).toLocaleString() : "Scan time unavailable"} · {data.repository_name ?? "repository"}</p></div><FileSearch size={15} className="panel-icon" /></div>
          <div className="coverage-counts"><span>Supported sources <b>{data.supported_sources.length}</b></span><span>Unsupported <b>{data.unsupported.length}</b></span><span>Parse errors <b>{data.parse_errors.length}</b></span><span>Skipped <b>{data.skipped.length}</b></span></div>
          {data.truncated && <p className="coverage-warning">The API bounded this report; some rows are omitted.</p>}
          <details className="coverage-details"><summary>Coverage details and limitations</summary>
            <ul>{data.limitations.map((item) => <li key={item}>{item}</li>)}</ul>
            {[...data.unsupported.map((item) => ({ ...item, group: "Unsupported" })), ...data.parse_errors.map((item) => ({ ...item, group: "Parse error" }))].slice(0, 30).map((item, index) => <p className="coverage-item" key={`${item.group}:${item.path}:${index}`}><strong>{item.group}</strong> <code>{item.path}</code> · {item.reason}</p>)}
          </details>
        </section>
      </div>
      <p className="supply-disclaimer">Findings are deterministic static checks, not known-vulnerability matches or an overall security score. Runtime links require an exact, unique component ID explicitly recorded by the application; they do not prove dependency use, source provenance, code reachability, or scenario reproduction.</p>
    </>}
  </>;
}
