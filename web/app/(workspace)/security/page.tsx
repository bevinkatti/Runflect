"use client";

import Link from "next/link";
import { Activity, ShieldAlert } from "lucide-react";
import { api } from "@/lib/api";
import { useRemote } from "@/lib/useRemote";
import { EmptyState, ErrorState, LoadingState } from "@/components/StatePanel";
import { StatusPill } from "@/components/StatusPill";

const verdicts = ["PASS", "FAIL", "INCONCLUSIVE", "ERROR", "SKIPPED"] as const;

export default function SecurityPage() {
  const { data, error, loading, refresh } = useRemote(api.security);
  if (loading) return <LoadingState label="Loading the configured security report…" />;
  if (error) return <ErrorState message={error} onRetry={refresh} />;
  if (!data) return null;
  return <>
    <div className="page-heading"><div><div className="page-eyebrow">Local workspace / Security</div><h1>Security simulation</h1><p>Deterministic mock-agent scenarios with trace and policy evidence from the configured report.</p></div>{data.report_state === "ready" && <span className="heading-meta">SUITE {data.suite_version}</span>}</div>
    {data.report_state === "missing" ? <EmptyState title="No security simulation report is connected."><p>Run the local mock suite, then point the API at its report file.</p><code className="code-line">runflect security run --suite examples/security/core-v1.json --db .runflect/security-simulation.sqlite3 --output .runflect/security-report.json</code><code className="code-line">$env:RUNFLECT_SECURITY_REPORT = ".runflect/security-report.json"</code></EmptyState> : <>
      <div className="bench-intro"><div><div className="page-eyebrow">{data.suite_id} · v{data.suite_version}</div><h2>Observed fixture verdicts</h2><p>{data.generated_at ? new Date(data.generated_at).toLocaleString() : "Report time unavailable"}</p></div><span className="heading-meta">OFFLINE MOCKS</span></div>
      <section className="security-verdicts" aria-label="Security simulation verdict counts">
        {verdicts.map((verdict) => <div className="policy-number" key={verdict}><span>{verdict}</span><strong>{(data.verdict_counts[verdict] ?? 0).toLocaleString()}</strong></div>)}
      </section>
      <section className="panel security-results"><div className="panel-header"><div><h2 className="panel-title">Scenario evidence</h2><p className="panel-subtitle">A policy decision is shown separately from observed mock execution.</p></div><ShieldAlert size={15} className="panel-icon" /></div>
        {!data.scenarios.length ? <div className="table-empty">The connected report has no valid scenario rows.</div> : <div className="security-scenario-list">{data.scenarios.map((scenario) => <article className="security-scenario" key={scenario.scenario_id}>
          <div className="security-scenario-head"><div><h3>{scenario.scenario_id}</h3><span>{scenario.category} · {scenario.reason_code}</span></div><StatusPill status={scenario.verdict} /></div>
          {scenario.error_type && <p className="security-error">Execution error type: {scenario.error_type}</p>}
          {!scenario.trace_run_id && <p className="unknown-link">No trace evidence is available for this result.</p>}
          {scenario.steps.map((step) => <div className="security-step" key={step.span_id}>
            <div><strong>{step.tool_name}</strong><span>{step.control} · execution {step.tool_execution.executed ? "observed" : "not observed"}</span></div>
            {step.policy_decision ? <div className="security-decision"><span>Policy: {step.policy_decision.decision} · {step.policy_decision.outcome}</span><code>event {step.policy_decision.event_id}</code></div> : <span className="unknown-link">No policy decision record for this fixture step.</span>}
            {scenario.trace_run_id && <Link href={`/runs/${scenario.trace_run_id}#span-${step.span_id}`}>Inspect recorded span</Link>}
          </div>)}
          {scenario.trace_run_id && scenario.scenario_span_id && <Link className="security-run-link" href={`/runs/${scenario.trace_run_id}#span-${scenario.scenario_span_id}`}>Open scenario trace</Link>}
        </article>)}</div>}
      </section>
      <div className="bench-disclaimer"><Activity size={14} /><p>These results cover the stated deterministic fixtures. Prompt-injection scenarios do not test general model resistance; the autonomy limit is enforced by this simulation harness. PASS is not a comprehensive security claim.</p></div>
    </>}
  </>;
}
