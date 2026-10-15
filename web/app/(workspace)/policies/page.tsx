"use client";

import { Fingerprint, History, ShieldCheck } from "lucide-react";
import Link from "next/link";
import { api } from "@/lib/api";
import { useRemote } from "@/lib/useRemote";
import { EmptyState, ErrorState, LoadingState } from "@/components/StatePanel";

export default function PoliciesPage() {
  const { data, error, loading, refresh } = useRemote(api.policies);
  return <>
    <div className="page-heading"><div><div className="page-eyebrow">Local workspace / Policies</div><h1>Policy evidence</h1><p>Read-only revision history and tool decision audit from SQLite.</p></div><span className="heading-meta">NO POLICY MUTATIONS</span></div>
    {loading ? <LoadingState /> : error ? <ErrorState message={error} onRetry={refresh} /> : !data ? null : <>
      {data.database_state === "missing" ? <EmptyState title="Policy data appears after your first recorded tool call."><p>Run the policy quickstart to create a local trace and audit decision. No policy or approval changes can be made from this screen.</p><code className="code-line">python examples/policy_quickstart.py</code></EmptyState> : <><div className="policy-summary"><div className="policy-number"><span>Allow decisions</span><strong>{data.decision_counts.allow ?? 0}</strong></div><div className="policy-number"><span>Denied calls</span><strong>{data.decision_counts.deny ?? 0}</strong></div><div className="policy-number"><span>Approval required</span><strong>{data.decision_counts.approval_required ?? 0}</strong></div></div><div className="content-grid policy-grid">
        <section className="panel"><div className="panel-header"><div><h2 className="panel-title">Immutable revisions</h2><p className="panel-subtitle">Imported policy metadata · policy contents are not exposed</p></div><History size={15} className="panel-icon" /></div>
          {!data.revisions.length ? <div className="table-empty">No immutable policy revisions found. Import a JSON policy with the existing CLI to begin history.</div> : <div className="table-wrap"><table className="data-table"><thead><tr><th>Policy</th><th>Version</th><th>State</th><th>Validation</th><th>Imported</th></tr></thead><tbody>{data.revisions.map((revision) => <tr key={`${revision.policy_id}:${revision.version}`}><td>{revision.policy_id}</td><td className="mono">{revision.version}</td><td><span className={`revision-state ${revision.active ? "" : "inactive"}`}>{revision.active ? "Active" : "Stored"}</span></td><td>{revision.validation_status}</td><td>{new Date(revision.imported_at).toLocaleDateString()}</td></tr>)}</tbody></table></div>}
        </section>
        <section className="panel"><div className="panel-header"><div><h2 className="panel-title">Recent tool decisions</h2><p className="panel-subtitle">Last {data.recent_events.length} persisted events</p></div><ShieldCheck size={15} className="panel-icon" /></div>
          {!data.recent_events.length ? <div className="table-empty">No policy audit events available.</div> : <div className="table-wrap"><table className="data-table"><thead><tr><th>Tool</th><th>Decision</th><th>Outcome</th><th>Executed</th><th>Evidence</th></tr></thead><tbody>{data.recent_events.map((event) => <tr key={event.event_id}><td>{event.tool_name}</td><td>{event.decision}</td><td>{event.outcome}</td><td>{event.executed === null ? "pending" : event.executed ? "yes" : "no"}</td><td>{event.run_id ? <Link href={`/runs/${event.run_id}`}>Investigate run</Link> : "Run reference unavailable"}</td></tr>)}</tbody></table></div>}
        </section>
        {data.revisions.length > 0 && <div className="policy-safety-note"><Fingerprint size={16} /><span>Revision content, evaluation report arguments, approval grants, and raw tool arguments remain in the local backend and are not sent to this page.</span></div>}
      </div></>}
    </>}
  </>;
}
