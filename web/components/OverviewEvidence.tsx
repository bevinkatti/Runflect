"use client";

import Link from "next/link";
import { ArrowRight, BarChart3, Boxes, ShieldAlert } from "lucide-react";
import { api } from "@/lib/api";
import { useRemote } from "@/lib/useRemote";
import { StatusPill } from "@/components/StatusPill";

export function OverviewEvidence() {
  const bench = useRemote(api.benchComparison);
  const security = useRemote(api.security);
  const supplyChain = useRemote(api.supplyChain);
  const state = (loading: boolean, error: string | null, missing: boolean) => loading ? "Loading…" : error ? "Unavailable" : missing ? "No report" : "Ready";
  return <section className="panel overview-evidence" aria-label="Connected evaluation and risk evidence">
    <div className="panel-header"><div><h2 className="panel-title">Connected evidence</h2><p className="panel-subtitle">Latest configured local evaluation and risk reports; unavailable data stays distinct from zero.</p></div></div>
    <div className="overview-evidence-grid">
      <article><BarChart3 size={15} /><div><strong>Bench regression</strong>{bench.data?.report_state === "ready" && <StatusPill status={bench.data.status || "unknown"} />}</div><p>{state(bench.loading, bench.error, bench.data?.report_state === "missing") === "Ready" ? `${bench.data?.regression_count ?? 0} regressions · ${bench.data?.improvement_count ?? 0} improvements` : state(bench.loading, bench.error, bench.data?.report_state === "missing")}</p><Link href="/bench">Review comparison <ArrowRight size={12} /></Link></article>
      <article><ShieldAlert size={15} /><div><strong>Security scenarios</strong></div><p>{state(security.loading, security.error, security.data?.report_state === "missing") === "Ready" ? `${security.data?.verdict_counts.FAIL ?? 0} FAIL · ${security.data?.verdict_counts.INCONCLUSIVE ?? 0} inconclusive · ${security.data?.verdict_counts.PASS ?? 0} PASS` : state(security.loading, security.error, security.data?.report_state === "missing")}</p><Link href="/security">Review scenarios <ArrowRight size={12} /></Link></article>
      <article><Boxes size={15} /><div><strong>Supply-chain findings</strong></div><p>{state(supplyChain.loading, supplyChain.error, supplyChain.data?.report_state === "missing") === "Ready" ? `${supplyChain.data?.summary?.finding_count ?? 0} findings · ${supplyChain.data?.summary?.node_count ?? 0} components` : state(supplyChain.loading, supplyChain.error, supplyChain.data?.report_state === "missing")}</p><Link href="/supply-chain">Review scan <ArrowRight size={12} /></Link></article>
    </div>
  </section>;
}
