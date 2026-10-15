import type { BenchComparisonResponse, BenchResponse, Overview, PoliciesResponse, ReliabilityResponse, RunDetail, RunSummary, SecurityResponse, SupplyChainResponse } from "@/lib/types";

const apiBase = (process.env.NEXT_PUBLIC_RUNFLECT_API_URL || "http://127.0.0.1:8765").replace(/\/$/, "");

async function get<T>(path: string): Promise<T> {
  const response = await fetch(`${apiBase}${path}`, { cache: "no-store", headers: { Accept: "application/json" } });
  if (!response.ok) {
    let message = `Local API returned ${response.status}`;
    try {
      const body = await response.json();
      if (typeof body?.detail?.message === "string") message = body.detail.message;
    } catch {
      // Keep a useful status message when the response is not JSON.
    }
    throw new Error(message);
  }
  return (await response.json()) as T;
}

export const api = {
  overview: () => get<Overview>("/api/overview?limit=8"),
  reliability: (days: number) => get<ReliabilityResponse>(`/api/reliability?days=${days}`),
  runs: () => get<RunSummary[]>("/api/runs?limit=100"),
  run: (id: string) => get<RunDetail>(`/api/runs/${encodeURIComponent(id)}`),
  policies: () => get<PoliciesResponse>("/api/policies"),
  bench: () => get<BenchResponse>("/api/bench"),
  benchComparison: () => get<BenchComparisonResponse>("/api/bench-comparison"),
  security: () => get<SecurityResponse>("/api/security"),
  supplyChain: () => get<SupplyChainResponse>("/api/supply-chain"),
};

export const API_BASE = apiBase;
