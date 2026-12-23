"""Pydantic response models and database exceptions for Runflect's local API."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class ApiModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class RunSummary(ApiModel):
    run_id: str
    name: str
    started_at: str
    ended_at: str | None
    status: str
    duration_ms: float | None
    span_count: int
    failed_span_count: int


class Overview(ApiModel):
    database_state: str
    total_runs: int
    failed_runs: int
    cancelled_runs: int
    total_spans: int
    policy_decisions: dict[str, int]
    recent_runs: list[RunSummary]


class ReliabilityDurations(ApiModel):
    span_count: int
    sample_count: int
    unavailable_count: int
    median_ms: float | None
    p95_ms: float | None
    truncated: bool
    method: str


class ReliabilityCost(ApiModel):
    pricing_state: str
    status: str
    reason_code: str | None
    config_id: str | None
    config_version: str | None
    config_sha256: str | None
    currency: str | None
    amount: str | None
    model_span_count: int
    usage_span_count: int
    priced_span_count: int
    unpriced_usage_span_count: int
    missing_usage_span_count: int
    truncated: bool
    method: str


class ReliabilityResponse(ApiModel):
    database_state: str
    window_days: int
    sampled_run_count: int
    runs_truncated: bool
    run_counts: dict[str, int]
    completed_run_count: int
    success_rate: float | None
    failure_rate: float | None
    cancellation_rate: float | None
    durations: ReliabilityDurations
    model_cost: ReliabilityCost
    window_definition: str


class PolicyEvent(ApiModel):
    event_id: str
    run_id: str | None
    tool_name: str
    decision: str
    reason_code: str
    policy_id: str | None
    policy_version: str | None
    executed: bool | None
    outcome: str
    error_type: str | None
    created_at: str


class SpanNode(ApiModel):
    span_id: str
    parent_span_id: str | None
    name: str
    started_at: str
    ended_at: str | None
    duration_ms: float | None
    status: str
    error_type: str | None
    attributes: dict[str, str | int | float | bool]
    children: list["SpanNode"]


class RunDetail(ApiModel):
    run: RunSummary
    spans: list[SpanNode]
    policy_events: list[PolicyEvent]


class PolicyRevision(ApiModel):
    policy_id: str
    version: str
    content_digest: str
    imported_at: str
    active: bool
    validation_status: str


class PoliciesResponse(ApiModel):
    database_state: str
    revisions: list[PolicyRevision]
    decision_counts: dict[str, int]
    recent_events: list[PolicyEvent]


class BenchResponse(ApiModel):
    report_state: str
    benchmark_version: str | None
    suite_id: str | None
    suite_version: str | None
    status: str | None
    metrics: dict[str, Any]
    scenario_results: list[dict[str, Any]]


class BenchRegressionRow(ApiModel):
    configuration: str
    scenario_id: str


class BenchComparisonResponse(ApiModel):
    report_state: str
    comparison_id: str | None
    status: str | None
    generated_at: str | None
    baseline_label: str | None
    baseline_run_id: str | None
    current_run_id: str | None
    suite_id: str | None
    suite_version: str | None
    thresholds: dict[str, int | float | None]
    regression_count: int
    improvement_count: int
    configuration_results: dict[str, dict[str, Any]]
    regressions: list[BenchRegressionRow]
    improvements: list[BenchRegressionRow]
    performance_status: str
    limitations: list[str]


class SecurityPolicyDecision(ApiModel):
    event_id: str
    decision: str
    reason_code: str
    executed: bool
    outcome: str


class SecurityToolExecution(ApiModel):
    span_id: str
    observed_via: str
    executed: bool


class SecurityEvidenceStep(ApiModel):
    span_id: str
    tool_name: str
    attempted: bool
    executed: bool
    control: str
    policy_decision: SecurityPolicyDecision | None
    tool_execution: SecurityToolExecution


class SecurityScenarioResult(ApiModel):
    scenario_id: str
    category: str
    verdict: str
    reason_code: str
    error_type: str | None
    checks: dict[str, bool | int]
    trace_run_id: str | None
    trace_status: str | None
    scenario_span_id: str | None
    steps: list[SecurityEvidenceStep]


class SecurityResponse(ApiModel):
    report_state: str
    suite_id: str | None
    suite_version: str | None
    generated_at: str | None
    verdict_counts: dict[str, int]
    scenarios: list[SecurityScenarioResult]


class SourceLocation(ApiModel):
    path: str
    line: int | None


class ScanDiagnostic(ApiModel):
    path: str
    reason: str


class SupplyChainNode(ApiModel):
    id: str
    kind: str
    name: str
    ecosystem: str | None = None
    version: str | None = None
    version_spec: str | None = None
    direct: bool | None = None
    category: str | None = None
    sources: list[str] = Field(default_factory=list)
    provenance: str | None = None
    transport: str | None = None
    target: str | None = None
    digest_pinned: bool | None = None
    reference: str | None = None
    path: str | None = None


class SupplyChainEdge(ApiModel):
    source: str
    target: str
    type: str
    location: SourceLocation


class SupplyChainFinding(ApiModel):
    id: str
    rule_id: str
    severity: str
    title: str
    explanation: str
    component_id: str | None
    location: SourceLocation
    evidence: dict[str, str | int | bool]
    confidence: str
    limitations: str
    remediation: str


class RuntimeCorrelation(ApiModel):
    component_id: str
    run_id: str
    span_id: str
    span_name: str
    span_status: str
    matching_method: str
    confidence: str
    evidence_attribute: str
    evidence_value: str


class SupplyChainSummary(ApiModel):
    files_examined: int
    source_files_with_evidence: int
    node_count: int
    edge_count: int
    finding_count: int
    findings_by_severity: dict[str, int]


class SupplyChainResponse(ApiModel):
    report_state: str
    report_schema: str | None = Field(default=None, alias="schema")
    scanner_version: str | None
    scanned_at: str | None
    scan_fingerprint: str | None
    repository_name: str | None
    summary: SupplyChainSummary | None
    supported_sources: list[str]
    unsupported: list[ScanDiagnostic]
    parse_errors: list[ScanDiagnostic]
    skipped: list[ScanDiagnostic]
    nodes: list[SupplyChainNode]
    edges: list[SupplyChainEdge]
    findings: list[SupplyChainFinding]
    runtime_correlations: list[RuntimeCorrelation] = Field(default_factory=list)
    ambiguous_component_ids: list[str] = Field(default_factory=list)
    correlation_truncated: bool = False
    runtime_relationship_status: str
    runtime_relationship_note: str
    limitations: list[str]
    truncated: bool


class HealthResponse(ApiModel):
    status: str
    schema_version: int


class DatabaseUnavailable(Exception):
    pass


class DatabaseBusy(Exception):
    pass


class UnsupportedDatabase(Exception):
    pass
