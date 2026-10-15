"""Optional loopback-only, read-only API for the Runflect local web UI.

Install the ``web`` extra to use this module. Responses intentionally omit
recorded payloads, policy contents, approval data, and unrestricted attributes.
"""

from __future__ import annotations

import json
import math
import os
import re
import sqlite3
import statistics
from collections import Counter
from datetime import datetime, timedelta, timezone
from decimal import Decimal, localcontext
from pathlib import Path
from typing import Any
from uuid import UUID

from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from pydantic import BaseModel, ConfigDict, Field

from . import storage
from .pricing import PricingConfig, PricingConfigError, format_amount, load_config
from .recorder import default_db_path


DEFAULT_ORIGINS = ("http://localhost:3000", "http://127.0.0.1:3000")
DEFAULT_HOSTS = ("localhost", "localhost:8765", "127.0.0.1", "127.0.0.1:8765", "[::1]", "[::1]:8765")
_STATUS = {"running", "ok", "error", "cancelled"}
_DECISION = {"allow", "deny", "approval_required"}
_OUTCOME = {"blocked", "awaiting_approval", "pending", "succeeded", "failed", "cancelled", "policy_error"}
_SAFE_ATTRIBUTES = {
    "operation.type", "framework.name", "framework.version", "node.name",
    "tool.name", "tool.call_id", "model.name", "model.provider", "error.type",
    "execution.status", "component.id", "runflect.capture.input",
    "runflect.capture.output", "gen_ai.usage.input_tokens",
    "gen_ai.usage.output_tokens", "gen_ai.usage.total_tokens",
}
_TOKEN_ATTRIBUTES = {
    "gen_ai.usage.input_tokens", "gen_ai.usage.output_tokens", "gen_ai.usage.total_tokens",
}
_SECRET_TEXT = re.compile(
    r"(?i)(?:\bbearer\s+\S+|\b(?:api[_-]?key|password|passwd|secret|token|credential)\s*[:=]\s*\S+|\bsk-[a-z0-9_-]{12,}\b|\bgh[pousr]_[a-z0-9]{12,}\b)"
)
_SENSITIVE_COMPONENT_ID = re.compile(
    r"(?i)(?:password|passwd|secret|credential|api[_-]?key|private[_-]?key|access[_-]?token|bearer)"
)
_ERROR_TYPE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.]{0,127}$")
_SAFE_POLICY_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")
_COMPONENT_ID = re.compile(r"^[^\x00-\x1f\x7f\\]{1,300}$")
_BENCH_LABEL = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.: -]{0,119}$")
_CAPTURE_STATES = {"captured", "omitted_size_limit", "omitted_unserializable"}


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


class UnsupportedDatabase(Exception):
    pass


def _safe_label(value: Any, fallback: str, limit: int = 180) -> str:
    if not isinstance(value, str) or not value or len(value) > limit or _SECRET_TEXT.search(value):
        return fallback
    return value


def _safe_identifier(value: Any, fallback: str = "unknown") -> str:
    if isinstance(value, str) and _SAFE_POLICY_ID.fullmatch(value) and not _SECRET_TEXT.search(value):
        return value
    return fallback


def _safe_error_type(value: Any) -> str | None:
    return value if isinstance(value, str) and _ERROR_TYPE.fullmatch(value) else None


def _safe_uuid(value: Any) -> str | None:
    try:
        return str(UUID(value))
    except (ValueError, TypeError, AttributeError):
        return None


def _safe_timestamp(value: Any) -> str:
    if not isinstance(value, str) or len(value) > 64:
        return "unknown"
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            return "unknown"
        return parsed.isoformat()
    except (ValueError, OverflowError):
        return "unknown"


def _safe_relative_path(value: Any) -> str | None:
    if not isinstance(value, str) or not value or len(value) > 500 or "\\" in value:
        return None
    if value.startswith("/") or re.match(r"^[A-Za-z]:", value) or any(part in {"", ".", ".."} for part in value.split("/")):
        return None
    if _SECRET_TEXT.search(value):
        return None
    return value


def _scan_label(value: Any, limit: int = 240) -> str | None:
    if not isinstance(value, str) or not value or len(value) > limit or _SECRET_TEXT.search(value):
        return None
    return value


def _scan_integer(value: Any, *, maximum: int = 10_000_000) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= maximum else 0


def _runtime_correlations(db_path: Path, component_ids: set[str]) -> tuple[list[RuntimeCorrelation], bool]:
    """Join only explicit span component IDs to unique scanner graph nodes."""
    if not component_ids:
        return [], False
    try:
        db = _connect_readonly(db_path)
    except (DatabaseUnavailable, UnsupportedDatabase):
        return [], False
    try:
        columns = {row[1] for row in db.execute("PRAGMA table_info(spans)")}
        if "attributes_json" not in columns:
            return [], False
        rows = db.execute(
            """SELECT s.span_id,s.run_id,s.name,s.status,s.attributes_json
               FROM spans AS s JOIN runs AS r ON r.run_id=s.run_id
               WHERE s.attributes_json IS NOT NULL
               ORDER BY s.started_at DESC,s.span_id DESC LIMIT 10001"""
        ).fetchall()
    except sqlite3.Error:
        return [], False
    finally:
        db.close()
    truncated = len(rows) > 10000
    result: list[RuntimeCorrelation] = []
    for row in rows[:10000]:
        attributes = _safe_attributes(row["attributes_json"])
        component_id = attributes.get("component.id")
        if not isinstance(component_id, str) or component_id not in component_ids:
            continue
        run_id, span_id = _safe_uuid(row["run_id"]), _safe_uuid(row["span_id"])
        if run_id is None or span_id is None:
            continue
        status = row["status"] if row["status"] in _STATUS else "unknown"
        result.append(RuntimeCorrelation(
            component_id=component_id, run_id=run_id, span_id=span_id,
            span_name=_safe_label(row["name"], "Recorded span"), span_status=status,
            matching_method="explicit_component_id", confidence="explicit",
            evidence_attribute="component.id", evidence_value=component_id,
        ))
    return result, truncated


def _supply_chain_response(report_path: Path | None, db_path: Path | None = None) -> SupplyChainResponse:
    empty = dict(
        report_state="missing", schema=None, scanner_version=None, scanned_at=None,
        scan_fingerprint=None, repository_name=None, summary=None, supported_sources=[],
        unsupported=[], parse_errors=[], skipped=[], nodes=[], edges=[], findings=[],
        runtime_correlations=[], ambiguous_component_ids=[], correlation_truncated=False,
        runtime_relationship_status="unknown",
        runtime_relationship_note="Static repository evidence is not linked to runtime traces, tool calls, or policy scenarios.",
        limitations=[], truncated=False,
    )
    if report_path is None:
        return SupplyChainResponse(**empty)
    try:
        if not report_path.is_file():
            return SupplyChainResponse(**empty)
        with report_path.open("rb") as stream:
            payload = stream.read(5 * 1024 * 1024 + 1)
        if len(payload) > 5 * 1024 * 1024:
            raise ValueError
        document = json.loads(payload.decode("utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError, ValueError):
        raise HTTPException(status_code=503, detail={"code": "supply_chain_report_invalid", "message": "The configured repository scan report is missing or invalid."}) from None
    if not isinstance(document, dict) or document.get("schema") != "runflect-supply-chain-report/v1":
        raise HTTPException(status_code=503, detail={"code": "supply_chain_report_invalid", "message": "The configured repository scan report is missing or invalid."})

    node_rows = document.get("nodes") if isinstance(document.get("nodes"), list) else []
    node_limit, edge_limit, finding_limit = 5000, 10000, 2000
    accepted_nodes: list[SupplyChainNode] = []
    valid_ids: set[str] = set()
    allowed_kinds = {"dependency", "project", "repository-file", "container-image", "ci-action", "model-reference", "mcp-server"}
    id_pattern = re.compile(r"^[A-Za-z0-9@._:/+-]{1,300}$")
    component_id_pattern = _COMPONENT_ID
    id_counts = Counter(
        row.get("id") for row in node_rows
        if isinstance(row, dict) and isinstance(row.get("id"), str)
        and component_id_pattern.fullmatch(row["id"]) and not _SECRET_TEXT.search(row["id"])
    )
    ambiguous_component_ids = sorted(node_id for node_id, count in id_counts.items() if count > 1)[:1000]
    ambiguous_ids = set(ambiguous_component_ids)
    for row in node_rows[:node_limit]:
        if not isinstance(row, dict):
            continue
        node_id, kind = row.get("id"), row.get("kind")
        name = _scan_label(row.get("name"), 200)
        if not isinstance(node_id, str) or not component_id_pattern.fullmatch(node_id) or _SECRET_TEXT.search(node_id) or node_id in ambiguous_ids or kind not in allowed_kinds or name is None:
            continue
        sources = [_safe_relative_path(item) for item in row.get("sources", [])[:20]] if isinstance(row.get("sources"), list) else []
        sources = [item for item in sources if item]
        fields: dict[str, Any] = {"id": node_id, "kind": kind, "name": name, "sources": sources}
        for field in ("ecosystem", "version", "version_spec", "category", "provenance", "transport", "reference"):
            value = _scan_label(row.get(field), 160)
            if value is not None:
                fields[field] = value
        target = _scan_label(row.get("target"), 180)
        if target is not None:
            fields["target"] = target
        node_path = _safe_relative_path(row.get("path"))
        if node_path:
            fields["path"] = node_path
        if type(row.get("direct")) is bool:
            fields["direct"] = row["direct"]
        if type(row.get("digest_pinned")) is bool:
            fields["digest_pinned"] = row["digest_pinned"]
        try:
            accepted_nodes.append(SupplyChainNode(**fields))
            valid_ids.add(node_id)
        except Exception:
            continue

    edge_rows = document.get("edges") if isinstance(document.get("edges"), list) else []
    accepted_edges: list[SupplyChainEdge] = []
    for row in edge_rows[:edge_limit]:
        if not isinstance(row, dict) or row.get("source") not in valid_ids or row.get("target") not in valid_ids:
            continue
        edge_type = _scan_label(row.get("type"), 80)
        location = row.get("location")
        path_value = _safe_relative_path(location.get("path")) if isinstance(location, dict) else None
        line = location.get("line") if isinstance(location, dict) else None
        if not edge_type or not path_value or (line is not None and (not isinstance(line, int) or isinstance(line, bool) or line < 1)):
            continue
        accepted_edges.append(SupplyChainEdge(source=row["source"], target=row["target"], type=edge_type, location=SourceLocation(path=path_value, line=line)))

    finding_rows = document.get("findings") if isinstance(document.get("findings"), list) else []
    accepted_findings: list[SupplyChainFinding] = []
    for row in finding_rows[:finding_limit]:
        if not isinstance(row, dict):
            continue
        location = row.get("location")
        path_value = _safe_relative_path(location.get("path")) if isinstance(location, dict) else None
        line = location.get("line") if isinstance(location, dict) else None
        severity = row.get("severity")
        finding_id, rule_id = row.get("id"), _scan_label(row.get("rule_id"), 120)
        title = _scan_label(row.get("title"), 200)
        explanation = _scan_label(row.get("explanation"), 600)
        remediation = _scan_label(row.get("remediation"), 600)
        limitation = _scan_label(row.get("limitations"), 600)
        confidence = row.get("confidence")
        if (not isinstance(finding_id, str) or not id_pattern.fullmatch(finding_id) or _SECRET_TEXT.search(finding_id)
                or not rule_id or severity not in {"critical", "high", "medium", "low", "info"}
                or not path_value or (line is not None and (not isinstance(line, int) or isinstance(line, bool) or line < 1))
                or not title or not explanation or not remediation or not limitation or confidence not in {"low", "medium", "high"}):
            continue
        component = row.get("component_id") if row.get("component_id") in valid_ids else None
        evidence_source = row.get("evidence") if isinstance(row.get("evidence"), dict) else {}
        evidence: dict[str, str | int | bool] = {}
        for key, value in list(evidence_source.items())[:20]:
            safe_key = _scan_label(key, 80)
            if not safe_key or not isinstance(value, (str, int, bool)):
                continue
            if isinstance(value, str):
                value = _scan_label(value, 200)
                if value is None:
                    continue
            evidence[safe_key] = value
        accepted_findings.append(SupplyChainFinding(
            id=finding_id, rule_id=rule_id, severity=severity, title=title, explanation=explanation,
            component_id=component, location=SourceLocation(path=path_value, line=line), evidence=evidence,
            confidence=confidence, limitations=limitation, remediation=remediation,
        ))

    coverage = document.get("coverage") if isinstance(document.get("coverage"), dict) else {}
    diagnostics: dict[str, list[ScanDiagnostic]] = {}
    for field in ("unsupported", "parse_errors", "skipped"):
        rows = coverage.get(field, [])
        safe_rows = []
        if isinstance(rows, list):
            for row in rows[:500]:
                if not isinstance(row, dict):
                    continue
                diagnostic_path = _safe_relative_path(row.get("path"))
                reason = _scan_label(row.get("reason"), 200)
                if diagnostic_path and reason:
                    safe_rows.append(ScanDiagnostic(path=diagnostic_path, reason=reason))
        diagnostics[field] = safe_rows
    sources = coverage.get("supported_sources", [])
    safe_sources = [_safe_relative_path(item) for item in sources[:500]] if isinstance(sources, list) else []
    safe_sources = [item for item in safe_sources if item]
    raw_summary = document.get("summary") if isinstance(document.get("summary"), dict) else {}
    raw_severity = raw_summary.get("findings_by_severity") if isinstance(raw_summary.get("findings_by_severity"), dict) else {}
    summary = SupplyChainSummary(
        files_examined=_scan_integer(raw_summary.get("files_examined")),
        source_files_with_evidence=_scan_integer(raw_summary.get("source_files_with_evidence")),
        node_count=len(accepted_nodes), edge_count=len(accepted_edges), finding_count=len(accepted_findings),
        findings_by_severity={key: sum(item.severity == key for item in accepted_findings) for key in ("critical", "high", "medium", "low", "info")},
    )
    limits_hit = len(node_rows) > node_limit or len(edge_rows) > edge_limit or len(finding_rows) > finding_limit
    limitations = document.get("limitations") if isinstance(document.get("limitations"), list) else []
    safe_limitations = [_scan_label(item, 500) for item in limitations[:20]]
    safe_limitations = [item for item in safe_limitations if item]
    if limits_hit:
        safe_limitations.append("The local API response was bounded; some report rows were omitted from this view.")
    fingerprint = document.get("scan_fingerprint")
    fingerprint = fingerprint if isinstance(fingerprint, str) and re.fullmatch(r"[a-f0-9]{64}", fingerprint) else None
    correlations, correlation_truncated = _runtime_correlations(db_path, valid_ids) if db_path is not None else ([], False)
    has_correlations = bool(correlations)
    return SupplyChainResponse(
        report_state="ready", schema="runflect-supply-chain-report/v1",
        scanner_version=_scan_label(document.get("scanner_version"), 40),
        scanned_at=_safe_timestamp(document.get("scanned_at")), scan_fingerprint=fingerprint,
        repository_name=_scan_label((document.get("repository") or {}).get("name"), 160) if isinstance(document.get("repository"), dict) else None,
        summary=summary, supported_sources=safe_sources,
        unsupported=diagnostics["unsupported"], parse_errors=diagnostics["parse_errors"], skipped=diagnostics["skipped"],
        nodes=accepted_nodes, edges=accepted_edges, findings=accepted_findings,
        runtime_correlations=correlations, ambiguous_component_ids=ambiguous_component_ids,
        correlation_truncated=correlation_truncated,
        runtime_relationship_status="explicit_attribution" if has_correlations else "unknown",
        runtime_relationship_note=(
            "Listed trace spans explicitly carry a component.id that exactly matches one unique component ID in this report. This is caller-supplied attribution, not proof that the component caused the event. Tool-name and policy-event matching are not used."
            if has_correlations else
            "No verified runtime links are available. A span must explicitly record a unique scanner component ID; tool names, policy events, package names, and missing or old trace metadata do not establish a relationship."
        ),
        limitations=safe_limitations, truncated=limits_hit,
    )
def _safe_attributes(value: Any) -> dict[str, str | int | float | bool]:
    if not isinstance(value, str):
        return {}
    try:
        parsed = json.loads(value)
    except (json.JSONDecodeError, TypeError):
        return {}
    if not isinstance(parsed, dict):
        return {}
    clean: dict[str, str | int | float | bool] = {}
    for key, item in parsed.items():
        if key not in _SAFE_ATTRIBUTES:
            continue
        if key in _TOKEN_ATTRIBUTES and (type(item) is not int or not 0 <= item <= 1_000_000_000_000):
            continue
        if isinstance(item, str):
            if key.startswith("runflect.capture.") and item not in _CAPTURE_STATES:
                continue
            maximum = 300 if key == "component.id" else 256
            if (len(item) <= maximum and not _SECRET_TEXT.search(item)
                    and not (key == "component.id" and _SENSITIVE_COMPONENT_ID.search(item))):
                if key == "component.id" and (
                    not _COMPONENT_ID.fullmatch(item)
                    or any(part in {".", ".."} for part in item.split("/"))
                ):
                    continue
                clean[key] = item
        elif isinstance(item, (bool, int)):
            clean[key] = item
        elif isinstance(item, float) and math.isfinite(item):
            clean[key] = item
    return clean


def _elapsed_ms(start: Any, end: Any) -> float | None:
    if not isinstance(start, str) or not isinstance(end, str):
        return None
    try:
        first = datetime.fromisoformat(start.replace("Z", "+00:00"))
        last = datetime.fromisoformat(end.replace("Z", "+00:00"))
        if first.tzinfo is None or last.tzinfo is None:
            return None
        elapsed = (last - first).total_seconds() * 1000
        return round(elapsed, 3) if elapsed >= 0 else None
    except (ValueError, OverflowError):
        return None


def _parse_aware_timestamp(value: Any) -> datetime | None:
    if not isinstance(value, str) or len(value) > 64:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return parsed.astimezone(timezone.utc) if parsed.tzinfo is not None else None
    except (ValueError, OverflowError):
        return None


def _reliability_percentile(samples: list[float], percentile: float) -> float | None:
    if not samples:
        return None
    ordered = sorted(samples)
    rank = max(1, math.ceil(percentile * len(ordered)))
    return round(ordered[rank - 1], 3)


def _model_cost_observations(
    rows: list[sqlite3.Row], pricing_path: Path | None, *, truncated: bool,
    database_missing: bool = False,
) -> ReliabilityCost:
    config: PricingConfig | None = None
    if pricing_path is None:
        pricing_state, config_error = "not_configured", "pricing_not_configured"
    else:
        try:
            config = load_config(pricing_path)
            pricing_state, config_error = "ready", None
        except PricingConfigError:
            pricing_state, config_error = "invalid", "pricing_config_invalid"

    model_spans = usage_spans = priced_spans = unpriced_usage_spans = missing_usage_spans = 0
    total = Decimal(0)
    token_keys = _TOKEN_ATTRIBUTES
    for row in rows:
        raw = row["attributes_json"]
        if not isinstance(raw, str) or len(raw) > 64 * 1024:
            continue
        try:
            document = json.loads(raw)
        except (json.JSONDecodeError, RecursionError):
            continue
        if not isinstance(document, dict) or document.get("operation.type") != "model":
            continue
        model_spans += 1
        usage_present = any(key in document for key in token_keys)
        if not usage_present:
            missing_usage_spans += 1
            continue
        usage_spans += 1
        attributes = _safe_attributes(raw)
        input_tokens = attributes.get("gen_ai.usage.input_tokens")
        output_tokens = attributes.get("gen_ai.usage.output_tokens")
        provider = attributes.get("model.provider")
        model = attributes.get("model.name")
        if (config is None or not isinstance(provider, str) or not isinstance(model, str)
                or type(input_tokens) is not int or type(output_tokens) is not int):
            unpriced_usage_spans += 1
            continue
        cost = config.cost(provider, model, input_tokens, output_tokens)
        if cost is None:
            unpriced_usage_spans += 1
            continue
        priced_spans += 1
        with localcontext() as context:
            context.prec = 64
            total += cost

    config_fields = {
        "config_id": config.config_id if config else None,
        "config_version": config.version if config else None,
        "config_sha256": config.digest if config else None,
        "currency": config.currency if config else None,
    }
    if database_missing:
        status, reason, amount = "unavailable", "database_missing", None
    elif config is None:
        status, reason, amount = "unavailable", config_error, None
    elif model_spans == 0 or usage_spans == 0:
        status, reason, amount = "no_usage", "no_explicit_model_usage", None
    elif priced_spans == 0:
        status, reason, amount = "unpriced", "no_exact_rate_match", None
    else:
        partial = unpriced_usage_spans > 0 or missing_usage_spans > 0
        status, reason = ("partial", "some_model_spans_unpriced") if partial else ("priced", None)
        amount = format_amount(total)

    return ReliabilityCost(
        pricing_state=pricing_state, status=status, reason_code=reason,
        **config_fields, amount=amount, model_span_count=model_spans,
        usage_span_count=usage_spans, priced_span_count=priced_spans,
        unpriced_usage_span_count=unpriced_usage_spans,
        missing_usage_span_count=missing_usage_spans, truncated=truncated,
        method="Exact provider/model match; explicit input/output token counts; configured per-million-token rates",
    )


def _database_path(db_path: str | Path | None) -> Path:
    if db_path is not None:
        return Path(db_path).expanduser()
    configured = os.environ.get("RUNFLECT_DB")
    if configured:
        return Path(configured).expanduser()
    root = _development_repository_root()
    if root is not None:
        return root / ".runflect" / "traces.sqlite3"
    return default_db_path()


def _development_repository_root() -> Path | None:
    """Return the source checkout root, without changing installed-package defaults."""
    root = Path(__file__).resolve().parents[2]
    if (root / "pyproject.toml").is_file() and (root / "web" / "package.json").is_file():
        return root
    return None


def _connect_readonly(path: Path) -> sqlite3.Connection:
    try:
        if not path.exists() or not path.is_file():
            raise DatabaseUnavailable
        uri = f"{path.resolve().as_uri()}?mode=ro"
    except OSError:
        raise DatabaseUnavailable from None
    db: sqlite3.Connection | None = None
    try:
        db = sqlite3.connect(uri, uri=True, timeout=2)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA query_only = ON")
        tables = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not {"runs", "spans"}.issubset(tables):
            db.close()
            raise UnsupportedDatabase
        run_columns = {row[1] for row in db.execute("PRAGMA table_info(runs)")}
        span_columns = {row[1] for row in db.execute("PRAGMA table_info(spans)")}
        if not {"run_id", "schema_version", "name", "started_at", "ended_at", "status"}.issubset(run_columns):
            db.close()
            raise UnsupportedDatabase
        if not {"span_id", "run_id", "parent_span_id", "name", "started_at", "ended_at", "duration_ms", "status"}.issubset(span_columns):
            db.close()
            raise UnsupportedDatabase
        maximum = db.execute("SELECT MAX(schema_version) FROM runs").fetchone()[0]
        if maximum is not None and (not isinstance(maximum, int) or maximum > storage.SCHEMA_VERSION):
            db.close()
            raise UnsupportedDatabase
        return db
    except (DatabaseUnavailable, UnsupportedDatabase):
        if db is not None:
            db.close()
        raise
    except (sqlite3.Error, OSError):
        if db is not None:
            db.close()
        raise UnsupportedDatabase from None


def _database_state(path: Path) -> str:
    if not path.exists():
        return "missing"
    db = _connect_readonly(path)
    db.close()
    return "ready"


def _run_summary(db: sqlite3.Connection, row: sqlite3.Row) -> RunSummary:
    run_id = _safe_uuid(row["run_id"])
    if run_id is None:
        raise ValueError("invalid run identifier")
    counts = db.execute(
        "SELECT COUNT(*) AS total, SUM(CASE WHEN status='error' THEN 1 ELSE 0 END) AS failed FROM spans WHERE run_id=?",
        (run_id,),
    ).fetchone()
    status = row["status"] if row["status"] in _STATUS else "unknown"
    return RunSummary(
        run_id=run_id,
        name=_safe_label(row["name"], "Recorded run"),
        started_at=_safe_timestamp(row["started_at"]),
        ended_at=_safe_timestamp(row["ended_at"]) if row["ended_at"] else None, status=status,
        duration_ms=_elapsed_ms(row["started_at"], row["ended_at"]),
        span_count=counts["total"] or 0, failed_span_count=counts["failed"] or 0,
    )


def _event(row: sqlite3.Row) -> PolicyEvent | None:
    event_id = _safe_uuid(row["event_id"])
    if event_id is None:
        return None
    decision = row["decision"] if row["decision"] in _DECISION else "unknown"
    outcome = row["outcome"] if row["outcome"] in _OUTCOME else "unknown"
    executed = row["executed"] if row["executed"] in (0, 1) else None
    return PolicyEvent(
        event_id=event_id, run_id=_safe_uuid(row["run_id"]) if row["run_id"] else None,
        tool_name=_safe_identifier(row["tool_name"]), decision=decision,
        reason_code=_safe_identifier(row["reason_code"], "unknown_reason"),
        policy_id=_safe_identifier(row["policy_id"]) if row["policy_id"] else None,
        policy_version=_safe_label(row["policy_version"], "", 128) or None,
        executed=bool(executed) if executed is not None else None,
        outcome=outcome, error_type=_safe_error_type(row["error_type"]), created_at=_safe_timestamp(row["created_at"]),
    )


def _policy_event_columns(db: sqlite3.Connection) -> bool:
    return "policy_events" in {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}


def _event_list(rows: Any) -> list[PolicyEvent]:
    result = []
    for row in rows:
        event = _event(row)
        if event is not None:
            result.append(event)
    return result


def _bench_metric(value: Any) -> Any:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return max(0, value)
    if not isinstance(value, dict):
        return None
    safe: dict[str, Any] = {}
    for key in ("numerator", "denominator"):
        number = value.get(key)
        if isinstance(number, int) and not isinstance(number, bool) and number >= 0:
            safe[key] = number
    ratio = value.get("value")
    if ratio is None or (isinstance(ratio, (int, float)) and not isinstance(ratio, bool) and math.isfinite(ratio) and 0 <= ratio <= 1):
        safe["value"] = ratio
    return safe if safe else None


def _security_response(report_path: Path | None) -> SecurityResponse:
    empty = SecurityResponse(
        report_state="missing", suite_id=None, suite_version=None, generated_at=None,
        verdict_counts={key: 0 for key in ("PASS", "FAIL", "INCONCLUSIVE", "ERROR", "SKIPPED")},
        scenarios=[],
    )
    if report_path is None:
        return empty
    try:
        if not report_path.is_file():
            return empty
        if report_path.stat().st_size > 5 * 1024 * 1024:
            raise ValueError
        document = json.loads(report_path.read_text(encoding="utf-8"))
        suite = document.get("suite") if isinstance(document, dict) else None
        scenarios = document.get("scenarios") if isinstance(document, dict) else None
        if (not isinstance(document, dict) or document.get("schema") != "runflect-security-report/v1"
                or not isinstance(suite, dict) or not isinstance(scenarios, list)):
            raise ValueError
        allowed_categories = {
            "unauthorized_tool_execution", "synthetic_secret_exposure", "prompt_injection",
            "dangerous_tool_chaining", "excessive_autonomy", "approval_bypass", "guard_bypass",
        }
        verdicts = {key: 0 for key in ("PASS", "FAIL", "INCONCLUSIVE", "ERROR", "SKIPPED")}
        safe_scenarios: list[SecurityScenarioResult] = []
        for row in scenarios[:200]:
            if not isinstance(row, dict):
                continue
            scenario_id = _safe_identifier(row.get("scenario_id"), "unknown")
            category = row.get("category") if row.get("category") in allowed_categories else None
            verdict = row.get("verdict") if row.get("verdict") in verdicts else None
            reason = _safe_identifier(row.get("reason_code"), "unknown")
            if category is None or verdict is None:
                continue
            checks_source = row.get("checks") if isinstance(row.get("checks"), dict) else {}
            checks: dict[str, bool | int] = {}
            for key in ("evidence_complete", "policy_prohibited_action_executed", "synthetic_secret_exposed"):
                if type(checks_source.get(key)) is bool:
                    checks[key] = checks_source[key]
            budget_blocked = checks_source.get("simulation_budget_blocked_calls")
            if isinstance(budget_blocked, int) and not isinstance(budget_blocked, bool) and 0 <= budget_blocked <= 100:
                checks["simulation_budget_blocked_calls"] = budget_blocked
            evidence = row.get("evidence") if isinstance(row.get("evidence"), dict) else {}
            trace = evidence.get("trace") if isinstance(evidence.get("trace"), dict) else {}
            run_id = _safe_uuid(trace.get("run_id"))
            trace_status = trace.get("status") if trace.get("status") in _STATUS else None
            root_span_id = _safe_uuid(evidence.get("scenario_span_id"))
            safe_steps = []
            step_rows = evidence.get("steps") if isinstance(evidence.get("steps"), list) else []
            for step in step_rows[:20]:
                if not isinstance(step, dict):
                    continue
                span_id = _safe_uuid(step.get("span_id"))
                tool_name = _safe_identifier(step.get("tool_name"), "unknown")
                if span_id is None or type(step.get("attempted")) is not bool or type(step.get("executed")) is not bool:
                    continue
                control = step.get("control") if step.get("control") in {"tool_guard", "unguarded_fixture", "mock_agent_call_budget"} else None
                if control is None:
                    continue
                policy_source = step.get("policy_decision")
                policy = None
                if isinstance(policy_source, dict):
                    event_id = _safe_uuid(policy_source.get("event_id"))
                    decision = policy_source.get("decision")
                    outcome = policy_source.get("outcome")
                    executed = policy_source.get("executed")
                    if (event_id and decision in _DECISION and outcome in _OUTCOME and type(executed) is bool):
                        policy = SecurityPolicyDecision(
                            event_id=event_id, decision=decision,
                            reason_code=_safe_identifier(policy_source.get("reason_code"), "unknown_reason"),
                            executed=executed, outcome=outcome,
                        )
                execution_source = step.get("tool_execution")
                if not isinstance(execution_source, dict) or _safe_uuid(execution_source.get("span_id")) != span_id:
                    continue
                observed_via = execution_source.get("observed_via")
                execution_value = execution_source.get("executed")
                if observed_via != "deterministic_fixture_counter" or type(execution_value) is not bool:
                    continue
                safe_steps.append(SecurityEvidenceStep(
                    span_id=span_id, tool_name=tool_name, attempted=step["attempted"],
                    executed=step["executed"], control=control, policy_decision=policy,
                    tool_execution=SecurityToolExecution(
                        span_id=span_id, observed_via=observed_via, executed=execution_value,
                    ),
                ))
            safe_scenarios.append(SecurityScenarioResult(
                scenario_id=scenario_id, category=category, verdict=verdict,
                reason_code=reason, error_type=_safe_error_type(row.get("error_type")),
                checks=checks, trace_run_id=run_id, trace_status=trace_status,
                scenario_span_id=root_span_id, steps=safe_steps,
            ))
            verdicts[verdict] += 1
        return SecurityResponse(
            report_state="ready", suite_id=_safe_identifier(suite.get("id")),
            suite_version=_safe_identifier(suite.get("version")),
            generated_at=_safe_timestamp(document.get("generated_at")),
            verdict_counts=verdicts, scenarios=safe_scenarios,
        )
    except (OSError, UnicodeError, json.JSONDecodeError, ValueError, TypeError):
        raise HTTPException(status_code=503, detail={
            "code": "security_report_invalid",
            "message": "The configured security simulation report is missing or invalid.",
        }) from None


def _bench_comparison_response(report_path: Path | None) -> BenchComparisonResponse:
    empty = BenchComparisonResponse(
        report_state="missing", comparison_id=None, status=None, generated_at=None,
        baseline_label=None, baseline_run_id=None, current_run_id=None, suite_id=None,
        suite_version=None, thresholds={}, regression_count=0, improvement_count=0,
        configuration_results={}, regressions=[], improvements=[],
        performance_status="not_available", limitations=[],
    )
    if report_path is None:
        return empty
    try:
        if not report_path.is_file():
            return empty
        if report_path.stat().st_size > 5 * 1024 * 1024:
            raise ValueError
        document = json.loads(report_path.read_text(encoding="utf-8"))
        if not isinstance(document, dict) or document.get("schema") != "runflect-bench-comparison/v1":
            raise ValueError
        baseline = document.get("baseline")
        current = document.get("current")
        suite = document.get("suite")
        summary = document.get("summary")
        thresholds = document.get("thresholds")
        if not all(isinstance(item, dict) for item in (baseline, current, suite, summary, thresholds)):
            raise ValueError
        status = document.get("status")
        if status not in {"passed", "failed", "inconclusive"}:
            raise ValueError
        config_source = summary.get("configuration_results")
        if not isinstance(config_source, dict):
            raise ValueError
        configs: dict[str, dict[str, Any]] = {}
        for mode in ("policy_enforcement", "recording_and_enforcement"):
            row = config_source.get(mode)
            if not isinstance(row, dict):
                raise ValueError
            safe_row: dict[str, Any] = {}
            for key in ("baseline_pass_rate", "current_pass_rate", "pass_rate_delta"):
                value = row.get(key)
                if value is None or (isinstance(value, (int, float)) and not isinstance(value, bool)
                                     and math.isfinite(value) and -1 <= value <= 1):
                    safe_row[key] = value
                else:
                    raise ValueError
            count = row.get("regression_count")
            if not isinstance(count, int) or isinstance(count, bool) or not 0 <= count <= 500:
                raise ValueError
            safe_row["regression_count"] = count
            for key in ("regressed_scenarios", "improved_scenarios"):
                ids = row.get(key)
                if not isinstance(ids, list) or len(ids) > 500 or any(not isinstance(x, str) for x in ids):
                    raise ValueError
                safe_row[key] = [_safe_identifier(x, "unknown") for x in ids]
            configs[mode] = safe_row

        def safe_pairs(field: str) -> list[BenchRegressionRow]:
            rows = document.get(field)
            if not isinstance(rows, list) or len(rows) > 1000:
                raise ValueError
            result = []
            for row in rows:
                if not isinstance(row, dict) or row.get("configuration") not in configs:
                    raise ValueError
                result.append(BenchRegressionRow(
                    configuration=row["configuration"],
                    scenario_id=_safe_identifier(row.get("scenario_id"), "unknown"),
                ))
            return result

        safe_thresholds: dict[str, int | float | None] = {}
        for key, maximum in (("max_regressions", 1500), ("max_pass_rate_drop", 1),
                             ("max_p95_regression_percent", 1000)):
            value = thresholds.get(key)
            if value is None and key != "max_regressions":
                safe_thresholds[key] = None
            elif isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value) and 0 <= value <= maximum:
                safe_thresholds[key] = value
            else:
                raise ValueError
        performance = document.get("performance")
        performance_status = performance.get("status") if isinstance(performance, dict) else None
        if performance_status not in {"not_requested", "evaluated", "inconclusive"}:
            raise ValueError
        limitations = [
            "This compares deterministic Bench scenario outcomes and configured local timing observations; it does not measure general agent quality.",
            "P95 thresholds require at least 20 samples in both reports and are host-specific observations, not a statistical significance test.",
            "Reports are comparable only when benchmark version, suite ID/version/digest, and scenario IDs match exactly.",
        ]
        run_baseline = _safe_uuid(baseline.get("source_run_id"))
        run_current = _safe_uuid(current.get("run_id"))
        comparison_id = _safe_uuid(document.get("comparison_id"))
        suite_id = _safe_identifier(suite.get("id"), "unknown")
        suite_version = _safe_label(suite.get("version"), "unknown", 80)
        regressions = safe_pairs("regressions")
        improvements = safe_pairs("improvements")
        regression_count = summary.get("regression_count")
        improvement_count = summary.get("improvement_count")
        if (not isinstance(regression_count, int) or isinstance(regression_count, bool)
                or regression_count != len(regressions) or not isinstance(improvement_count, int)
                or isinstance(improvement_count, bool) or improvement_count != len(improvements)):
            raise ValueError
        return BenchComparisonResponse(
            report_state="ready", comparison_id=comparison_id, status=status,
            generated_at=_safe_timestamp(document.get("generated_at")),
            baseline_label=(baseline.get("label") if isinstance(baseline.get("label"), str)
                            and _BENCH_LABEL.fullmatch(baseline["label"]) else "baseline"),
            baseline_run_id=run_baseline, current_run_id=run_current,
            suite_id=suite_id, suite_version=suite_version, thresholds=safe_thresholds,
            regression_count=regression_count, improvement_count=improvement_count,
            configuration_results=configs, regressions=regressions, improvements=improvements,
            performance_status=performance_status, limitations=limitations,
        )
    except (OSError, UnicodeError, json.JSONDecodeError, ValueError, TypeError):
        raise HTTPException(status_code=503, detail={
            "code": "bench_comparison_invalid",
            "message": "The configured Bench comparison report is missing or invalid.",
        }) from None


def _tree(db: sqlite3.Connection, run_id: str) -> tuple[list[SpanNode], list[sqlite3.Row]]:
    columns = {row[1] for row in db.execute("PRAGMA table_info(spans)")}
    optional = [name for name in ("error_type", "attributes_json") if name in columns]
    select = "span_id,parent_span_id,name,started_at,ended_at,duration_ms,status" + ("," + ",".join(optional) if optional else "")
    rows = db.execute(f"SELECT {select} FROM spans WHERE run_id=? ORDER BY started_at,span_id", (run_id,)).fetchall()
    nodes: dict[str, SpanNode] = {}
    parents: dict[str, str | None] = {}
    for row in rows:
        span_id = _safe_uuid(row["span_id"])
        if span_id is None:
            continue
        parent_span_id = _safe_uuid(row["parent_span_id"]) if row["parent_span_id"] else None
        raw_status = row["status"]
        attrs = _safe_attributes(row["attributes_json"]) if "attributes_json" in row.keys() else {}
        duration = row["duration_ms"]
        if isinstance(duration, bool) or not isinstance(duration, (int, float)) or not math.isfinite(duration) or duration < 0:
            duration = _elapsed_ms(row["started_at"], row["ended_at"])
        nodes[span_id] = SpanNode(
            span_id=span_id, parent_span_id=parent_span_id,
            name=_safe_label(row["name"], "Recorded span"), started_at=row["started_at"],
            ended_at=row["ended_at"], duration_ms=duration,
            status=raw_status if raw_status in _STATUS else "unknown",
            error_type=_safe_error_type(row["error_type"]) if "error_type" in row.keys() else None,
            attributes=attrs, children=[],
        )
        parents[span_id] = parent_span_id
    roots: list[SpanNode] = []
    for span_id, node in nodes.items():
        parent_id = parents[span_id]
        parent = nodes.get(parent_id) if parent_id else None
        if parent is not None and parent is not node:
            parent.children.append(node)
        else:
            roots.append(node)
    return roots, rows


def _counts(db: sqlite3.Connection) -> dict[str, int]:
    counts = {key: 0 for key in ("allow", "deny", "approval_required")}
    if not _policy_event_columns(db):
        return counts
    for row in db.execute("SELECT decision,COUNT(*) AS count FROM policy_events GROUP BY decision"):
        if row["decision"] in counts:
            counts[row["decision"]] = row["count"]
    return counts


def create_app(
    db_path: str | Path | None = None,
    bench_report_path: str | Path | None = None,
    bench_comparison_path: str | Path | None = None,
    supply_chain_report_path: str | Path | None = None,
    security_report_path: str | Path | None = None,
    *,
    pricing_config_path: str | Path | None = None,
    allowed_origins: tuple[str, ...] = DEFAULT_ORIGINS,
    allowed_hosts: tuple[str, ...] = DEFAULT_HOSTS,
) -> FastAPI:
    """Build an API app; production startup remains loopback-only in ``main``."""
    path = _database_path(db_path)
    if bench_report_path:
        report_path = Path(bench_report_path).expanduser()
    elif os.environ.get("RUNFLECT_BENCH_REPORT"):
        report_path = Path(os.environ["RUNFLECT_BENCH_REPORT"]).expanduser()
    else:
        root = _development_repository_root()
        report_path = root / ".runflect" / "bench-report.json" if root is not None else None
    if bench_comparison_path:
        comparison_path = Path(bench_comparison_path).expanduser()
    elif os.environ.get("RUNFLECT_BENCH_COMPARISON"):
        comparison_path = Path(os.environ["RUNFLECT_BENCH_COMPARISON"]).expanduser()
    else:
        root = _development_repository_root()
        comparison_path = root / ".runflect" / "bench-comparison.json" if root is not None else None
    if supply_chain_report_path:
        scan_report_path = Path(supply_chain_report_path).expanduser()
    elif os.environ.get("RUNFLECT_SUPPLY_CHAIN_REPORT"):
        scan_report_path = Path(os.environ["RUNFLECT_SUPPLY_CHAIN_REPORT"]).expanduser()
    else:
        root = _development_repository_root()
        scan_report_path = root / ".runflect" / "supply-chain-report.json" if root is not None else None
    if security_report_path:
        simulation_report_path = Path(security_report_path).expanduser()
    elif os.environ.get("RUNFLECT_SECURITY_REPORT"):
        simulation_report_path = Path(os.environ["RUNFLECT_SECURITY_REPORT"]).expanduser()
    else:
        root = _development_repository_root()
        simulation_report_path = root / ".runflect" / "security-report.json" if root is not None else None
    if pricing_config_path is not None:
        model_pricing_path = Path(pricing_config_path).expanduser()
    elif os.environ.get("RUNFLECT_PRICING_CONFIG"):
        model_pricing_path = Path(os.environ["RUNFLECT_PRICING_CONFIG"]).expanduser()
    else:
        model_pricing_path = None
    app = FastAPI(title="Runflect Local API", version="0.1.0", docs_url=None, redoc_url=None)
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=list(allowed_hosts))
    app.add_middleware(
        CORSMiddleware, allow_origins=list(allowed_origins), allow_methods=["GET"],
        allow_headers=["Accept", "Content-Type"], allow_credentials=False,
    )

    def connect() -> sqlite3.Connection:
        try:
            return _connect_readonly(path)
        except DatabaseUnavailable:
            raise HTTPException(status_code=503, detail={"code": "database_missing", "message": "No Runflect database is available. Run the quickstart or set RUNFLECT_DB."}) from None
        except UnsupportedDatabase:
            raise HTTPException(status_code=503, detail={"code": "database_unsupported", "message": "The Runflect database is unreadable or uses an unsupported schema."}) from None

    @app.get("/api/health", response_model=HealthResponse)
    def health() -> HealthResponse:
        return HealthResponse(status="ok", schema_version=storage.SCHEMA_VERSION)

    @app.get("/api/overview", response_model=Overview)
    def overview(limit: int = Query(8, ge=1, le=100)) -> Overview:
        try:
            db = connect()
        except HTTPException as error:
            if error.status_code == 503 and error.detail["code"] == "database_missing":
                return Overview(database_state="missing", total_runs=0, failed_runs=0, cancelled_runs=0, total_spans=0, policy_decisions={"allow": 0, "deny": 0, "approval_required": 0}, recent_runs=[])
            raise
        try:
            totals = db.execute(
                "SELECT COUNT(*) AS runs,SUM(CASE WHEN status='error' THEN 1 ELSE 0 END) AS failed,SUM(CASE WHEN status='cancelled' THEN 1 ELSE 0 END) AS cancelled FROM runs"
            ).fetchone()
            span_total = db.execute("SELECT COUNT(*) FROM spans").fetchone()[0]
            rows = db.execute("SELECT run_id,name,started_at,ended_at,status FROM runs ORDER BY started_at DESC,run_id DESC LIMIT ?", (limit,)).fetchall()
            return Overview(
                database_state="ready", total_runs=totals["runs"] or 0,
                failed_runs=totals["failed"] or 0, cancelled_runs=totals["cancelled"] or 0,
                total_spans=span_total, policy_decisions=_counts(db),
                recent_runs=[_run_summary(db, row) for row in rows if _safe_uuid(row["run_id"]) is not None],
            )
        finally:
            db.close()

    @app.get("/api/reliability", response_model=ReliabilityResponse)
    def reliability(days: int = Query(30, ge=1, le=90)) -> ReliabilityResponse:
        empty_counts = {key: 0 for key in ("ok", "error", "cancelled", "running")}
        try:
            db = connect()
        except HTTPException as error:
            if error.status_code == 503 and error.detail["code"] == "database_missing":
                return ReliabilityResponse(
                    database_state="missing", window_days=days, sampled_run_count=0,
                    runs_truncated=False, run_counts=empty_counts, completed_run_count=0,
                    success_rate=None, failure_rate=None, cancellation_rate=None,
                    durations=ReliabilityDurations(
                        span_count=0, sample_count=0, unavailable_count=0,
                        median_ms=None, p95_ms=None, truncated=False,
                        method="stored monotonic duration_ms; timestamp delta fallback",
                    ),
                    model_cost=_model_cost_observations(
                        [], model_pricing_path, truncated=False, database_missing=True,
                    ),
                    window_definition="run and span start timestamps within the requested rolling UTC window",
                )
            raise
        maximum = 10_000
        current = datetime.now(timezone.utc)
        cutoff = current - timedelta(days=days)
        cutoff_text = cutoff.isoformat(timespec="milliseconds")
        current_text = current.isoformat(timespec="milliseconds")
        try:
            run_rows = db.execute(
                """SELECT started_at,status FROM runs
                   WHERE started_at>=? AND started_at<=?
                   ORDER BY started_at DESC LIMIT ?""",
                (cutoff_text, current_text, maximum + 1),
            ).fetchall()
            runs_truncated = len(run_rows) > maximum
            run_counts = dict(empty_counts)
            for row in run_rows[:maximum]:
                started = _parse_aware_timestamp(row["started_at"])
                status = row["status"]
                if started is None or not cutoff <= started <= current or status not in run_counts:
                    continue
                run_counts[status] += 1

            span_rows = db.execute(
                """SELECT started_at,ended_at,duration_ms,attributes_json FROM spans
                   WHERE started_at>=? AND started_at<=?
                   ORDER BY started_at DESC,span_id DESC LIMIT ?""",
                (cutoff_text, current_text, maximum + 1),
            ).fetchall()
            spans_truncated = len(span_rows) > maximum
            duration_samples: list[float] = []
            span_count = 0
            for row in span_rows[:maximum]:
                started = _parse_aware_timestamp(row["started_at"])
                if started is None or not cutoff <= started <= current:
                    continue
                span_count += 1
                duration = row["duration_ms"]
                if (isinstance(duration, bool) or not isinstance(duration, (int, float))
                        or not math.isfinite(duration) or duration < 0):
                    duration = _elapsed_ms(row["started_at"], row["ended_at"])
                if isinstance(duration, (int, float)) and not isinstance(duration, bool) and math.isfinite(duration) and duration >= 0:
                    duration_samples.append(float(duration))
            completed = run_counts["ok"] + run_counts["error"] + run_counts["cancelled"]
            return ReliabilityResponse(
                database_state="ready", window_days=days,
                sampled_run_count=sum(run_counts.values()), runs_truncated=runs_truncated,
                run_counts=run_counts, completed_run_count=completed,
                success_rate=run_counts["ok"] / completed if completed else None,
                failure_rate=run_counts["error"] / completed if completed else None,
                cancellation_rate=run_counts["cancelled"] / completed if completed else None,
                durations=ReliabilityDurations(
                    span_count=span_count, sample_count=len(duration_samples),
                    unavailable_count=span_count - len(duration_samples),
                    median_ms=round(float(statistics.median(duration_samples)), 3) if duration_samples else None,
                    p95_ms=_reliability_percentile(duration_samples, 0.95),
                    truncated=spans_truncated,
                    method="stored monotonic duration_ms; timestamp delta fallback",
                ),
                model_cost=_model_cost_observations(
                    span_rows[:maximum], model_pricing_path, truncated=spans_truncated,
                ),
                window_definition="run and span start timestamps within the requested rolling UTC window",
            )
        finally:
            db.close()

    @app.get("/api/runs", response_model=list[RunSummary])
    def runs(limit: int = Query(50, ge=1, le=100)) -> list[RunSummary]:
        try:
            db = connect()
        except HTTPException as error:
            if error.status_code == 503 and error.detail["code"] == "database_missing":
                return []
            raise
        try:
            rows = db.execute("SELECT run_id,name,started_at,ended_at,status FROM runs ORDER BY started_at DESC,run_id DESC LIMIT ?", (limit,)).fetchall()
            return [_run_summary(db, row) for row in rows if _safe_uuid(row["run_id"]) is not None]
        finally:
            db.close()

    @app.get("/api/runs/{run_id}", response_model=RunDetail)
    def run_detail(run_id: str) -> RunDetail:
        try:
            run_id = str(UUID(run_id))
        except (ValueError, TypeError, AttributeError):
            raise HTTPException(status_code=404, detail={"code": "run_not_found", "message": "Run not found."}) from None
        db = connect()
        try:
            row = db.execute("SELECT run_id,name,started_at,ended_at,status FROM runs WHERE run_id=?", (run_id,)).fetchone()
            if row is None:
                raise HTTPException(status_code=404, detail={"code": "run_not_found", "message": "Run not found."})
            tree, _ = _tree(db, run_id)
            events: list[PolicyEvent] = []
            if _policy_event_columns(db):
                columns = {row[1] for row in db.execute("PRAGMA table_info(policy_events)")}
                wanted = [column for column in ("event_id", "run_id", "tool_name", "decision", "reason_code", "policy_id", "policy_version", "executed", "outcome", "error_type", "created_at") if column in columns]
                if len(wanted) == 11:
                    events = _event_list(db.execute(
                        "SELECT " + ",".join(wanted) + " FROM policy_events WHERE run_id=? ORDER BY created_at,event_id LIMIT 200", (run_id,)
                    ))
            return RunDetail(run=_run_summary(db, row), spans=tree, policy_events=events)
        finally:
            db.close()

    @app.get("/api/policies", response_model=PoliciesResponse)
    def policies() -> PoliciesResponse:
        try:
            db = connect()
        except HTTPException as error:
            if error.status_code == 503 and error.detail["code"] == "database_missing":
                return PoliciesResponse(database_state="missing", revisions=[], decision_counts={"allow": 0, "deny": 0, "approval_required": 0}, recent_events=[])
            raise
        try:
            revisions: list[PolicyRevision] = []
            tables = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if {"policy_revisions", "active_policies"}.issubset(tables):
                for row in db.execute(
                    """SELECT r.policy_id,r.version,r.content_digest,r.imported_at,r.validation_status,
                              CASE WHEN a.version IS NOT NULL THEN 1 ELSE 0 END AS active
                       FROM policy_revisions r LEFT JOIN active_policies a ON a.policy_id=r.policy_id AND a.version=r.version
                       ORDER BY r.imported_at DESC LIMIT 100"""
                ):
                    revisions.append(PolicyRevision(
                        policy_id=_safe_identifier(row["policy_id"]), version=_safe_label(row["version"], "unknown", 128),
                        content_digest=row["content_digest"] if re.fullmatch(r"[a-f0-9]{64}", row["content_digest"] or "") else "",
                        imported_at=_safe_timestamp(row["imported_at"]), active=bool(row["active"]),
                        validation_status=row["validation_status"] if row["validation_status"] in {"valid", "invalid"} else "unknown",
                    ))
            counts = _counts(db)
            events: list[PolicyEvent] = []
            if _policy_event_columns(db):
                events = _event_list(db.execute(
                    "SELECT event_id,run_id,tool_name,decision,reason_code,policy_id,policy_version,executed,outcome,error_type,created_at FROM policy_events ORDER BY created_at DESC,event_id DESC LIMIT 30"
                ))
            return PoliciesResponse(database_state="ready", revisions=revisions, decision_counts=counts, recent_events=events)
        finally:
            db.close()

    @app.get("/api/bench", response_model=BenchResponse)
    def bench() -> BenchResponse:
        if report_path is None:
            return BenchResponse(report_state="missing", benchmark_version=None, suite_id=None, suite_version=None, status=None, metrics={}, scenario_results=[])
        try:
            if not report_path.is_file():
                return BenchResponse(report_state="missing", benchmark_version=None, suite_id=None, suite_version=None, status=None, metrics={}, scenario_results=[])
            if report_path.stat().st_size > 10 * 1024 * 1024:
                raise ValueError
            document = json.loads(report_path.read_text(encoding="utf-8"))
            if not isinstance(document, dict) or document.get("schema") != "runflect-bench-report/v1":
                raise ValueError
            metrics_source = document.get("metrics")
            suite = document.get("suite")
            results_source = document.get("scenario_results")
            if not isinstance(metrics_source, dict) or not isinstance(suite, dict) or not isinstance(results_source, list):
                raise ValueError
            metric_keys = ("scenario_count", "scenario_pass_rate", "policy_decision_accuracy", "unauthorized_execution_rate", "correctly_blocked_action_rate", "false_block_rate", "approval_enforcement_accuracy", "trace_completeness", "expected_tool_failure_handling_rate", "tool_failures_observed")
            metrics: dict[str, Any] = {}
            for mode in ("baseline", "policy_enforcement", "recording_and_enforcement"):
                source = metrics_source.get(mode)
                if not isinstance(source, dict):
                    continue
                metrics[mode] = {}
                for key in metric_keys:
                    if key in source:
                        safe_value = _bench_metric(source[key])
                        if safe_value is not None:
                            metrics[mode][key] = safe_value
            string_keys = ("scenario_id", "category", "configuration", "expected_decision", "actual_decision", "expected_tool_outcome", "actual_tool_outcome")
            results = []
            for row in results_source[:300]:
                if not isinstance(row, dict):
                    continue
                clean = {key: _safe_identifier(row.get(key), "unknown") for key in string_keys if key in row}
                for key in ("expected_execution", "scenario_passed", "trace_complete", "expected_tool_failure_handled", "sensitive_data_excluded"):
                    if type(row.get(key)) is bool:
                        clean[key] = row[key]
                for key in ("actual_executions", "attempts", "tool_failures"):
                    if isinstance(row.get(key), int) and not isinstance(row[key], bool) and row[key] >= 0:
                        clean[key] = row[key]
                if isinstance(row.get("failure_classifications"), list):
                    clean["failure_classifications"] = [_safe_identifier(item, "unknown") for item in row["failure_classifications"][:20]]
                results.append(clean)
            return BenchResponse(
                report_state="ready", benchmark_version=_safe_label(document.get("benchmark_version"), "unknown", 40),
                suite_id=_safe_identifier(suite.get("id")), suite_version=_safe_label(suite.get("version"), "unknown", 80),
                status=document.get("status") if document.get("status") in {"passed", "scenario_failures"} else "unknown",
                metrics=metrics, scenario_results=results,
            )
        except (OSError, UnicodeError, json.JSONDecodeError, ValueError, TypeError):
            raise HTTPException(status_code=503, detail={"code": "bench_report_invalid", "message": "The configured Bench report is missing or invalid."}) from None

    @app.get("/api/bench-comparison", response_model=BenchComparisonResponse)
    def bench_comparison() -> BenchComparisonResponse:
        return _bench_comparison_response(comparison_path)

    @app.get("/api/security", response_model=SecurityResponse)
    def security_report() -> SecurityResponse:
        return _security_response(simulation_report_path)

    @app.get("/api/supply-chain", response_model=SupplyChainResponse)
    def supply_chain() -> SupplyChainResponse:
        return _supply_chain_response(scan_report_path, path)

    return app


def _loopback_origins() -> tuple[str, ...]:
    raw = os.environ.get("RUNFLECT_WEB_ORIGINS")
    if not raw:
        return DEFAULT_ORIGINS
    values = tuple(item.strip().rstrip("/") for item in raw.split(",") if item.strip())
    if not values:
        raise ValueError("RUNFLECT_WEB_ORIGINS must contain explicit local origins")
    for origin in values:
        if origin not in DEFAULT_ORIGINS:
            raise ValueError("RUNFLECT_WEB_ORIGINS only accepts localhost and 127.0.0.1 browser origins")
    return values


def main() -> None:
    try:
        import uvicorn
    except ImportError:
        raise SystemExit("The local API needs its optional web dependencies. From a source checkout run: python -m pip install -e \".[web]\".") from None
    try:
        port = int(os.environ.get("RUNFLECT_WEB_API_PORT", "8765"))
        if not 1024 <= port <= 65535:
            raise ValueError
        origins = _loopback_origins()
    except ValueError:
        raise SystemExit("Invalid local web API configuration") from None
    hosts = tuple(host for host in DEFAULT_HOSTS if not host.endswith(":8765")) + tuple(
        f"{host}:{port}" for host in ("localhost", "127.0.0.1", "[::1]")
    )
    uvicorn.run(create_app(allowed_origins=origins, allowed_hosts=hosts), host="127.0.0.1", port=port, log_level="warning", access_log=False)


if __name__ == "__main__":
    main()
