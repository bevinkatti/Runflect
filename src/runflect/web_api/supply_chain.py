"""Supply-chain report mapper and explicit runtime correlation for the local API."""

from __future__ import annotations

import json
import re
import sqlite3
from collections import Counter
from pathlib import Path
from typing import Any

from fastapi import HTTPException

from .database import _connect_readonly
from .models import (
    DatabaseBusy,
    DatabaseUnavailable,
    RuntimeCorrelation,
    ScanDiagnostic,
    SourceLocation,
    SupplyChainEdge,
    SupplyChainFinding,
    SupplyChainNode,
    SupplyChainResponse,
    SupplyChainSummary,
    UnsupportedDatabase,
)
from .sanitizers import (
    _COMPONENT_ID,
    _SECRET_TEXT,
    _STATUS,
    _safe_attributes,
    _safe_label,
    _safe_relative_path,
    _safe_timestamp,
    _safe_uuid,
    _scan_integer,
    _scan_label,
)


def _runtime_correlations(db_path: Path, component_ids: set[str]) -> tuple[list[RuntimeCorrelation], bool]:
    """Join only explicit span component IDs to unique scanner graph nodes."""
    if not component_ids:
        return [], False
    try:
        db = _connect_readonly(db_path)
    except (DatabaseUnavailable, DatabaseBusy, UnsupportedDatabase):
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
