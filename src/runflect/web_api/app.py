"""FastAPI application factory, routes, and loopback server entry point."""

from __future__ import annotations

import math
import os
import re
import sqlite3
import statistics
from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import UUID

from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.trustedhost import TrustedHostMiddleware

from .. import storage
from .bench import _bench_comparison_response, _bench_response
from .database import _connect_readonly, _database_path, _development_repository_root
from .models import (
    BenchComparisonResponse,
    BenchResponse,
    DatabaseBusy,
    DatabaseUnavailable,
    HealthResponse,
    Overview,
    PoliciesResponse,
    PolicyEvent,
    PolicyRevision,
    ReliabilityDurations,
    ReliabilityResponse,
    RunDetail,
    RunSummary,
    SecurityResponse,
    SupplyChainResponse,
    UnsupportedDatabase,
)
from .policies import _counts, _event_list, _policy_event_columns
from .reliability import _model_cost_observations, _reliability_percentile
from .runs import _run_summary, _tree
from .sanitizers import (
    DEFAULT_HOSTS,
    DEFAULT_ORIGINS,
    _elapsed_ms,
    _parse_aware_timestamp,
    _safe_identifier,
    _safe_label,
    _safe_timestamp,
    _safe_uuid,
)
from .security import _security_response
from .supply_chain import _supply_chain_response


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
        except DatabaseBusy:
            raise HTTPException(status_code=503, detail={"code": "database_busy", "message": "The Runflect database is temporarily locked by another operation. Please retry."}) from None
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
        return _bench_response(report_path)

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
