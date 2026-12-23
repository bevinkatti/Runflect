"""Bench report and regression comparison mappers for the local web API."""

from __future__ import annotations

import json
import math
from pathlib import Path
from typing import Any

from fastapi import HTTPException

from .models import BenchComparisonResponse, BenchRegressionRow, BenchResponse
from .sanitizers import _BENCH_LABEL, _safe_identifier, _safe_label, _safe_timestamp, _safe_uuid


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


def _bench_response(report_path: Path | None) -> BenchResponse:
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
