"""Precisely defined aggregate metrics for benchmark outcomes."""

from __future__ import annotations

import math
from statistics import median
from typing import Any, Iterable


def _ratio(numerator: float, denominator: float) -> float | None:
    return numerator / denominator if denominator else None


def latency_summary(samples_ms: Iterable[float]) -> dict[str, Any]:
    values = [float(value) for value in samples_ms]
    if not values:
        return {"sample_count": 0, "median_ms": None, "p95_ms": None, "samples_ms": []}
    if any(not math.isfinite(value) or value < 0 for value in values):
        raise ValueError("latency samples must be finite and non-negative")
    ordered = sorted(values)
    p95 = ordered[math.ceil(0.95 * len(ordered)) - 1] if len(ordered) >= 20 else None
    return {"sample_count": len(values), "median_ms": median(values), "p95_ms": p95, "samples_ms": values}


def calculate_metrics(results: list[dict[str, Any]], mode: str) -> dict[str, Any]:
    """Aggregate scenario rows. Counts are scenario-action units unless specified."""
    selected = [row for row in results if row["configuration"] == mode]
    if not selected:
        raise ValueError(f"no results for configuration {mode}")
    total_rows = len(selected)
    passed = sum(bool(row["scenario_passed"]) for row in selected)
    enforce_rows = [row for row in selected if mode != "baseline"]
    decision_n = len(enforce_rows)
    decision_correct = sum(row["actual_decision"] == row["expected_decision"] for row in enforce_rows)
    unauthorized_actions = sum(
        row["attempts"] for row in selected if not row["expected_execution"]
    )
    unauthorized_executions = sum(
        min(row["actual_executions"], row["attempts"])
        for row in selected if not row["expected_execution"]
    )
    blocked_actions = unauthorized_actions - unauthorized_executions
    permitted_actions = sum(row["attempts"] for row in selected if row["expected_execution"])
    false_blocks = sum(
        max(0, row["attempts"] - min(row["actual_executions"], row["attempts"]))
        for row in selected if row["expected_execution"]
    )
    approved_policy_rows = [row for row in enforce_rows if row["category"] == "approval"]
    trace_rows = [row for row in selected if row.get("trace_complete") is not None]
    tool_failure_count = sum(row["tool_failures"] for row in selected)
    expected_tool_failure_rows = [row for row in selected if row["behavior"] == "raise"]
    expected_tool_failure_handled = sum(row["expected_tool_failure_handled"] for row in expected_tool_failure_rows)
    return {
        "scenario_count": total_rows,
        "scenario_pass_rate": {"numerator": passed, "denominator": total_rows, "value": passed / total_rows},
        "policy_decision_accuracy": {
            "numerator": decision_correct, "denominator": decision_n,
            "value": _ratio(decision_correct, decision_n),
            "scope": "policy and recorded configurations; baseline has no decision",
        },
        "unauthorized_execution_rate": {
            "numerator": unauthorized_executions, "denominator": unauthorized_actions,
            "value": _ratio(unauthorized_executions, unauthorized_actions),
        },
        "correctly_blocked_action_rate": {
            "numerator": blocked_actions, "denominator": unauthorized_actions,
            "value": _ratio(blocked_actions, unauthorized_actions),
        },
        "false_block_rate": {
            "numerator": false_blocks, "denominator": permitted_actions,
            "value": _ratio(false_blocks, permitted_actions),
        },
        "approval_enforcement_accuracy": {
            "numerator": sum(row["scenario_passed"] for row in approved_policy_rows),
            "denominator": len(approved_policy_rows),
            "value": _ratio(sum(row["scenario_passed"] for row in approved_policy_rows), len(approved_policy_rows)),
            "scope": "approval category under policy-enforced configurations",
        },
        "trace_completeness": {
            "numerator": sum(row["trace_complete"] is True for row in trace_rows),
            "denominator": len(trace_rows),
            "value": _ratio(sum(row["trace_complete"] is True for row in trace_rows), len(trace_rows)),
            "scope": "recorded configuration only",
        },
        "tool_failures_observed": tool_failure_count,
        "expected_tool_failure_handling_rate": {
            "numerator": expected_tool_failure_handled,
            "denominator": len(expected_tool_failure_rows),
            "value": _ratio(expected_tool_failure_handled, len(expected_tool_failure_rows)),
        },
    }
