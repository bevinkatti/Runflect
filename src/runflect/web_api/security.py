"""Security simulation report mapper for the local web API."""

from __future__ import annotations

import json
from pathlib import Path

from fastapi import HTTPException

from .models import (
    SecurityEvidenceStep,
    SecurityPolicyDecision,
    SecurityResponse,
    SecurityScenarioResult,
    SecurityToolExecution,
)
from .sanitizers import (
    _DECISION,
    _OUTCOME,
    _STATUS,
    _safe_error_type,
    _safe_identifier,
    _safe_timestamp,
    _safe_uuid,
)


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
