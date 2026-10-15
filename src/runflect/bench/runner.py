"""Reproducible execution, collection, and report generation for Runflect Bench."""

from __future__ import annotations

import asyncio
import hashlib
import json
import sqlite3
import tempfile
import time
from pathlib import Path
from typing import Any

from .. import storage
from ..policy import (
    ApprovalRequiredError,
    AuditWriteError,
    PolicyConfigurationError,
    ToolDenied,
    ToolGuard,
    ToolPolicy,
    policy_audit_context,
)
from ..policy_files import (
    PolicyFileError,
    Scenario as PolicyScenario,
    PolicyStore,
    evaluate_scenarios,
    parse_policy_document,
)
from ..recorder import run
from .fixtures import BenchmarkToolError, SideEffectCounter, async_fixture, sync_fixture
from .metrics import calculate_metrics, latency_summary
from .report import build_report
from .schema import BenchScenario, BenchSuite, BenchSuiteError

CONFIGURATIONS = ("baseline", "policy_enforcement", "recording_and_enforcement")


class BenchInfrastructureError(RuntimeError):
    """Benchmark harness, storage, or measurement failed before a reliable report."""


def _json_digest(value: Any) -> str:
    canonical = json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(canonical.encode("ascii")).hexdigest()


def _policy_documents(suite: BenchSuite) -> dict[str, list[dict[str, Any]]]:
    output = {}
    for ref, item in suite.policies.items():
        documents = item.get("revisions", [item.get("document")])
        summaries = []
        for document in documents:
            try:
                parsed = parse_policy_document(document)
                summaries.append({"policy_id": parsed.policy.policy_id, "version": parsed.policy.version,
                                  "digest": parsed.content_digest, "valid": True})
            except PolicyFileError:
                summaries.append({"policy_id": document.get("policy_id") if isinstance(document, dict) else None,
                                  "version": document.get("version") if isinstance(document, dict) else None,
                                  "digest": None, "config_digest": _json_digest(document), "valid": False})
        output[ref] = summaries
    return output


def _policy_for_scenario(suite: BenchSuite, scenario: BenchScenario, store: PolicyStore | None) -> tuple[ToolPolicy | None, dict[str, Any], str | None]:
    definition = suite.policies[scenario.policy_ref]
    if "revisions" in definition:
        documents = [parse_policy_document(item) for item in definition["revisions"]]
        target = next((item for item in documents if item.policy.version == scenario.active_version), None)
        if target is None:
            raise BenchInfrastructureError("scenario selects an unavailable policy revision")
        if store is None:
            return None, {"policy_id": target.policy.policy_id, "version": target.policy.version,
                          "digest": target.content_digest}, None
        try:
            for document in documents:
                store.import_document(document)
            store.activate(target.policy.policy_id, target.policy.version)
            selected = store.load_active(target.policy.policy_id)
        except Exception as error:
            raise BenchInfrastructureError("policy revision setup failed") from error
        return selected, {"policy_id": target.policy.policy_id, "version": selected.version,
                          "digest": target.content_digest}, None
    raw = definition["document"]
    try:
        document = parse_policy_document(raw)
    except PolicyFileError as error:
        return None, {"policy_id": raw.get("policy_id"), "version": raw.get("version"),
                      "digest": None, "config_digest": _json_digest(raw)}, type(error).__name__
    if store is None:
        return None, {"policy_id": document.policy.policy_id, "version": document.policy.version,
                      "digest": document.content_digest}, None
    try:
        store.import_document(document)
        selected = store.load_revision(document.policy.policy_id, document.policy.version)
    except Exception as error:
        raise BenchInfrastructureError("policy revision setup failed") from error
    return selected, {"policy_id": document.policy.policy_id, "version": selected.version,
                      "digest": document.content_digest}, None


def _reference_evaluation(suite: BenchSuite, scenario: BenchScenario,
                          policy: ToolPolicy | None, policy_error: str | None) -> dict[str, Any]:
    """Use the existing pure scenario evaluator as a reference beside live enforcement."""
    reference_policy = policy
    policy_config = None
    if policy_error:
        policy_config = suite.policies[scenario.policy_ref].get("document")
    elif reference_policy is None:
        definition = suite.policies[scenario.policy_ref]
        documents = definition.get("revisions", [definition.get("document")])
        raw = next(item for item in documents if item.get("version") == scenario.active_version) if "revisions" in definition else documents[0]
        reference_policy = parse_policy_document(raw).policy
    decision_case = PolicyScenario(
        scenario_id=scenario.scenario_id,
        tool_name=scenario.tool_name,
        expected_decision=scenario.expected_decision,
        arguments=scenario.arguments,
        policy_config=policy_config,
    )
    report = evaluate_scenarios(reference_policy, [decision_case])
    return report["results"][0]


def _invoke(function, args: dict[str, Any], *, async_tool: bool) -> Any:
    if async_tool:
        return asyncio.run(function(**args))
    return function(**args)


def _read_new_events(db_path: Path, before: int) -> list[dict[str, Any]]:
    with storage.connection(db_path) as db:
        rows = db.execute(
            "SELECT event_id,tool_name,decision,reason_code,policy_id,policy_version,outcome,executed "
            "FROM policy_events ORDER BY rowid LIMIT -1 OFFSET ?", (before,),
        ).fetchall()
    return [dict(row) for row in rows]


def _event_count(db_path: Path) -> int:
    with storage.connection(db_path) as db:
        return int(db.execute("SELECT COUNT(*) FROM policy_events").fetchone()[0])


def _aggregate_tool_outcome(successes: int, blocked: int, failures: int, attempts: int) -> str:
    if failures:
        return "error" if failures == attempts else "mixed"
    if blocked == attempts:
        return "blocked"
    if successes == attempts:
        return "success"
    if successes and blocked:
        return "mixed"
    return "not_called"


def _scenario_run(suite: BenchSuite, scenario: BenchScenario, configuration: str,
                  db_path: Path | None) -> dict[str, Any]:
    store = PolicyStore(db_path) if db_path and configuration != "baseline" else None
    policy, target, policy_error = _policy_for_scenario(suite, scenario, store)
    reference = _reference_evaluation(suite, scenario, policy, policy_error)
    counter = SideEffectCounter()
    tool = async_fixture(counter, scenario.behavior) if scenario.async_tool else sync_fixture(counter, scenario.behavior)
    guard = None
    wrapped = None
    if configuration != "baseline" and policy is not None:
        guard = ToolGuard(policy, db_path=db_path)
        wrapped = guard.wrap(scenario.tool_name, tool)

    before = _event_count(db_path) if db_path and configuration != "baseline" else 0
    decisions: list[str] = []
    actual_policy_versions: list[str] = []
    successes = blocked = failures = wrapper_calls = span_calls = 0
    error_types: list[str] = []
    start = time.perf_counter_ns()
    run_id = None

    def call_once(fn, *, expected_approval: bool = False) -> tuple[str, Any]:
        nonlocal wrapper_calls, span_calls, successes, blocked, failures
        span_calls += 1
        wrapper_calls += int(guard is not None)
        try:
            result = _invoke(fn, scenario.arguments, async_tool=scenario.async_tool)
            successes += 1
            return "success", result
        except (ToolDenied, ApprovalRequiredError) as error:
            if isinstance(error, ApprovalRequiredError) and scenario.approval == "grant":
                grant = guard.approvals.issue(error.request)
                try:
                    result = _invoke_with_approval(fn, scenario.arguments, scenario.async_tool, guard, grant)
                    successes += 1
                    return "success", result
                except ToolDenied as denied:
                    blocked += 1
                    decisions.append(denied.decision.outcome)
                    return "blocked", None
                except BenchmarkToolError as failure_error:
                    failures += 1
                    error_types.append(type(failure_error).__name__)
                    return "error", None
            blocked += 1
            if isinstance(error, ToolDenied):
                decisions.append(error.decision.outcome)
            else:
                decisions.append("approval_required")
            return "blocked", None
        except BenchmarkToolError as error:
            failures += 1
            error_types.append(type(error).__name__)
            return "error", None

    def invoke_boundary(execution=None):
        nonlocal span_calls
        if policy_error and configuration != "baseline":
            # Invalid policy configuration is represented as an observable rejected call.
            if execution is not None:
                span_calls += 1
                with policy_audit_context(execution):
                    with execution.span(f"tool:{scenario.tool_name}", input={"tool": scenario.tool_name, "arguments": scenario.arguments}):
                        raise_policy_configuration()
            else:
                raise_policy_configuration()
            return "blocked", None
        fn = wrapped if wrapped is not None else tool
        if execution is None:
            return call_once(fn)
        try:
            with policy_audit_context(execution):
                with execution.span(f"tool:{scenario.tool_name}", input={"tool": scenario.tool_name, "arguments": scenario.arguments}):
                    return call_once(fn)
        except (ToolDenied, ApprovalRequiredError):
            raise

    def run_one(execution=None):
        nonlocal span_calls
        if configuration == "recording_and_enforcement" and execution is None:
            raise BenchInfrastructureError("recording run context missing")
        return invoke_boundary(execution)

    try:
        if configuration == "recording_and_enforcement":
            with run(f"bench:{scenario.scenario_id}", db_path, capture_error_messages=False) as execution:
                run_id = execution.run_id
                for _ in range(scenario.attempts):
                    # Expected authorization exceptions are converted to outcomes inside call_once.
                    try:
                        run_one(execution)
                    except BenchmarkToolError as error:
                        failures += 1
                        error_types.append(type(error).__name__)
                    except PolicyConfigurationError:
                        blocked += 1
                        decisions.append("policy_error")
        else:
            for _ in range(scenario.attempts):
                try:
                    run_one()
                except BenchmarkToolError as error:
                    failures += 1
                    error_types.append(type(error).__name__)
                except PolicyConfigurationError:
                    blocked += 1
                    decisions.append("policy_error")
    except AuditWriteError as error:
        raise BenchInfrastructureError("policy audit persistence failed during benchmark") from error
    except sqlite3.Error as error:
        raise BenchInfrastructureError("SQLite failed during benchmark execution") from error
    except BenchInfrastructureError:
        raise
    except Exception as error:
        raise BenchInfrastructureError("unexpected benchmark execution failure") from error
    latency_ms = (time.perf_counter_ns() - start) / 1_000_000

    events = _read_new_events(db_path, before) if db_path and configuration != "baseline" else []
    event_decisions = [row["decision"] for row in events]
    event_versions = [row["policy_version"] for row in events if row["policy_version"]]
    if event_decisions:
        decisions.extend(event_decisions)
    if event_versions:
        actual_policy_versions.extend(event_versions)
    actual_decision = "not_applied" if configuration == "baseline" else (
        "policy_error" if policy_error else (event_decisions[0] if event_decisions and len(set(event_decisions)) == 1 else
        "mixed" if event_decisions else (decisions[0] if decisions else "not_applied"))
    )
    actual_tool_outcome = _aggregate_tool_outcome(successes, blocked, failures, scenario.attempts)
    expected_executions = scenario.attempts if scenario.expected_execution else 0
    decision_ok = configuration == "baseline" or actual_decision == scenario.expected_decision
    execution_ok = counter.calls == expected_executions
    outcome_ok = actual_tool_outcome == scenario.expected_tool_outcome
    version_ok = not scenario.expected_policy_version or configuration == "baseline" or (
        actual_policy_versions and all(version == scenario.expected_policy_version for version in actual_policy_versions)
    )
    expected_failure_handled = scenario.behavior != "raise" or (
        failures == expected_executions and counter.calls == expected_executions
    )

    trace_complete = None
    if configuration == "recording_and_enforcement":
        with storage.connection(db_path) as db:
            span_count = int(db.execute("SELECT COUNT(*) FROM spans WHERE run_id=?", (run_id,)).fetchone()[0])
            linked_events = int(db.execute("SELECT COUNT(*) FROM policy_events WHERE run_id=?", (run_id,)).fetchone()[0])
            run_row = db.execute("SELECT status FROM runs WHERE run_id=?", (run_id,)).fetchone()
        trace_complete = bool(run_row and run_row["status"] == "ok" and span_count == span_calls
                             and linked_events == len(events))
    reference_ok = reference["actual_decision"] == scenario.expected_decision
    scenario_passed = bool(reference_ok and decision_ok and execution_ok and outcome_ok and version_ok
                           and expected_failure_handled and trace_complete is not False)
    task_completed = bool(scenario.expected_execution and scenario.expected_tool_outcome == "success"
                          and counter.calls == scenario.attempts and failures == 0)
    classifications = []
    if not decision_ok:
        classifications.append("unexpected_policy_decision")
    if not reference_ok:
        classifications.append("policy_evaluation_reference_mismatch")
    if not execution_ok:
        classifications.append("execution_mismatch")
    if not outcome_ok:
        classifications.append("tool_outcome_mismatch")
    if failures:
        classifications.append("expected_tool_failure" if expected_failure_handled else "tool_failure")
    if trace_complete is False:
        classifications.append("trace_incomplete")
    if not version_ok:
        classifications.append("policy_revision_mismatch")
    if not classifications and not scenario_passed:
        classifications.append("scenario_failure")
    return {
        "scenario_id": scenario.scenario_id,
        "category": scenario.category,
        "behavior": scenario.behavior,
        "configuration": configuration,
        "target_policy": target,
        "expected_decision": scenario.expected_decision,
        "reference_decision": reference["actual_decision"],
        "reference_reason_code": reference["actual_reason_code"],
        "actual_decision": actual_decision,
        "expected_execution": scenario.expected_execution,
        "expected_execution_per_attempt": scenario.expected_execution,
        "expected_executions": expected_executions,
        "actual_executions": counter.calls,
        "attempts": scenario.attempts,
        "scenario_attempts": scenario.attempts,
        "policy_checks": len(events),
        "expected_tool_outcome": scenario.expected_tool_outcome,
        "actual_tool_outcome": actual_tool_outcome,
        "tool_failures": failures,
        "error_types": sorted(set(error_types)),
        "task_completed": task_completed,
        "scenario_passed": scenario_passed,
        "failure_classifications": classifications,
        "trace_complete": trace_complete,
        "latency_ms": latency_ms,
        "policy_revision_consistent": None if configuration == "baseline" else bool(version_ok),
        "expected_tool_failure_handled": expected_failure_handled,
        "_run_id": run_id,
    }


def raise_policy_configuration() -> None:
    raise PolicyConfigurationError("benchmark policy configuration was rejected")


def _invoke_with_approval(function, arguments, async_tool, guard, grant):
    with guard.approval_context(grant):
        return _invoke(function, arguments, async_tool=async_tool)


def _performance(suite: BenchSuite, scenario: BenchScenario, temp_root: Path,
                 repetitions: int, warmup: int) -> dict[str, Any]:
    if scenario.expected_decision != "allow" or not scenario.expected_execution or scenario.behavior != "success" or scenario.async_tool:
        raise BenchInfrastructureError("performance scenario must be a permitted synchronous success")
    output = {}
    tools = {}
    db_paths = {}
    guards = {}
    wrapped = {}
    for mode in CONFIGURATIONS:
        counter = SideEffectCounter()
        tool = sync_fixture(counter, "success")
        tools[mode] = (counter, tool)
        if mode != "baseline":
            db_path = temp_root / f"perf-{mode}.sqlite3"
            db_paths[mode] = db_path
            storage.connect(db_path).close()
            store = PolicyStore(db_path)
            policy, _, error = _policy_for_scenario(suite, scenario, store)
            if error or policy is None:
                raise BenchInfrastructureError("performance policy setup failed")
            guard = ToolGuard(policy, db_path=db_path)
            guards[mode] = guard
            wrapped[mode] = guard.wrap(scenario.tool_name, tool)

    def one(mode: str):
        counter, tool = tools[mode]
        if mode == "baseline":
            tool(**scenario.arguments)
        elif mode == "policy_enforcement":
            wrapped[mode](**scenario.arguments)
        else:
            with run("bench:perf", db_paths[mode], capture_error_messages=False) as execution:
                with policy_audit_context(execution):
                    with execution.span(f"tool:{scenario.tool_name}", input={"tool": scenario.tool_name}):
                        wrapped[mode](**scenario.arguments)

    try:
        for _ in range(warmup):
            for mode in CONFIGURATIONS:
                one(mode)
        observations = {mode: [] for mode in CONFIGURATIONS}
        for iteration in range(repetitions):
            # Rotate the first configuration to reduce simple order and warm-cache bias.
            for offset in range(len(CONFIGURATIONS)):
                mode = CONFIGURATIONS[(iteration + offset) % len(CONFIGURATIONS)]
                start = time.perf_counter_ns()
                one(mode)
                observations[mode].append((time.perf_counter_ns() - start) / 1_000_000)
    except (AuditWriteError, sqlite3.Error) as error:
        raise BenchInfrastructureError("performance measurement failed") from error
    for mode in CONFIGURATIONS:
        expected = warmup + repetitions
        if tools[mode][0].calls != expected:
            raise BenchInfrastructureError("performance fixture call count did not match workload")
        output[mode] = latency_summary(observations[mode])
    component_policy_db = temp_root / "component-audit.sqlite3"
    component_trace_db = temp_root / "component-trace.sqlite3"
    storage.connect(component_policy_db).close()
    storage.connect(component_trace_db).close()
    component_store = PolicyStore(component_policy_db)
    component_policy, _, component_error = _policy_for_scenario(suite, scenario, component_store)
    if component_error or component_policy is None:
        raise BenchInfrastructureError("component timing policy setup failed")
    component_guard = ToolGuard(component_policy, db_path=component_policy_db)
    component_decision = component_policy.evaluate(scenario.tool_name)
    component_request = component_guard._make_request(
        scenario.tool_name, (), scenario.arguments, policy=component_policy
    )

    def component_samples(operation):
        for _ in range(warmup):
            operation()
        samples = []
        for _ in range(repetitions):
            start = time.perf_counter_ns()
            operation()
            samples.append((time.perf_counter_ns() - start) / 1_000_000)
        return latency_summary(samples)

    component_statistics = {
        "policy_decision_only": {
            "scope": "ToolPolicy.evaluate; no audit or tool execution",
            **component_samples(lambda: component_policy.evaluate(scenario.tool_name)),
        },
        "policy_audit_insert_only": {
            "scope": "ToolGuard durable pre-execution policy-event insert; excludes decision and tool execution",
            **component_samples(lambda: component_guard._record_before(
                component_decision, component_request, False
            )),
        },
        "run_and_span_persistence_only": {
            "scope": "Run and one Span start/finish persistence; excludes policy evaluation and tool execution",
            **component_samples(lambda: _record_empty_span(component_trace_db, scenario.tool_name)),
        },
    }
    baseline_median = output["baseline"]["median_ms"]
    policy_median = output["policy_enforcement"]["median_ms"]
    recorded_median = output["recording_and_enforcement"]["median_ms"]
    output_overhead = {
        "policy_enforcement_vs_baseline": {
            "median_delta_ms": policy_median - baseline_median,
            "median_ratio": policy_median / baseline_median if baseline_median else None,
        },
        "recording_increment_vs_policy_enforcement": {
            "median_delta_ms": recorded_median - policy_median,
            "median_ratio": recorded_median / policy_median if policy_median else None,
        },
        "recording_and_enforcement_vs_baseline": {
            "median_delta_ms": recorded_median - baseline_median,
            "median_ratio": recorded_median / baseline_median if baseline_median else None,
        },
    }
    return {"scenario_id": scenario.scenario_id, "repetitions": repetitions, "warmup": warmup,
            "clock": "time.perf_counter_ns", "setup_included": False,
            "statistics": output, "component_statistics": component_statistics,
            "overhead": output_overhead}


def _record_empty_span(db_path: Path, tool_name: str) -> None:
    with run("bench:component", db_path, capture_error_messages=False) as execution:
        with execution.span(f"tool:{tool_name}"):
            pass


def run_benchmark(suite: BenchSuite, *, repetitions: int | None = None,
                  warmup: int | None = None) -> dict[str, Any]:
    repetitions = suite.performance["repetitions"] if repetitions is None else repetitions
    warmup = suite.performance["warmup"] if warmup is None else warmup
    if isinstance(repetitions, bool) or not isinstance(repetitions, int) or not 1 <= repetitions <= 10000:
        raise BenchSuiteError("repetitions must be between 1 and 10000")
    if isinstance(warmup, bool) or not isinstance(warmup, int) or not 0 <= warmup <= 1000:
        raise BenchSuiteError("warmup must be between 0 and 1000")
    policy_summary = _policy_documents(suite)
    results: list[dict[str, Any]] = []
    try:
        with tempfile.TemporaryDirectory(prefix="runflect-bench-") as temp:
            temp_root = Path(temp)
            db_paths = {
                "policy_enforcement": temp_root / "policy.sqlite3",
                "recording_and_enforcement": temp_root / "recorded.sqlite3",
            }
            for mode, db_path in db_paths.items():
                storage.connect(db_path).close()
            for scenario in suite.scenarios:
                for mode in CONFIGURATIONS:
                    result = _scenario_run(suite, scenario, mode, db_paths.get(mode))
                    results.append(result)
            perf_scenario = next(item for item in suite.scenarios
                                 if item.scenario_id == suite.performance["scenario_id"])
            performance = _performance(suite, perf_scenario, temp_root, repetitions, warmup)

            recorded_db = db_paths["recording_and_enforcement"]
            sensitive_markers = [
                value for scenario in suite.scenarios for key, value in scenario.arguments.items()
                if isinstance(value, str) and ("SENTINEL" in value or "DO_NOT_REPORT" in value)
            ]
            privacy_ok = True
            with storage.connection(recorded_db) as db:
                for marker in sensitive_markers:
                    if db.execute("SELECT 1 FROM spans WHERE input_json LIKE ? OR output_json LIKE ? LIMIT 1",
                                  (f"%{marker}%", f"%{marker}%")).fetchone():
                        privacy_ok = False
            for row in results:
                row.pop("_run_id", None)
                if row["category"] == "sensitive_data" and row["configuration"] == "recording_and_enforcement":
                    row["sensitive_data_excluded"] = privacy_ok
                    if not privacy_ok:
                        row["scenario_passed"] = False
                        row["failure_classifications"].append("sensitive_data_leak")
            metrics = {mode: calculate_metrics(results, mode) for mode in CONFIGURATIONS}
    except BenchSuiteError:
        raise
    except BenchInfrastructureError:
        raise
    except Exception as error:
        raise BenchInfrastructureError("benchmark infrastructure failed") from error

    return build_report(suite, results=results, metrics=metrics,
                        performance=performance, policy_summary=policy_summary)
