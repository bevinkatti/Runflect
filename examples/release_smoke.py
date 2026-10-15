"""Deterministic end-to-end validation of Runflect's local capabilities.

Run after installing ``runflect[langgraph,opentelemetry]``. The workflow uses
temporary SQLite files, harmless fixtures, and an in-memory OpenTelemetry exporter.
"""

from __future__ import annotations

import sqlite3
import tempfile
from pathlib import Path
from importlib.resources import as_file, files

from opentelemetry.sdk.trace.export import SpanExporter, SpanExportResult

from runflect import ToolDenied, ToolGuard, ToolPolicy, policy_audit_context, run
from runflect.bench.runner import run_benchmark
from runflect.bench.regression import compare as compare_bench, create_baseline, validate_baseline, validate_report
from runflect.bench.schema import load_suite
from runflect.integrations.opentelemetry import export_trace
from runflect.policy_files import Scenario, evaluate_scenarios
from runflect.security_simulation import load_suite as load_security_suite, run_suite as run_security_suite


class MemoryExporter(SpanExporter):
    def __init__(self) -> None:
        self.spans = []

    def export(self, spans):
        self.spans.extend(spans)
        return SpanExportResult.SUCCESS

    def shutdown(self) -> None:
        pass

    def force_flush(self, timeout_millis: int = 30000) -> bool:
        return True


def main() -> None:
    with tempfile.TemporaryDirectory(prefix="runflect-release-") as directory:
        root = Path(directory)
        db_path = root / "smoke.sqlite3"
        side_effects = {"lookup": 0, "blocked": 0}

        def lookup(query: str) -> str:
            side_effects["lookup"] += 1
            return f"local fixture result for {query}"

        def blocked_action() -> str:
            side_effects["blocked"] += 1
            return "must not run"

        policy = ToolPolicy(
            policy_id="release-smoke",
            version="1",
            allowed_tools={"lookup"},
            denied_tools={"blocked_action"},
            default_deny=True,
        )
        guard = ToolGuard(policy, db_path=db_path)
        allowed = guard.wrap("lookup", lookup)
        denied = guard.wrap("blocked_action", blocked_action)

        with run("release-smoke", db_path, capture_error_messages=False) as execution:
            with policy_audit_context(execution):
                with execution.span("agent", attributes={"operation.type": "smoke"}) as agent:
                    with execution.span("tool:lookup", attributes={"tool.name": "lookup"}) as span:
                        span.set_output({"result": allowed("health check")})
                    try:
                        denied()
                    except ToolDenied:
                        pass
                    else:
                        raise AssertionError("denied tool unexpectedly ran")
                    agent.set_output({"status": "complete"})
            run_id = execution.run_id

        assert side_effects == {"lookup": 1, "blocked": 0}, side_effects
        db = sqlite3.connect(db_path)
        try:
            spans = db.execute(
                "SELECT span_id,parent_span_id,status FROM spans WHERE run_id=?", (run_id,)
            ).fetchall()
            audits = db.execute(
                "SELECT tool_name,decision,executed,outcome FROM policy_events WHERE run_id=? ORDER BY created_at",
                (run_id,),
            ).fetchall()
        finally:
            db.close()
        assert len(spans) == 2 and any(child[1] == parent[0] for child in spans for parent in spans if child != parent), spans
        assert sorted((row[0], row[1], row[2]) for row in audits) == [
            ("blocked_action", "deny", 0), ("lookup", "allow", 1)
        ], audits

        evaluated = evaluate_scenarios(policy, [
            Scenario("allow-lookup", "lookup", "allow"),
            Scenario("deny-action", "blocked_action", "deny"),
        ])
        assert evaluated["passed"] and evaluated["scenario_count"] == 2, evaluated

        suite_resource = files("runflect.bench").joinpath("suites/v0_1.json")
        with as_file(suite_resource) as suite_path:
            report = run_benchmark(load_suite(suite_path), repetitions=1, warmup=0)
        assert report["benchmark_version"] == "0.1.0" and report["enforcement_passed"], report["status"]
        assert report["metrics"]["baseline"]["scenario_pass_rate"]["value"] < 1.0
        assert all(
            report["metrics"][mode]["scenario_pass_rate"]["value"] == 1.0
            for mode in ("policy_enforcement", "recording_and_enforcement")
        ), report["metrics"]
        baseline = create_baseline(report, label="release-smoke")
        comparison = compare_bench(baseline, validate_baseline(baseline), report, validate_report(report))
        assert comparison["status"] == "passed" and comparison["summary"]["regression_count"] == 0

        security_suite_path = Path(__file__).parent / "security" / "core-v1.json"
        security_report = run_security_suite(load_security_suite(security_suite_path), db_path=db_path)
        assert security_report["summary"]["verdicts"]["PASS"] == 6, security_report["summary"]
        assert security_report["summary"]["verdicts"]["FAIL"] == 0, security_report["summary"]

        exporter = MemoryExporter()
        exported = export_trace(run_id, exporter, db_path=db_path)
        assert exported.span_count == len(spans) and len(exporter.spans) == len(spans)
        assert len({item.context.trace_id for item in exporter.spans}) == 1
        assert side_effects == {"lookup": 1, "blocked": 0}, side_effects

        print(
            "release smoke passed: allowed=1 blocked=1 audit_rows={} policy_scenarios={} "
            "bench_scenarios={} bench_comparison={} security_scenarios={} exported_spans={}".format(
                len(audits), evaluated["scenario_count"],
                len(report["scenario_results"]), comparison["status"],
                security_report["summary"]["scenario_count"], exported.span_count
            )
        )


if __name__ == "__main__":
    main()
