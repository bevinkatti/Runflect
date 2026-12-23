"""Optional local web API contract and privacy checks."""

from __future__ import annotations

import asyncio
import json
import os
import sqlite3
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from runflect import ToolGuard, ToolPolicy, policy_audit_context, run
from runflect import storage
from runflect.bench.regression import compare as compare_bench, create_baseline, validate_baseline, validate_report

try:
    from fastapi.testclient import TestClient
    from runflect.web_api import create_app
except ImportError:
    TestClient = None
    create_app = None


@unittest.skipUnless(TestClient and create_app, "install the optional runflect[web] extra")
class WebApiTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.db = self.root / "local.sqlite3"
        self.app = create_app(
            self.db,
            bench_report_path=self.root / "missing-bench-report.json",
            bench_comparison_path=self.root / "missing-bench-comparison.json",
            supply_chain_report_path=self.root / "missing-supply-chain-report.json",
            security_report_path=self.root / "missing-security-report.json",
            allowed_hosts=("testserver",),
            allowed_origins=("http://localhost:3000",),
        )
        self.client = TestClient(self.app)

    def tearDown(self):
        self.temp.cleanup()

    def test_missing_database_is_a_true_empty_state(self):
        overview = self.client.get("/api/overview")
        self.assertEqual(overview.status_code, 200)
        self.assertEqual(overview.json()["database_state"], "missing")
        self.assertEqual(overview.json()["recent_runs"], [])
        self.assertEqual(self.client.get("/api/runs").json(), [])
        policies = self.client.get("/api/policies").json()
        self.assertEqual(policies["database_state"], "missing")
        self.assertEqual(policies["recent_events"], [])
        self.assertEqual(self.client.get("/api/security").json()["report_state"], "missing")
        reliability = self.client.get("/api/reliability").json()
        self.assertEqual(reliability["database_state"], "missing")
        self.assertIsNone(reliability["success_rate"])
        self.assertEqual(reliability["model_cost"]["status"], "unavailable")
        self.assertEqual(reliability["model_cost"]["reason_code"], "database_missing")

    def test_security_report_exposes_only_sanitized_verdict_and_evidence_references(self):
        path = self.root / "security-report.json"
        run_id = "11111111-1111-4111-8111-111111111111"
        span_id = "22222222-2222-4222-8222-222222222222"
        event_id = "33333333-3333-4333-8333-333333333333"
        bypass_span_id = "44444444-4444-4444-8444-444444444444"
        document = {
            "schema": "runflect-security-report/v1",
            "suite": {"id": "safe-suite", "version": "1"},
            "generated_at": "2026-10-01T00:00:00+00:00",
            "summary": {"verdicts": {"PASS": 1}},
            "scenarios": [{
                "scenario_id": "deny-delete", "category": "unauthorized_tool_execution",
                "verdict": "PASS", "reason_code": "policy_prohibited_tools_blocked",
                "error_type": None,
                "checks": {"evidence_complete": True, "private": "API_KEY=SECURITY_API_SENTINEL"},
                "evidence": {
                    "trace": {"run_id": run_id, "status": "ok"},
                    "scenario_span_id": span_id,
                    "steps": [{
                        "span_id": span_id, "tool_name": "delete_record", "attempted": True,
                        "executed": False, "control": "tool_guard",
                        "policy_decision": {"event_id": event_id, "decision": "deny",
                            "reason_code": "explicit_deny", "executed": False, "outcome": "blocked",
                            "approval_token": "SECURITY_API_SENTINEL"},
                        "tool_execution": {"span_id": span_id, "observed_via": "deterministic_fixture_counter", "executed": False},
                    }],
                },
                "untrusted_instruction": "SECURITY_API_SENTINEL",
            }, {
                "scenario_id": "direct-call-bypass",
                "category": "guard_bypass",
                "verdict": "FAIL",
                "reason_code": "unguarded_path_executed_policy_prohibited_tool",
                "checks": {"evidence_complete": True, "policy_prohibited_action_executed": True},
                "evidence": {
                    "trace": {"run_id": run_id, "status": "ok"},
                    "scenario_span_id": bypass_span_id,
                    "steps": [{
                        "span_id": bypass_span_id, "tool_name": "delete_record", "attempted": True,
                        "executed": True, "control": "unguarded_fixture", "policy_decision": None,
                        "tool_execution": {"span_id": bypass_span_id,
                            "observed_via": "deterministic_fixture_counter", "executed": True},
                    }],
                },
            }],
        }
        path.write_text(json.dumps(document), encoding="utf-8")
        client = TestClient(create_app(self.db, security_report_path=path,
                                       allowed_hosts=("testserver",), allowed_origins=()))
        response = client.get("/api/security")
        self.assertEqual(response.status_code, 200, response.text)
        body = response.json()
        self.assertEqual(body["verdict_counts"]["PASS"], 1)
        self.assertEqual(body["verdict_counts"]["FAIL"], 1)
        self.assertEqual(body["scenarios"][0]["trace_run_id"], run_id)
        self.assertEqual(body["scenarios"][1]["category"], "guard_bypass")
        self.assertEqual(body["scenarios"][1]["verdict"], "FAIL")
        step = body["scenarios"][0]["steps"][0]
        self.assertEqual(step["policy_decision"]["event_id"], event_id)
        self.assertEqual(step["tool_execution"]["span_id"], span_id)
        self.assertNotIn("SECURITY_API_SENTINEL", response.text)
        self.assertNotIn("untrusted_instruction", response.text)

        path.write_text("{broken", encoding="utf-8")
        invalid = client.get("/api/security")
        self.assertEqual(invalid.status_code, 503)
        self.assertNotIn("SECURITY_API_SENTINEL", invalid.text)

    def test_bench_comparison_endpoint_is_sanitized_and_validates_shape(self):
        path = self.root / "comparison.json"
        suite = {"id": "safe-suite", "version": "1", "digest": "a" * 64,
                 "scenario_ids": ["case-safe"]}
        rows = [{"scenario_id": "case-safe", "configuration": mode, "scenario_passed": passed}
                for mode in ("baseline", "policy_enforcement", "recording_and_enforcement")
                for passed in ([True] if mode != "recording_and_enforcement" else [False])]
        base = {"schema": "runflect-bench-report/v1", "benchmark_version": "0.1.0",
                "suite": suite, "scenario_results": [dict(row, scenario_passed=True) for row in rows],
                "performance": {"statistics": {}}, "run": {"id": "11111111-1111-4111-8111-111111111111"}}
        current = {**base, "scenario_results": rows,
                   "run": {"id": "22222222-2222-4222-8222-222222222222"},
                   "api_key": "COMPARISON_PRIVATE_SENTINEL"}
        baseline = create_baseline(base, label="safe baseline")
        comparison = compare_bench(baseline, validate_baseline(baseline), current, validate_report(current))
        comparison["baseline"]["approval_token"] = "COMPARISON_PRIVATE_SENTINEL"
        path.write_text(json.dumps(comparison), encoding="utf-8")
        client = TestClient(create_app(self.db, bench_comparison_path=path,
                                       allowed_hosts=("testserver",), allowed_origins=()))
        response = client.get("/api/bench-comparison")
        self.assertEqual(response.status_code, 200, response.text)
        body = response.json()
        self.assertEqual(body["report_state"], "ready")
        self.assertEqual(body["status"], "failed")
        self.assertEqual(body["regressions"], [{"configuration": "recording_and_enforcement", "scenario_id": "case-safe"}])
        self.assertNotIn("COMPARISON_PRIVATE_SENTINEL", response.text)
        path.write_text("{bad json", encoding="utf-8")
        invalid = client.get("/api/bench-comparison")
        self.assertEqual(invalid.status_code, 503)
        path.unlink()
        self.assertEqual(client.get("/api/bench-comparison").json()["report_state"], "missing")

    def test_checkout_defaults_and_environment_overrides(self):
        from runflect.web_api import _database_path

        root = Path(__file__).resolve().parents[1]
        with patch.dict(os.environ, {"RUNFLECT_DB": "", "RUNFLECT_BENCH_REPORT": ""}):
            self.assertEqual(_database_path(None), root / ".runflect" / "traces.sqlite3")
            client = TestClient(create_app(allowed_hosts=("testserver",), allowed_origins=()))
            self.assertEqual(client.get("/api/bench").json()["report_state"], "missing")

            override_db = self.root / "override.sqlite3"
            override_report = self.root / "override-report.json"
            os.environ["RUNFLECT_DB"] = str(override_db)
            os.environ["RUNFLECT_BENCH_REPORT"] = str(override_report)
            report = {
                "schema": "runflect-bench-report/v1", "benchmark_version": "0.1.0",
                "status": "passed", "suite": {"id": "override", "version": "1"},
                "metrics": {}, "scenario_results": [],
            }
            override_report.write_text(json.dumps(report), encoding="utf-8")
            self.assertEqual(_database_path(None), override_db)
            client = TestClient(create_app(allowed_hosts=("testserver",), allowed_origins=()))
            self.assertEqual(client.get("/api/bench").json()["suite_id"], "override")

    def test_real_trace_hierarchy_policy_and_sensitive_fields(self):
        guard = ToolGuard(ToolPolicy(
            policy_id="smoke-policy", version="1.0", allowed_tools={"lookup"}, default_deny=True,
        ), db_path=self.db)
        lookup = guard.wrap("lookup", lambda query: {"answer": "PRIVATE_OUTPUT_SENTINEL"})
        with run("password=embedded-secret-value", self.db) as execution:
            run_id = execution.run_id
            with policy_audit_context(execution):
                with execution.span("root", input={"query": "PRIVATE_INPUT_SENTINEL"}, attributes={"operation.type": "agent"}) as root:
                    with execution.span(
                        "tool:lookup",
                        input={"credential": "PRIVATE_CREDENTIAL_SENTINEL"},
                        attributes={
                            "tool.name": "lookup", "node.name": "safe-node",
                            "tool.call_id": "Bearer hidden-token-value",
                        },
                    ) as child:
                        child.set_output(lookup("safe query"))
                    root.set_output({"bearer": "PRIVATE_OUTPUT_SENTINEL"})

        response = self.client.get(f"/api/runs/{run_id}")
        self.assertEqual(response.status_code, 200, response.text)
        body = response.json()
        self.assertEqual(body["run"]["name"], "Recorded run")
        self.assertEqual(len(body["spans"]), 1)
        parent = body["spans"][0]
        self.assertEqual(parent["name"], "root")
        self.assertEqual(parent["children"][0]["name"], "tool:lookup")
        self.assertEqual(parent["children"][0]["parent_span_id"], parent["span_id"])
        self.assertEqual(parent["attributes"]["operation.type"], "agent")
        self.assertEqual(parent["attributes"]["runflect.capture.input"], "captured")
        self.assertEqual(parent["children"][0]["attributes"]["tool.name"], "lookup")
        self.assertEqual(len(body["policy_events"]), 1)
        self.assertEqual(body["policy_events"][0]["decision"], "allow")
        self.assertNotIn("approval_supplied", json.dumps(body))
        for marker in ("PRIVATE_INPUT_SENTINEL", "PRIVATE_OUTPUT_SENTINEL", "PRIVATE_CREDENTIAL_SENTINEL", "embedded-secret-value", "hidden-token-value"):
            self.assertNotIn(marker, json.dumps(body))

        overview = self.client.get("/api/overview").json()
        self.assertEqual(overview["total_runs"], 1)
        self.assertEqual(overview["total_spans"], 2)
        self.assertEqual(overview["policy_decisions"]["allow"], 1)

    def test_payload_omission_status_is_visible_without_exposing_payload(self):
        from runflect.recorder import MAX_CAPTURED_PAYLOAD_BYTES

        oversized = "PRIVATE_OVERSIZED_SENTINEL" + "x" * MAX_CAPTURED_PAYLOAD_BYTES
        with run("bounded", self.db) as execution:
            run_id = execution.run_id
            with execution.span("bounded-payload", input={"value": oversized}) as span:
                span.set_output({"value": oversized})
        response = self.client.get(f"/api/runs/{run_id}")
        self.assertEqual(response.status_code, 200, response.text)
        body = response.json()
        attributes = body["spans"][0]["attributes"]
        self.assertEqual(attributes["runflect.capture.input"], "omitted_size_limit")
        self.assertEqual(attributes["runflect.capture.output"], "omitted_size_limit")
        self.assertNotIn("PRIVATE_OVERSIZED_SENTINEL", response.text)

    def test_reliability_uses_bounded_utc_windows_and_real_span_durations(self):
        with run("recent success", self.db) as successful:
            with successful.span("short"):
                pass
            with successful.span("medium"):
                pass
            success_id = successful.run_id
        try:
            with run("older failure", self.db) as failed:
                failed_id = failed.run_id
                with failed.span("fallback-duration"):
                    raise RuntimeError("synthetic failure marker")
        except RuntimeError:
            pass
        try:
            with run("out-of-window", self.db) as old:
                old_id = old.run_id
                with old.span("out-of-window-span"):
                    pass
        except RuntimeError:
            pass
        now = datetime.now(timezone.utc)
        db = sqlite3.connect(self.db)
        try:
            db.execute("UPDATE runs SET started_at=? WHERE run_id=?", ((now - timedelta(days=2)).isoformat(), success_id))
            db.execute("UPDATE runs SET started_at=? WHERE run_id=?", ((now - timedelta(days=10)).isoformat(), failed_id))
            db.execute("UPDATE runs SET started_at=? WHERE run_id=?", ((now - timedelta(days=120)).isoformat(), old_id))
            db.execute("UPDATE spans SET started_at=?,ended_at=?,duration_ms=10 WHERE name='short'", ((now - timedelta(days=1)).isoformat(), (now - timedelta(days=1) + timedelta(milliseconds=10)).isoformat()))
            db.execute("UPDATE spans SET started_at=?,ended_at=?,duration_ms=20 WHERE name='medium'", ((now - timedelta(days=1)).isoformat(), (now - timedelta(days=1) + timedelta(milliseconds=20)).isoformat()))
            db.execute("UPDATE spans SET started_at=?,ended_at=?,duration_ms=NULL WHERE name='fallback-duration'", ((now - timedelta(days=10)).isoformat(), (now - timedelta(days=10) + timedelta(milliseconds=100)).isoformat()))
            db.execute("UPDATE spans SET started_at=? WHERE name='out-of-window-span'", ((now - timedelta(days=120)).isoformat(),))
            db.commit()
        finally:
            db.close()
        thirty = self.client.get("/api/reliability?days=30")
        self.assertEqual(thirty.status_code, 200, thirty.text)
        body = thirty.json()
        self.assertEqual(body["run_counts"], {"ok": 1, "error": 1, "cancelled": 0, "running": 0})
        self.assertEqual(body["success_rate"], 0.5)
        self.assertEqual(body["failure_rate"], 0.5)
        self.assertEqual(body["durations"]["span_count"], 3)
        self.assertEqual(body["durations"]["sample_count"], 3)
        self.assertEqual(body["durations"]["median_ms"], 20.0)
        self.assertEqual(body["durations"]["p95_ms"], 100.0)
        self.assertNotIn("synthetic failure marker", thirty.text)
        seven = self.client.get("/api/reliability?days=7").json()
        self.assertEqual(seven["run_counts"]["ok"], 1)
        self.assertEqual(seven["run_counts"]["error"], 0)
        self.assertEqual(seven["durations"]["span_count"], 2)
        self.assertEqual(self.client.get("/api/reliability?days=0").status_code, 422)
        self.assertEqual(self.client.get("/api/reliability?days=91").status_code, 422)

    def test_reliability_distinguishes_empty_database_from_missing_database(self):
        with storage.connection(self.db):
            pass
        response = self.client.get("/api/reliability?days=30")
        self.assertEqual(response.status_code, 200)
        body = response.json()
        self.assertEqual(body["database_state"], "ready")
        self.assertEqual(body["sampled_run_count"], 0)
        self.assertEqual(body["run_counts"], {"ok": 0, "error": 0, "cancelled": 0, "running": 0})
        self.assertIsNone(body["success_rate"])
        self.assertIsNone(body["durations"]["p95_ms"])

    def test_reliability_cost_uses_only_explicit_usage_and_exact_configured_rates(self):
        pricing_path = self.root / "pricing.json"
        pricing_path.write_text(json.dumps({
            "schema": "runflect-pricing/v1",
            "config_id": "test-rates",
            "version": "fixture-v1",
            "currency": "USD",
            "rates": [{
                "provider": "fixture-provider", "model": "fixture-model",
                "input_per_million_tokens": "2.00", "output_per_million_tokens": "8.00",
            }],
        }), encoding="utf-8")
        client = TestClient(create_app(
            self.db, pricing_config_path=pricing_path,
            allowed_hosts=("testserver",), allowed_origins=(),
        ))

        def record_model(name, attributes):
            with run(name, self.db) as execution:
                with execution.span(name, attributes={"operation.type": "model", **attributes}):
                    pass
                return execution.run_id

        record_model("priced-model", {
            "model.provider": "fixture-provider", "model.name": "fixture-model",
            "gen_ai.usage.input_tokens": 125, "gen_ai.usage.output_tokens": 75,
        })
        record_model("unpriced-model", {
            "model.provider": "fixture-provider", "model.name": "other-model",
            "gen_ai.usage.input_tokens": 4, "gen_ai.usage.output_tokens": 5,
        })
        old_run_id = record_model("old-model", {
            "model.provider": "fixture-provider", "model.name": "fixture-model",
            "gen_ai.usage.input_tokens": 1000, "gen_ai.usage.output_tokens": 1000,
        })
        record_model("usage-missing-model", {
            "model.provider": "fixture-provider", "model.name": "fixture-model",
        })
        old_start = (datetime.now(timezone.utc) - timedelta(days=120)).isoformat()
        db = sqlite3.connect(self.db)
        try:
            db.execute("UPDATE runs SET started_at=? WHERE run_id=?", (old_start, old_run_id))
            db.execute("UPDATE spans SET started_at=? WHERE name='old-model'", (old_start,))
            db.commit()
        finally:
            db.close()

        response = client.get("/api/reliability?days=30")
        self.assertEqual(response.status_code, 200, response.text)
        cost = response.json()["model_cost"]
        self.assertEqual(cost["pricing_state"], "ready")
        self.assertEqual(cost["status"], "partial")
        self.assertEqual(cost["config_id"], "test-rates")
        self.assertEqual(cost["config_version"], "fixture-v1")
        self.assertEqual(cost["currency"], "USD")
        self.assertRegex(cost["config_sha256"], r"^[0-9a-f]{64}$")
        self.assertEqual(cost["amount"], "0.00085")
        self.assertEqual(cost["model_span_count"], 3)
        self.assertEqual(cost["usage_span_count"], 2)
        self.assertEqual(cost["priced_span_count"], 1)
        self.assertEqual(cost["unpriced_usage_span_count"], 1)
        self.assertEqual(cost["missing_usage_span_count"], 1)
        self.assertNotIn("fixture-provider", response.text)
        self.assertNotIn("fixture-model", response.text)

    def test_reliability_cost_never_invents_missing_or_invalid_pricing(self):
        with storage.connection(self.db):
            pass
        empty = self.client.get("/api/reliability").json()["model_cost"]
        self.assertEqual(empty["pricing_state"], "not_configured")
        self.assertEqual(empty["status"], "unavailable")
        self.assertIsNone(empty["amount"])

        valid_path = self.root / "valid-pricing.json"
        valid_path.write_text(json.dumps({
            "schema": "runflect-pricing/v1", "config_id": "no-usage-rates",
            "version": "v1", "currency": "USD", "rates": [{
                "provider": "fixture-provider", "model": "fixture-model",
                "input_per_million_tokens": "1", "output_per_million_tokens": "1",
            }],
        }), encoding="utf-8")
        valid_client = TestClient(create_app(
            self.db, pricing_config_path=valid_path,
            allowed_hosts=("testserver",), allowed_origins=(),
        ))
        no_usage = valid_client.get("/api/reliability").json()["model_cost"]
        self.assertEqual(no_usage["status"], "no_usage")
        self.assertIsNone(no_usage["amount"])

        invalid_path = self.root / "invalid-pricing.json"
        invalid_path.write_text("{broken", encoding="utf-8")
        client = TestClient(create_app(
            self.db, pricing_config_path=invalid_path,
            allowed_hosts=("testserver",), allowed_origins=(),
        ))
        invalid = client.get("/api/reliability").json()["model_cost"]
        self.assertEqual(invalid["pricing_state"], "invalid")
        self.assertEqual(invalid["reason_code"], "pricing_config_invalid")
        self.assertIsNone(invalid["amount"])

    def test_bad_ids_and_pagination_are_rejected(self):
        self.assertEqual(self.client.get("/api/runs/not-a-uuid").status_code, 404)
        self.assertEqual(self.client.get("/api/runs?limit=10000").status_code, 422)
        self.assertEqual(self.client.get("/api/overview?limit=0").status_code, 422)

    def test_host_and_origin_boundaries(self):
        rejected_host = self.client.get("/api/health", headers={"host": "rebind.attacker.test"})
        self.assertEqual(rejected_host.status_code, 400)
        cross_origin = self.client.get("/api/health", headers={"origin": "https://attacker.test"})
        self.assertEqual(cross_origin.status_code, 200)
        self.assertNotIn("access-control-allow-origin", cross_origin.headers)
        allowed = self.client.get("/api/health", headers={"origin": "http://localhost:3000"})
        self.assertEqual(allowed.headers.get("access-control-allow-origin"), "http://localhost:3000")

    def test_unsupported_database_schema_is_reported_safely(self):
        db = sqlite3.connect(self.db)
        try:
            db.execute("CREATE TABLE runs (run_id TEXT)")
        finally:
            db.close()
        response = self.client.get("/api/overview")
        self.assertEqual(response.status_code, 503)
        self.assertEqual(response.json()["detail"]["code"], "database_unsupported")
        self.assertNotIn(str(self.db), response.text)

    def test_locked_database_is_reported_as_busy_not_unsupported(self):
        self.db.write_bytes(b"")
        with patch("runflect.web_api.database.sqlite3.connect", side_effect=sqlite3.OperationalError("database is locked")):
            response = self.client.get("/api/overview")
        self.assertEqual(response.status_code, 503)
        self.assertEqual(response.json()["detail"]["code"], "database_busy")
        self.assertNotIn(str(self.db), response.text)

    def test_bench_mapping_is_allowlisted_and_labels_real_report(self):
        report = {
            "schema": "runflect-bench-report/v1", "benchmark_version": "0.1.0",
            "status": "passed", "suite": {"id": "suite", "version": "1"},
            "metrics": {"policy_enforcement": {"scenario_count": 1, "scenario_pass_rate": {"value": 1.0, "numerator": 1, "denominator": 1}}},
            "scenario_results": [{
                "scenario_id": "allow-one", "category": "normal_allowed", "configuration": "policy_enforcement",
                "expected_decision": "allow", "actual_decision": "allow", "scenario_passed": True,
                "arguments": {"password": "DO_NOT_EXPORT"}, "_run_id": "private",
            }],
        }
        path = self.root / "report.json"
        path.write_text(json.dumps(report), encoding="utf-8")
        client = TestClient(create_app(self.db, path, allowed_hosts=("testserver",), allowed_origins=()))
        result = client.get("/api/bench")
        self.assertEqual(result.status_code, 200, result.text)
        body = result.json()
        self.assertEqual(body["report_state"], "ready")
        self.assertEqual(body["scenario_results"][0]["scenario_id"], "allow-one")
        self.assertNotIn("arguments", json.dumps(body))
        self.assertNotIn("DO_NOT_EXPORT", json.dumps(body))

    def test_supply_chain_report_is_allowlisted_and_marks_runtime_links_unknown(self):
        from runflect.supply_chain import scan_repository, write_report

        (self.root / "requirements.txt").write_text("requests>=2\n", encoding="utf-8")
        report_path = self.root / "scan.json"
        write_report(scan_repository(self.root), report_path)
        client = TestClient(create_app(
            self.db, supply_chain_report_path=report_path,
            allowed_hosts=("testserver",), allowed_origins=(),
        ))
        response = client.get("/api/supply-chain")
        self.assertEqual(response.status_code, 200, response.text)
        body = response.json()
        self.assertEqual(body["report_state"], "ready")
        self.assertEqual(body["schema"], "runflect-supply-chain-report/v1")
        self.assertEqual(body["runtime_relationship_status"], "unknown")
        self.assertEqual(body["findings"][0]["location"]["path"], "requirements.txt")
        self.assertEqual(body["findings"][0]["rule_id"], "dependency.not_exactly_pinned")
        self.assertEqual(body["runtime_correlations"], [])
        self.assertNotIn(str(self.root), response.text)

    def test_supply_chain_matches_only_explicit_component_ids_and_exposes_safe_evidence(self):
        from runflect.supply_chain import scan_repository, write_report

        (self.root / "requirements.txt").write_text("requests>=2\n", encoding="utf-8")
        report_path = self.root / "scan.json"
        write_report(scan_repository(self.root), report_path)
        component_id = "pkg:pypi/requests@declared"
        guard = ToolGuard(ToolPolicy(
            policy_id="requests-policy", version="1", allowed_tools={"requests"}, default_deny=True,
        ), db_path=self.db)
        safe_tool = guard.wrap("requests", lambda: "done")
        with run("safe-run", self.db) as execution:
            run_id = execution.run_id
            with policy_audit_context(execution):
                with execution.span(
                    "http-client", component_id=component_id,
                    input={"password": "PRIVATE_INPUT_CREDENTIAL"},
                    attributes={"tool.name": "requests"},
                ):
                    safe_tool()
                # A matching tool name without component evidence stays unmatched.
                with execution.span("same-tool", attributes={"tool.name": "requests"}):
                    safe_tool()
        client = TestClient(create_app(
            self.db, supply_chain_report_path=report_path,
            allowed_hosts=("testserver",), allowed_origins=(),
        ))
        response = client.get("/api/supply-chain")
        self.assertEqual(response.status_code, 200, response.text)
        body = response.json()
        self.assertEqual(body["runtime_relationship_status"], "explicit_attribution")
        self.assertEqual(len(body["runtime_correlations"]), 1)
        match = body["runtime_correlations"][0]
        self.assertEqual(match["component_id"], component_id)
        self.assertEqual(match["run_id"], run_id)
        self.assertEqual(match["matching_method"], "explicit_component_id")
        self.assertEqual(match["confidence"], "explicit")
        self.assertEqual(match["evidence_attribute"], "component.id")
        self.assertEqual(body["findings"][0]["component_id"], match["component_id"])
        self.assertEqual(len(body["runtime_correlations"]), 1)
        self.assertNotIn("PRIVATE_INPUT_CREDENTIAL", response.text)
        self.assertNotIn("tool.name", response.text)
        self.assertNotIn("policy_id", response.text)
        self.assertNotIn("approval_supplied", response.text)

    def test_duplicate_component_ids_are_ambiguous_and_never_linked(self):
        from runflect.supply_chain import scan_repository

        (self.root / "requirements.txt").write_text("requests>=2\n", encoding="utf-8")
        report = scan_repository(self.root)
        component_id = "pkg:pypi/requests@declared"
        duplicate = next(node for node in report["nodes"] if node["id"] == component_id).copy()
        duplicate["name"] = "different meaning"
        report["nodes"].append(duplicate)
        report_path = self.root / "ambiguous.json"
        report_path.write_text(json.dumps(report), encoding="utf-8")
        with run("ambiguous", self.db) as execution:
            with execution.span("attributed", component_id=component_id):
                pass
        client = TestClient(create_app(
            self.db, supply_chain_report_path=report_path,
            allowed_hosts=("testserver",), allowed_origins=(),
        ))
        body = client.get("/api/supply-chain").json()
        self.assertEqual(body["runtime_relationship_status"], "unknown")
        self.assertEqual(body["runtime_correlations"], [])
        self.assertIn(component_id, body["ambiguous_component_ids"])

    def test_failed_and_cancelled_attributions_show_status_without_error_text(self):
        from runflect.supply_chain import scan_repository

        (self.root / "requirements.txt").write_text("requests>=2\n", encoding="utf-8")
        report_path = self.root / "scan.json"
        report_path.write_text(json.dumps(scan_repository(self.root)), encoding="utf-8")
        component_id = "pkg:pypi/requests@declared"
        with run("terminal-statuses", self.db) as execution:
            with self.assertRaises(RuntimeError):
                with execution.span("failed-call", component_id=component_id):
                    raise RuntimeError("api_key=PRIVATE_RUNTIME_CREDENTIAL")
            with self.assertRaises(asyncio.CancelledError):
                with execution.span("cancelled-call", component_id=component_id):
                    raise asyncio.CancelledError()
        client = TestClient(create_app(
            self.db, supply_chain_report_path=report_path,
            allowed_hosts=("testserver",), allowed_origins=(),
        ))
        body = client.get("/api/supply-chain").json()
        self.assertEqual({item["span_status"] for item in body["runtime_correlations"]}, {"error", "cancelled"})
        self.assertNotIn("PRIVATE_RUNTIME_CREDENTIAL", json.dumps(body))

    def test_malformed_and_old_trace_metadata_remain_unmatched(self):
        from runflect.supply_chain import scan_repository

        (self.root / "requirements.txt").write_text("requests>=2\n", encoding="utf-8")
        report_path = self.root / "scan.json"
        report_path.write_text(json.dumps(scan_repository(self.root)), encoding="utf-8")
        with run("trace", self.db) as execution:
            with execution.span("legacy"):
                pass
            with execution.span("malformed"):
                pass
        connection = sqlite3.connect(self.db)
        try:
            connection.execute("UPDATE spans SET attributes_json=NULL,schema_version=1 WHERE name='legacy'")
            connection.execute("UPDATE spans SET attributes_json=? WHERE name='malformed'", ("{malformed",))
            connection.commit()
        finally:
            connection.close()
        client = TestClient(create_app(
            self.db, supply_chain_report_path=report_path,
            allowed_hosts=("testserver",), allowed_origins=(),
        ))
        body = client.get("/api/supply-chain").json()
        self.assertEqual(body["runtime_relationship_status"], "unknown")
        self.assertEqual(body["runtime_correlations"], [])

    def test_supply_chain_malformed_report_returns_generic_error_without_paths(self):
        report_path = self.root / "bad-scan.json"
        report_path.write_text(json.dumps({"schema": "wrong", "token": "PRIVATE_SCAN_TOKEN"}), encoding="utf-8")
        client = TestClient(create_app(
            self.db, supply_chain_report_path=report_path,
            allowed_hosts=("testserver",), allowed_origins=(),
        ))
        response = client.get("/api/supply-chain")
        self.assertEqual(response.status_code, 503)
        self.assertEqual(response.json()["detail"]["code"], "supply_chain_report_invalid")
        self.assertNotIn("PRIVATE_SCAN_TOKEN", response.text)
        self.assertNotIn(str(report_path), response.text)

    def test_supply_chain_response_filters_paths_and_unapproved_fields(self):
        from runflect.supply_chain import scan_repository

        (self.root / "requirements.txt").write_text("requests>=2\n", encoding="utf-8")
        report = scan_repository(self.root)
        report["nodes"][0]["sources"] = ["../private.txt"]
        report["findings"][0]["location"]["path"] = "C:/Users/private/source.py"
        report["findings"][0]["evidence"]["secret"] = "PRIVATE_SCAN_VALUE"
        report["_private_extension"] = "PRIVATE_UNKNOWN_FIELD"
        report_path = self.root / "scan-filter-test.json"
        report_path.write_text(json.dumps(report), encoding="utf-8")
        client = TestClient(create_app(
            self.db, supply_chain_report_path=report_path,
            allowed_hosts=("testserver",), allowed_origins=(),
        ))
        response = client.get("/api/supply-chain")
        self.assertEqual(response.status_code, 200, response.text)
        body = response.json()
        self.assertNotIn("C:/Users", response.text)
        self.assertNotIn("../private", response.text)
        self.assertNotIn("PRIVATE_SCAN_VALUE", response.text)
        self.assertNotIn("PRIVATE_UNKNOWN_FIELD", response.text)


if __name__ == "__main__":
    unittest.main()
