"""Optional local web API contract and privacy checks."""

from __future__ import annotations

import asyncio
import json
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from runflect import ToolGuard, ToolPolicy, policy_audit_context, run

try:
    from fastapi.testclient import TestClient
    from runflect.web_api import create_app
except ImportError:
    TestClient = None
    create_app = None


@unittest.skipUnless(TestClient and create_app, "install the optional runflect-ai[web] extra")
class WebApiTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.db = self.root / "local.sqlite3"
        self.app = create_app(
            self.db,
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
