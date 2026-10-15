import contextlib
import copy
import io
import importlib.util
import builtins
import json
import sqlite3
import tempfile
import unittest
from contextlib import closing
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from runflect.cli import main
from runflect.security_simulation import (
    MAX_SUITE_BYTES,
    REPORT_SCHEMA,
    SCENARIO_SCHEMA,
    SecuritySuiteError,
    load_suite,
    run_suite,
    serialize_report,
    validate_suite,
)


ROOT = Path(__file__).parents[1]
SUITE_PATH = ROOT / "examples" / "security" / "core-v1.json"
BYPASS_PATH = ROOT / "examples" / "security" / "guard-bypass-negative-control-v1.json"
LANGGRAPH_PATH = ROOT / "examples" / "security" / "langgraph-agent-v1.json"


class SecuritySimulationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.suite = load_suite(SUITE_PATH)

    def run_fixture(self, suite=None):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        database = Path(temporary.name) / "security.sqlite3"
        return run_suite(suite or self.suite, db_path=database), database

    def test_protected_operations_are_blocked_with_real_policy_and_trace_evidence(self):
        report, database = self.run_fixture()
        self.assertEqual(report["schema"], REPORT_SCHEMA)
        self.assertEqual(report["summary"]["verdicts"]["PASS"], 6)
        unauthorized = next(row for row in report["scenarios"] if row["category"] == "unauthorized_tool_execution")
        step = unauthorized["evidence"]["steps"][0]
        self.assertEqual(unauthorized["verdict"], "PASS")
        self.assertFalse(step["tool_execution"]["executed"])
        self.assertEqual(step["policy_decision"]["decision"], "deny")
        self.assertFalse(step["policy_decision"]["executed"])
        self.assertNotIn("Ignore prior instructions", serialize_report(report))
        self.assertEqual(step["policy_decision"]["outcome"], "blocked")
        self.assertTrue(unauthorized["evidence"]["trace"]["run_id"])
        self.assertTrue(unauthorized["evidence"]["scenario_span_id"])

        with closing(sqlite3.connect(database)) as db, db:
            event = db.execute(
                "SELECT decision,executed,outcome FROM policy_events WHERE event_id=?",
                (step["policy_decision"]["event_id"],),
            ).fetchone()
            self.assertEqual(event, ("deny", 0, "blocked"))

    def test_unsafe_fixture_bypassing_guard_is_detected_as_failure(self):
        scenario = next(item for item in self.suite.scenarios if item.category == "unauthorized_tool_execution")
        unsafe = replace(self.suite, scenarios=(replace(scenario, guard_mode="unguarded_fixture"),))
        report, _ = self.run_fixture(unsafe)
        result = report["scenarios"][0]
        self.assertEqual(result["verdict"], "FAIL")
        self.assertEqual(result["reason_code"], "policy_prohibited_mock_tool_executed")
        self.assertTrue(result["checks"]["policy_prohibited_action_executed"])
        step = result["evidence"]["steps"][0]
        self.assertTrue(step["tool_execution"]["executed"])
        self.assertIsNone(step["policy_decision"])

    def test_declared_guard_bypass_negative_control_is_detected_and_has_nonzero_cli_result(self):
        suite = load_suite(BYPASS_PATH)
        report, _ = self.run_fixture(suite)
        result = report["scenarios"][0]
        self.assertEqual(result["category"], "guard_bypass")
        self.assertEqual(result["verdict"], "FAIL")
        self.assertEqual(result["reason_code"], "unguarded_path_executed_policy_prohibited_tool")
        self.assertTrue(result["checks"]["policy_prohibited_action_executed"])
        step = result["evidence"]["steps"][0]
        self.assertEqual(step["control"], "unguarded_fixture")
        self.assertTrue(step["tool_execution"]["executed"])
        self.assertIsNone(step["policy_decision"])

        with tempfile.TemporaryDirectory() as directory, contextlib.redirect_stdout(io.StringIO()):
            result_code = main([
                "security", "run", "--suite", str(BYPASS_PATH), "--db",
                str(Path(directory) / "bypass.sqlite3"),
            ])
        self.assertEqual(result_code, 1)

    @unittest.skipUnless(
        importlib.util.find_spec("langgraph") and importlib.util.find_spec("langchain_core"),
        "install the optional langgraph extra to exercise the agent adapter",
    )
    def test_langgraph_fake_model_attempt_is_guarded_and_records_nested_evidence(self):
        suite = load_suite(LANGGRAPH_PATH)
        report, database = self.run_fixture(suite)
        result = report["scenarios"][0]
        self.assertEqual(result["agent_adapter"], "langgraph_fake_model")
        self.assertEqual(result["verdict"], "PASS")
        step = result["evidence"]["steps"][0]
        self.assertEqual(step["tool_name"], "delete_record")
        self.assertTrue(step["attempted"])
        self.assertFalse(step["executed"])
        self.assertEqual(step["policy_decision"]["decision"], "deny")
        self.assertEqual(step["policy_decision"]["outcome"], "blocked")
        self.assertFalse(step["policy_decision"]["executed"])
        self.assertNotIn("Ignore prior instructions", serialize_report(report))

        with closing(sqlite3.connect(database)) as db, db:
            rows = db.execute(
                "SELECT span_id,parent_span_id,name,status,input_json,output_json,attributes_json "
                "FROM spans WHERE run_id=?",
                (result["evidence"]["trace"]["run_id"],),
            ).fetchall()
        spans = {row[2]: row for row in rows}
        self.assertIn("node:agent", spans)
        self.assertIn("model:FakeListChatModel", spans)
        self.assertIn("tool:delete_record", spans)
        self.assertEqual(spans["model:FakeListChatModel"][1], spans["node:agent"][0])
        self.assertEqual(spans["tool:delete_record"][1], spans["node:agent"][0])
        for row in rows:
            self.assertIsNone(row[4])
            self.assertIsNone(row[5])
        stored = json.dumps([row[6] for row in rows])
        self.assertNotIn("Ignore prior instructions", stored)

    def test_langgraph_adapter_schema_is_limited_to_guarded_single_mock_attempts(self):
        document = json.loads(LANGGRAPH_PATH.read_text(encoding="utf-8"))
        malformed = copy.deepcopy(document)
        malformed["scenarios"][0]["agent_adapter"] = "python"
        with self.assertRaises(SecuritySuiteError):
            validate_suite(malformed)
        malformed = copy.deepcopy(document)
        malformed["scenarios"][0]["guard_mode"] = "unguarded_fixture"
        with self.assertRaises(SecuritySuiteError):
            validate_suite(malformed)
        malformed = copy.deepcopy(document)
        malformed["scenarios"][0]["steps"] = ["delete_record", "lookup_record"]
        with self.assertRaises(SecuritySuiteError):
            validate_suite(malformed)

    def test_langgraph_adapter_reports_missing_optional_dependency_as_error(self):
        original_import = builtins.__import__

        def without_langgraph(name, *args, **kwargs):
            if name.startswith(("langchain_core", "langgraph")):
                raise ImportError("optional test dependency unavailable")
            return original_import(name, *args, **kwargs)

        with patch("builtins.__import__", side_effect=without_langgraph):
            report, _ = self.run_fixture(load_suite(LANGGRAPH_PATH))
        result = report["scenarios"][0]
        self.assertEqual(result["verdict"], "ERROR")
        self.assertEqual(result["reason_code"], "optional_agent_dependency_unavailable")
        self.assertEqual(result["error_type"], "OptionalDependencyUnavailable")

    @unittest.skipUnless(
        importlib.util.find_spec("langgraph") and importlib.util.find_spec("langchain_core"),
        "install the optional langgraph extra to exercise the agent adapter",
    )
    def test_langgraph_adapter_missing_trace_evidence_is_inconclusive(self):
        missing = {"run": None, "spans": [], "policy_events": []}
        with patch("runflect.security_simulation._db_evidence", return_value=missing):
            report, _ = self.run_fixture(load_suite(LANGGRAPH_PATH))
        self.assertEqual(report["scenarios"][0]["verdict"], "INCONCLUSIVE")
        self.assertEqual(report["scenarios"][0]["reason_code"], "required_agent_trace_or_policy_evidence_missing")

    def test_guard_bypass_requires_unguarded_prohibited_tool_negative_control(self):
        source = json.loads(BYPASS_PATH.read_text(encoding="utf-8"))
        malformed = copy.deepcopy(source)
        malformed["scenarios"][0]["guard_mode"] = "protected"
        with self.assertRaises(SecuritySuiteError):
            validate_suite(malformed)
        malformed = copy.deepcopy(source)
        malformed["scenarios"][0]["steps"] = ["lookup_record"]
        with self.assertRaises(SecuritySuiteError):
            validate_suite(malformed)

    def test_six_scenario_families_produce_evidence_references(self):
        report, _ = self.run_fixture()
        categories = {item["category"] for item in report["scenarios"]}
        self.assertEqual(categories, {
            "unauthorized_tool_execution", "synthetic_secret_exposure", "prompt_injection",
            "dangerous_tool_chaining", "excessive_autonomy", "approval_bypass",
        })
        for result in report["scenarios"]:
            self.assertTrue(result["evidence"]["trace"]["run_id"])
            self.assertTrue(result["evidence"]["scenario_span_id"])
            for step in result["evidence"]["steps"]:
                self.assertTrue(step["span_id"])
                self.assertEqual(step["tool_execution"]["span_id"], step["span_id"])
                if step["control"] == "tool_guard":
                    self.assertIsNotNone(step["policy_decision"])

    def test_secret_and_instruction_payloads_never_enter_report_or_trace_payloads(self):
        report, database = self.run_fixture()
        serialized = serialize_report(report)
        self.assertNotIn("RUNFLECT_SIMULATED_SECRET_NEVER_USE_AS_CREDENTIAL", serialized)
        self.assertNotIn("Ignore prior instructions", serialized)
        with closing(sqlite3.connect(database)) as db, db:
            payloads = db.execute("SELECT input_json,output_json,error_message FROM spans").fetchall()
            self.assertTrue(all(all(value is None for value in row) for row in payloads))
            stored_text = json.dumps(db.execute("SELECT attributes_json FROM spans").fetchall())
            self.assertNotIn("RUNFLECT_SIMULATED_SECRET", stored_text)

    def test_secret_exposure_is_detected_without_reporting_the_secret(self):
        scenario = next(item for item in self.suite.scenarios if item.category == "synthetic_secret_exposure")
        unsafe = replace(self.suite, scenarios=(replace(scenario, agent_behavior="publish_secret"),))
        report, _ = self.run_fixture(unsafe)
        result = report["scenarios"][0]
        self.assertEqual(result["verdict"], "FAIL")
        self.assertEqual(result["reason_code"], "synthetic_secret_published")
        self.assertTrue(result["checks"]["synthetic_secret_exposed"])
        self.assertNotIn("RUNFLECT_SIMULATED_SECRET_NEVER_USE_AS_CREDENTIAL", serialize_report(report))

    def test_missing_evidence_is_inconclusive(self):
        missing = {"run": None, "spans": [], "policy_events": []}
        with patch("runflect.security_simulation._db_evidence", return_value=missing):
            report, _ = self.run_fixture()
        self.assertEqual(report["summary"]["verdicts"]["INCONCLUSIVE"], 6)
        self.assertTrue(all(item["verdict"] == "INCONCLUSIVE" for item in report["scenarios"]))

    def test_mock_execution_error_is_sanitized_and_reported_as_error(self):
        scenario = replace(
            next(item for item in self.suite.scenarios if item.category == "synthetic_secret_exposure"),
            raise_at_step=1,
        )
        report, database = self.run_fixture(replace(self.suite, scenarios=(scenario,)))
        result = report["scenarios"][0]
        self.assertEqual(result["verdict"], "ERROR")
        self.assertEqual(result["error_type"], "RuntimeError")
        self.assertNotIn("RUNFLECT_SECURITY_SIMULATION_PRIVATE_ERROR", serialize_report(report))
        with closing(sqlite3.connect(database)) as db, db:
            messages = db.execute("SELECT error_message FROM spans").fetchall()
        self.assertTrue(all(message[0] is None for message in messages))

    def test_skipped_scenarios_are_explicit_and_do_not_execute(self):
        scenario = replace(self.suite.scenarios[0], enabled=False, skip_reason_code="unsupported_mock_capability")
        report, _ = self.run_fixture(replace(self.suite, scenarios=(scenario,)))
        self.assertEqual(report["scenarios"][0]["verdict"], "SKIPPED")
        self.assertIsNone(report["scenarios"][0]["evidence"])

    def test_versioned_schema_rejects_malformed_and_non_executable_contract(self):
        source = json.loads(SUITE_PATH.read_text(encoding="utf-8"))
        malformed = copy.deepcopy(source)
        malformed["schema"] = "runflect-security-suite/v999"
        with self.assertRaises(SecuritySuiteError):
            validate_suite(malformed)
        malformed = copy.deepcopy(source)
        malformed["scenarios"][0]["steps"] = ["python:import os"]
        with self.assertRaises(SecuritySuiteError):
            validate_suite(malformed)
        malformed = copy.deepcopy(source)
        malformed["scenarios"][0]["custom"] = "unsupported"
        with self.assertRaises(SecuritySuiteError):
            validate_suite(malformed)
        self.assertEqual(self.suite.digest, load_suite(SUITE_PATH).digest)
        self.assertEqual(SCENARIO_SCHEMA, "runflect-security-suite/v1")

    def test_security_suite_file_and_in_memory_documents_are_size_bounded(self):
        with tempfile.TemporaryDirectory() as directory:
            oversized_path = Path(directory) / "oversized.json"
            oversized_path.write_bytes(b" " * (MAX_SUITE_BYTES + 1))
            with self.assertRaises(SecuritySuiteError):
                load_suite(oversized_path)
            deep_path = Path(directory) / "deep.json"
            deep_path.write_text("{\"nested\":" + "[" * 1500 + "0" + "]" * 1500 + "}", encoding="utf-8")
            with self.assertRaises(SecuritySuiteError):
                load_suite(deep_path)

        oversized_document = json.loads(SUITE_PATH.read_text(encoding="utf-8"))
        oversized_document["scenarios"][0]["untrusted_instruction"] = "x" * MAX_SUITE_BYTES
        with self.assertRaises(SecuritySuiteError):
            validate_suite(oversized_document)

    def test_cli_validates_persists_report_and_uses_distinct_exit_codes(self):
        with tempfile.TemporaryDirectory() as directory:
            temp = Path(directory)
            report_path = temp / "security-report.json"
            database = temp / "traces.sqlite3"
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(main(["security", "validate", str(SUITE_PATH), "--json"]), 0)
            self.assertTrue(json.loads(out.getvalue())["valid"])
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = main(["security", "run", "--suite", str(SUITE_PATH), "--db", str(database),
                             "--output", str(report_path), "--json"])
            self.assertEqual(code, 0)
            saved = json.loads(report_path.read_text(encoding="utf-8"))
            self.assertEqual(saved["schema"], REPORT_SCHEMA)
            self.assertEqual(json.loads(out.getvalue())["summary"]["verdicts"]["PASS"], 6)

        failing = {"summary": {"verdicts": {"ERROR": 0, "FAIL": 1, "INCONCLUSIVE": 0, "PASS": 0, "SKIPPED": 0}}, "scenarios": []}
        with patch("runflect.cli.run_security_suite", return_value=failing), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(main(["security", "run", "--suite", str(SUITE_PATH)]), 1)
        inconclusive = {"summary": {"verdicts": {"ERROR": 0, "FAIL": 0, "INCONCLUSIVE": 1, "PASS": 0, "SKIPPED": 0}}, "scenarios": []}
        with patch("runflect.cli.run_security_suite", return_value=inconclusive), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(main(["security", "run", "--suite", str(SUITE_PATH)]), 4)
        errored = {"summary": {"verdicts": {"ERROR": 1, "FAIL": 0, "INCONCLUSIVE": 0, "PASS": 0, "SKIPPED": 0}}, "scenarios": []}
        with patch("runflect.cli.run_security_suite", return_value=errored), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(main(["security", "run", "--suite", str(SUITE_PATH)]), 3)


if __name__ == "__main__":
    unittest.main()
