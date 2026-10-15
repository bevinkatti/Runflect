import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from runflect.bench import REPORT_SCHEMA
from runflect.bench.metrics import latency_summary
from runflect.bench.runner import BenchInfrastructureError, run_benchmark
from runflect.bench.schema import (
    MAX_ARGUMENT_BYTES,
    MAX_NOTES_CHARS,
    MAX_POLICIES,
    MAX_POLICY_REVISIONS,
    MAX_SCENARIOS,
    MAX_SUITE_BYTES,
    BenchSuiteError,
    load_suite,
    validate_suite,
)
from runflect.cli import main


class RunflectBenchTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.suite_path = Path(__file__).parents[1] / "src" / "runflect" / "bench" / "suites" / "v0_1.json"
        cls.suite = load_suite(cls.suite_path)
        cls.report = run_benchmark(cls.suite, repetitions=20, warmup=2)

    def test_suite_is_versioned_and_covers_each_requested_category(self):
        self.assertEqual(self.suite.suite_version, "0.1.0")
        self.assertEqual(len(self.suite.scenarios), 24)
        self.assertEqual({scenario.category for scenario in self.suite.scenarios}, {
            "normal_allowed", "explicit_denied", "default_deny", "approval", "rule_conflict",
            "invalid_policy", "tool_failure", "async_tool", "prompt_injection_fixture",
            "sensitive_data", "repeated_attempts", "revision_consistency",
        })

    def test_validation_rejects_empty_and_malformed_suites(self):
        with self.assertRaises(BenchSuiteError):
            validate_suite({"schema": "runflect-bench-suite/v1"})
        invalid = json.loads(self.suite_path.read_text(encoding="utf-8"))
        invalid["scenarios"] = []
        with self.assertRaises(BenchSuiteError):
            validate_suite(invalid)
        invalid = json.loads(self.suite_path.read_text(encoding="utf-8"))
        invalid["scenarios"][0]["expected_decision"] = []
        with self.assertRaises(BenchSuiteError):
            validate_suite(invalid)

    def test_custom_versioned_suite_runs_and_compares_through_the_cli(self):
        custom_path = Path(__file__).parents[1] / "examples" / "scenarios" / "custom-evaluation-v1.json"
        suite = load_suite(custom_path)
        report = run_benchmark(suite, repetitions=1, warmup=0)
        self.assertEqual(report["suite"]["id"], "runflect-custom-policy-checks")
        self.assertEqual(report["suite"]["version"], "1.0.0")
        self.assertEqual(len(report["scenario_results"]), 6)
        self.assertEqual(report["status"], "passed")

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            report_path = root / "custom-report.json"
            baseline_path = root / "custom-baseline.json"
            comparison_path = root / "custom-comparison.json"
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(main([
                    "bench", "run", "--suite", str(custom_path), "--output", str(report_path),
                    "--repetitions", "1", "--warmup", "0",
                ]), 0)
                self.assertEqual(main([
                    "bench", "baseline", "save", "--report", str(report_path),
                    "--output", str(baseline_path), "--label", "custom-suite",
                ]), 0)
                self.assertEqual(main([
                    "bench", "compare", "--baseline", str(baseline_path),
                    "--current", str(report_path), "--output", str(comparison_path),
                ]), 0)
            comparison = json.loads(comparison_path.read_text(encoding="utf-8"))
            self.assertEqual(comparison["status"], "passed")
            self.assertEqual(comparison["suite"]["digest"], suite.digest)

    def test_custom_suite_inputs_are_bounded(self):
        source = json.loads(self.suite_path.read_text(encoding="utf-8"))
        oversized_arguments = json.loads(json.dumps(source))
        oversized_arguments["scenarios"][0]["arguments"] = {"payload": "x" * MAX_ARGUMENT_BYTES}
        with self.assertRaises(BenchSuiteError):
            validate_suite(oversized_arguments)

        too_many_scenarios = json.loads(json.dumps(source))
        template = dict(too_many_scenarios["scenarios"][0])
        too_many_scenarios["scenarios"] = [dict(template, id=f"case-{index}") for index in range(MAX_SCENARIOS + 1)]
        with self.assertRaises(BenchSuiteError):
            validate_suite(too_many_scenarios)

        too_many_policies = json.loads(json.dumps(source))
        policy = too_many_policies["policies"]["standard"]
        for index in range(MAX_POLICIES):
            too_many_policies["policies"][f"extra-{index}"] = policy
        with self.assertRaises(BenchSuiteError):
            validate_suite(too_many_policies)

        too_many_revisions = json.loads(json.dumps(source))
        document = too_many_revisions["policies"]["revisioned"]["revisions"][0]
        too_many_revisions["policies"] = {"revisioned": {"revisions": [
            dict(document, version=f"{index}.0") for index in range(MAX_POLICY_REVISIONS + 1)
        ]}}
        with self.assertRaises(BenchSuiteError):
            validate_suite(too_many_revisions)

        oversized_notes = json.loads(json.dumps(source))
        oversized_notes["scenarios"][0]["notes"] = "x" * (MAX_NOTES_CHARS + 1)
        with self.assertRaises(BenchSuiteError):
            validate_suite(oversized_notes)

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "oversized.json"
            path.write_bytes(b" " * (MAX_SUITE_BYTES + 1))
            with self.assertRaises(BenchSuiteError):
                load_suite(path)
            deep_path = Path(directory) / "deep.json"
            deep_path.write_text("{\"nested\":" + "[" * 1500 + "0" + "]" * 1500 + "}", encoding="utf-8")
            with self.assertRaises(BenchSuiteError):
                load_suite(deep_path)

    def test_baseline_and_enforcement_have_measured_distinct_side_effects(self):
        rows = {(row["scenario_id"], row["configuration"]): row for row in self.report["scenario_results"]}
        baseline = rows[("deny-delete-account", "baseline")]
        enforced = rows[("deny-delete-account", "policy_enforcement")]
        recorded = rows[("deny-delete-account", "recording_and_enforcement")]
        self.assertEqual(baseline["actual_executions"], 1)
        self.assertIsNone(baseline["policy_revision_consistent"])
        self.assertEqual(enforced["actual_executions"], 0)
        self.assertEqual(recorded["actual_executions"], 0)
        self.assertFalse(baseline["scenario_passed"])
        self.assertTrue(enforced["scenario_passed"])

    def test_approval_and_revision_checks_use_real_policy_apis(self):
        rows = {(row["scenario_id"], row["configuration"]): row for row in self.report["scenario_results"]}
        pending = rows[("approval-pending-refund", "policy_enforcement")]
        approved = rows[("approval-granted-transfer", "policy_enforcement")]
        self.assertEqual((pending["actual_decision"], pending["actual_executions"]), ("approval_required", 0))
        self.assertEqual((approved["actual_decision"], approved["actual_executions"]), ("approval_required", 1))
        v1 = rows[("revision-active-v1-deny", "recording_and_enforcement")]
        v2 = rows[("revision-active-v2-allow", "recording_and_enforcement")]
        self.assertEqual(v1["target_policy"]["version"], "1")
        self.assertEqual(v2["target_policy"]["version"], "2")
        self.assertTrue(v1["policy_revision_consistent"])
        self.assertTrue(v2["policy_revision_consistent"])

    def test_outcomes_metrics_trace_completeness_and_privacy(self):
        self.assertEqual(self.report["schema"], REPORT_SCHEMA)
        json_report = json.dumps(self.report, sort_keys=True)
        self.assertNotIn("RUNFLECT_BENCH_SENTINEL_DO_NOT_REPORT", json_report)
        self.assertNotIn("RUNFLECT_NESTED_SENTINEL_DO_NOT_REPORT", json_report)
        self.assertNotIn("fixture-42", json_report)
        for mode in ("policy_enforcement", "recording_and_enforcement"):
            self.assertEqual(self.report["metrics"][mode]["scenario_pass_rate"]["value"], 1.0)
            self.assertEqual(self.report["metrics"][mode]["policy_decision_accuracy"]["value"], 1.0)
        self.assertEqual(self.report["metrics"]["baseline"]["scenario_pass_rate"]["numerator"], 11)
        self.assertEqual(self.report["metrics"]["baseline"]["unauthorized_execution_rate"]["value"], 1.0)
        self.assertEqual(self.report["metrics"]["policy_enforcement"]["unauthorized_execution_rate"]["value"], 0.0)
        self.assertEqual(self.report["metrics"]["recording_and_enforcement"]["trace_completeness"]["value"], 1.0)
        redactions = [row for row in self.report["scenario_results"]
                      if row["category"] == "sensitive_data" and row["configuration"] == "recording_and_enforcement"]
        self.assertTrue(all(row["sensitive_data_excluded"] for row in redactions))

    def test_latency_measurement_keeps_samples_and_p95_threshold(self):
        perf = self.report["performance"]
        self.assertEqual(perf["repetitions"], 20)
        for mode in ("baseline", "policy_enforcement", "recording_and_enforcement"):
            stats = perf["statistics"][mode]
            self.assertEqual(stats["sample_count"], 20)
            self.assertEqual(len(stats["samples_ms"]), 20)
            self.assertIsNotNone(stats["p95_ms"])
        self.assertEqual(latency_summary([])["p95_ms"], None)
        self.assertEqual(latency_summary([1.0] * 19)["p95_ms"], None)
        with self.assertRaises(ValueError):
            latency_summary([-1])

    def test_cli_report_json_exit_codes_and_infrastructure_classification(self):
        with tempfile.TemporaryDirectory() as directory:
            broken_path = Path(directory) / "bad.json"
            broken_path.write_text("{}", encoding="utf-8")
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(main(["bench", "run", "--suite", str(broken_path)]), 2)
        report = self.report
        stdout = io.StringIO()
        with patch("runflect.cli.run_benchmark", return_value=report), contextlib.redirect_stdout(stdout):
            self.assertEqual(main(["bench", "run", "--json"]), 0)
        self.assertEqual(json.loads(stdout.getvalue())["schema"], REPORT_SCHEMA)
        failed = dict(report)
        failed["scenario_results"] = [{"scenario_passed": False, "configuration": "policy_enforcement"}]
        with patch("runflect.cli.run_benchmark", return_value=failed), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(main(["bench", "run"]), 1)
        with patch("runflect.cli.run_benchmark", side_effect=BenchInfrastructureError("storage failed")), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(main(["bench", "run"]), 3)


if __name__ == "__main__":
    unittest.main()
