import contextlib
import copy
import io
import json
import tempfile
import unittest
from pathlib import Path

from runflect.bench import REPORT_SCHEMA
from runflect.bench.regression import (
    BASELINE_SCHEMA,
    BenchReportError,
    compare,
    create_baseline,
    validate_report,
    validate_baseline,
    load_baseline,
)
from runflect.bench.schema import load_suite
from runflect.cli import main


def make_report(*, outcomes=None, sample_count=25, p95=5.0, digest="a" * 64, suite_version="1.0"):
    outcomes = outcomes or {"case-a": True, "case-b": True}
    rows = []
    for mode in ("baseline", "policy_enforcement", "recording_and_enforcement"):
        for scenario_id, passed in outcomes.items():
            rows.append({"scenario_id": scenario_id, "configuration": mode, "scenario_passed": passed})
    return {
        "schema": REPORT_SCHEMA,
        "benchmark_version": "0.1.0",
        "status": "passed",
        "run": {"id": "11111111-1111-4111-8111-111111111111"},
        "suite": {"id": "test-suite", "version": suite_version, "digest": digest,
                  "scenario_ids": list(outcomes)},
        "scenario_results": rows,
        "performance": {"statistics": {
            mode: {"sample_count": sample_count, "median_ms": p95, "p95_ms": p95}
            for mode in ("baseline", "policy_enforcement", "recording_and_enforcement")
        }},
        "private_payload": "DO_NOT_COPY_API_KEY=BENCH_BASELINE_PRIVATE_SENTINEL",
    }


class BenchRegressionTests(unittest.TestCase):
    def test_checked_in_ci_baseline_matches_bundled_suite(self):
        root = Path(__file__).resolve().parents[1]
        baseline_doc, baseline = load_baseline(root / ".github" / "fixtures" / "bench-v0_1-baseline.json")
        suite = load_suite(root / "src" / "runflect" / "bench" / "suites" / "v0_1.json")
        self.assertEqual(baseline["suite"]["id"], suite.suite_id)
        self.assertEqual(baseline["suite"]["version"], suite.suite_version)
        self.assertEqual(baseline["suite"]["digest"], suite.digest)
        current = {
            "schema": REPORT_SCHEMA, "benchmark_version": baseline["benchmark_version"],
            "suite": baseline["suite"], "scenario_results":[
                {"scenario_id": scenario_id, "configuration": mode, "scenario_passed": passed}
                for mode, scenarios in baseline["outcomes"].items()
                for scenario_id, passed in scenarios.items()
            ],
            "performance": {"statistics": baseline["performance"]},
        }
        result = compare(baseline_doc, baseline, current, validate_report(current))
        self.assertEqual(result["status"], "passed")
        self.assertEqual(result["summary"]["regression_count"], 0)

    def test_baseline_is_minimal_validated_snapshot_and_detects_new_scenario_failure(self):
        baseline_report = make_report()
        current_report = make_report(outcomes={"case-a": True, "case-b": False})
        baseline = create_baseline(baseline_report, label="main")
        self.assertEqual(baseline["schema"], BASELINE_SCHEMA)
        self.assertNotIn("DO_NOT_COPY_API_KEY", json.dumps(baseline))
        base_validated = validate_baseline(baseline)
        current_validated = validate_report(current_report)
        comparison = compare(baseline, base_validated, current_report, current_validated)
        self.assertEqual(comparison["status"], "failed")
        self.assertEqual(comparison["summary"]["regression_count"], 2)
        self.assertEqual({row["configuration"] for row in comparison["regressions"]},
                         {"policy_enforcement", "recording_and_enforcement"})

    def test_compatibility_and_malformed_report_rejections(self):
        baseline_doc = create_baseline(make_report())
        base = validate_baseline(baseline_doc)
        with self.assertRaises(BenchReportError):
            compare(baseline_doc, base, make_report(digest="b" * 64), validate_report(make_report(digest="b" * 64)))
        malformed = make_report()
        malformed["scenario_results"].pop()
        with self.assertRaises(BenchReportError):
            validate_report(malformed)
        malformed = make_report()
        malformed["scenario_results"][0]["scenario_passed"] = "false"
        with self.assertRaises(BenchReportError):
            validate_report(malformed)

    def test_performance_threshold_is_inconclusive_without_twenty_samples(self):
        baseline_doc = create_baseline(make_report(sample_count=10))
        comparison = compare(
            baseline_doc, validate_baseline(baseline_doc), make_report(sample_count=10, p95=8.0),
            validate_report(make_report(sample_count=10, p95=8.0)), max_p95_regression_percent=20,
        )
        self.assertEqual(comparison["status"], "inconclusive")
        self.assertEqual(comparison["performance"]["status"], "inconclusive")

    def test_cli_saves_baseline_compares_thresholds_and_reports_missing_baseline(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "base-report.json"
            current = root / "current-report.json"
            baseline = root / "baseline.json"
            output = root / "comparison.json"
            source.write_text(json.dumps(make_report()), encoding="utf-8")
            current.write_text(json.dumps(make_report(outcomes={"case-a": True, "case-b": False})), encoding="utf-8")
            self.assertEqual(main(["bench", "baseline", "save", "--report", str(source), "--output", str(baseline)]), 0)
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(main(["bench", "compare", "--baseline", str(baseline), "--current", str(current),
                                       "--output", str(output)]), 1)
            saved = json.loads(output.read_text(encoding="utf-8"))
            self.assertEqual(saved["schema"], "runflect-bench-comparison/v1")
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(main(["bench", "compare", "--baseline", str(baseline), "--current", str(current),
                                       "--max-regressions", "2"]), 0)
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(main(["bench", "compare", "--baseline", str(root / "missing.json"),
                                       "--current", str(current)]), 2)

    def test_baseline_load_rejects_mutated_outcome_shape(self):
        baseline = create_baseline(make_report())
        broken = copy.deepcopy(baseline)
        broken["outcomes"].pop("recording_and_enforcement")
        with self.assertRaises(BenchReportError):
            validate_baseline(broken)


if __name__ == "__main__":
    unittest.main()
