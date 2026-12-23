"""Benchmark execution, baseline snapshot, and comparison CLI commands."""

from __future__ import annotations

import argparse
import json
import statistics
import subprocess
import sys
from importlib.resources import files
from pathlib import Path

from ..bench.regression import (
    compare as compare_bench_reports,
    load_baseline,
    load_report as load_bench_report,
    save_baseline,
    write_json as write_bench_json,
)
from ..bench.report import serialize_report
from ..bench.runner import BenchInfrastructureError
from ..bench.schema import load_suite
from ..terminal import table
from .common import _emit


def _bench_run(args: argparse.Namespace) -> int:
    import runflect.cli as cli_pkg

    suite_path = args.suite or str(files("runflect.bench").joinpath("suites/v0_1.json"))
    suite = load_suite(suite_path)
    if args.process_runs > 1 and not args._single_process:
        reports = []
        command = [sys.executable, "-m", "runflect.cli", "bench", "run", "--suite", suite_path, "--json", "--_single-process"]
        if args.repetitions is not None:
            command.extend(["--repetitions", str(args.repetitions)])
        if args.warmup is not None:
            command.extend(["--warmup", str(args.warmup)])
        for _ in range(args.process_runs):
            child = subprocess.run(command, capture_output=True, text=True, check=False)
            if child.returncode not in (0, 1):
                raise BenchInfrastructureError("a fresh-process benchmark run failed")
            try:
                reports.append(json.loads(child.stdout))
            except json.JSONDecodeError as error:
                raise BenchInfrastructureError("a fresh-process benchmark returned invalid JSON") from error
        report = dict(reports[0])
        report["process_runs"] = reports
        modes = ("baseline", "policy_enforcement", "recording_and_enforcement")
        series = {
            mode: [item["performance"]["statistics"][mode] for item in reports]
            for mode in modes
        }
        for component in (
            "policy_decision_only", "policy_audit_insert_only", "run_and_span_persistence_only"
        ):
            series[component] = [
                item["performance"]["component_statistics"][component] for item in reports
            ]
        variability = {}
        for label, samples in series.items():
            run_medians = [sample["median_ms"] for sample in samples]
            center = statistics.median(run_medians)
            variability[label] = {
                "run_medians_ms": run_medians,
                "sample_counts": [sample["sample_count"] for sample in samples],
                "median_of_run_medians_ms": center,
                "median_absolute_deviation_ms": statistics.median(
                    abs(value - center) for value in run_medians
                ),
            }
        report["between_run_variability"] = {
            "method": "median absolute deviation (MAD)",
            "scope": "MAD of each fresh process's within-process latency median, in milliseconds",
            "process_count": len(reports),
            "measurements": variability,
        }
        report["enforcement_passed"] = all(item["enforcement_passed"] for item in reports)
        report["status"] = "passed" if report["enforcement_passed"] else "scenario_failures"
    else:
        report = cli_pkg.run_benchmark(suite, repetitions=args.repetitions, warmup=args.warmup)
    serialized = serialize_report(report, pretty=True)
    if args.output:
        try:
            Path(args.output).expanduser().write_text(serialized + "\n", encoding="utf-8")
        except OSError as error:
            raise BenchInfrastructureError("could not write benchmark report") from error
    if args.json:
        print(serialize_report(report))
    else:
        print(f"Runflect Bench {report['benchmark_version']} | {suite.suite_id} {suite.suite_version}")
        outcomes = []
        for mode, metrics in report["metrics"].items():
            rate = metrics["scenario_pass_rate"]["value"]
            outcomes.append([mode, f"{metrics['scenario_pass_rate']['numerator']}/{metrics['scenario_count']}", f"{rate:.1%}"])
        print("SCENARIO OUTCOMES")
        print(table(["configuration", "passed", "pass rate"], outcomes, no_color=getattr(args, "no_color", False)))
        failed_rows = [row for row in report["scenario_results"] if row.get("configuration") != "baseline" and not row.get("scenario_passed", False)]
        for row in failed_rows:
            print(f"FAIL {row.get('configuration', 'unknown')} {row.get('scenario_id', 'unknown scenario')}")
        p = report["performance"]
        print(f"latency median (ms): baseline={p['statistics']['baseline']['median_ms']:.4f}, "
              f"policy={p['statistics']['policy_enforcement']['median_ms']:.4f}, "
              f"recorded={p['statistics']['recording_and_enforcement']['median_ms']:.4f}")
        if "between_run_variability" in report:
            variability = report["between_run_variability"]["measurements"]
            print("fresh processes: " + str(report["between_run_variability"]["process_count"]) +
                  "; median absolute deviation (ms): " +
                  ", ".join(f"{name}={values['median_absolute_deviation_ms']:.4f}"
                             for name, values in variability.items()))
        if args.output:
            print(f"JSON report: {Path(args.output).expanduser()}")
    enforced_results = [row for row in report["scenario_results"] if row["configuration"] != "baseline"]
    passed = report["enforcement_passed"] if args.process_runs > 1 else all(
        row["scenario_passed"] for row in enforced_results
    )
    return 0 if passed else 1


def _bench_baseline_save(args: argparse.Namespace) -> int:
    baseline = save_baseline(args.report, args.output, label=args.label)
    if args.json:
        _emit(baseline, True)
    else:
        print(f"Saved Bench baseline {baseline['baseline_id']} for {baseline['suite']['id']} {baseline['suite']['version']}")
        print(f"Baseline file: {Path(args.output).expanduser()}")
    return 0


def _bench_compare(args: argparse.Namespace) -> int:
    baseline_doc, baseline = load_baseline(args.baseline)
    current_doc, current = load_bench_report(args.current)
    report = compare_bench_reports(
        baseline_doc, baseline, current_doc, current,
        max_regressions=args.max_regressions,
        max_pass_rate_drop=args.max_pass_rate_drop,
        max_p95_regression_percent=args.max_p95_regression_percent,
    )
    if args.output:
        write_bench_json(report, args.output)
    if args.json:
        _emit(report, True)
    else:
        print(f"Bench comparison {report['status']} | {report['suite']['id']} {report['suite']['version']}")
        print(f"regressions={report['summary']['regression_count']} improvements={report['summary']['improvement_count']}")
        for item in report["regressions"]:
            print(f"REGRESSION {item['configuration']} {item['scenario_id']}")
        if report["performance"]["status"] == "inconclusive":
            print("Performance threshold is inconclusive: at least 20 samples per report are required.")
        if args.output:
            print(f"Comparison report: {Path(args.output).expanduser()}")
    if report["status"] == "failed":
        return 1
    if report["status"] == "inconclusive":
        return 4
    return 0
