"""Security simulation CLI commands."""

from __future__ import annotations

import argparse
from pathlib import Path

from ..security_simulation import (
    load_suite as load_security_suite,
    write_report as write_security_report,
)
from ..terminal import color_enabled, paint
from .common import _emit


def _security_validate(args: argparse.Namespace) -> int:
    suite = load_security_suite(args.suite)
    _emit({"valid": True, "suite_id": suite.suite_id, "suite_version": suite.suite_version,
           "scenario_count": len(suite.scenarios), "suite_digest": suite.digest}, args.json)
    return 0


def _security_run(args: argparse.Namespace) -> int:
    import runflect.cli as cli_pkg

    suite = load_security_suite(args.suite)
    report = cli_pkg.run_security_suite(suite, db_path=args.db or ".runflect/security-simulation.sqlite3")
    if args.output:
        write_security_report(report, args.output)
    if args.json:
        _emit(report, True)
    else:
        summary = report["summary"]["verdicts"]
        print(f"Runflect Security Simulation {suite.suite_id} {suite.suite_version}")
        print("VERDICTS  " + "  ".join(f"{key}={summary[key]}" for key in ("PASS", "FAIL", "INCONCLUSIVE", "ERROR", "SKIPPED")))
        if args.output:
            print(f"Report written: {Path(args.output).expanduser()}")
        colors = {"PASS": "green", "FAIL": "red", "INCONCLUSIVE": "yellow", "ERROR": "red", "SKIPPED": "muted"}
        for result in report["scenarios"]:
            print(f"{paint(result['verdict'], colors.get(result['verdict']), enabled=color_enabled(no_color=getattr(args, 'no_color', False))):<12} {result['scenario_id']} ({result['reason_code']})")
    verdicts = report["summary"]["verdicts"]
    if verdicts["ERROR"]:
        return 3
    if verdicts["FAIL"]:
        return 1
    if verdicts["INCONCLUSIVE"] or not verdicts["PASS"]:
        return 4
    return 0
