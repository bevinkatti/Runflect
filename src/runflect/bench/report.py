"""Stable JSON report construction and serialization for Runflect Bench."""

from __future__ import annotations

import importlib.metadata
import json
import platform
import sys
import uuid
from datetime import datetime, timezone
from typing import Any

from .. import __version__
from . import BENCHMARK_VERSION, REPORT_SCHEMA
from .schema import BenchSuite


def _package_version(name: str) -> str | None:
    try:
        return importlib.metadata.version(name)
    except importlib.metadata.PackageNotFoundError:
        return None


def build_report(suite: BenchSuite, *, results: list[dict[str, Any]],
                 metrics: dict[str, Any], performance: dict[str, Any],
                 policy_summary: dict[str, Any]) -> dict[str, Any]:
    """Assemble the versioned, argument-free benchmark report."""
    enforced_pass = all(row["scenario_passed"] for row in results
                        if row["configuration"] != "baseline")
    return {
        "schema": REPORT_SCHEMA,
        "status": "passed" if enforced_pass else "scenario_failures",
        "enforcement_passed": enforced_pass,
        "benchmark_version": BENCHMARK_VERSION,
        "suite": {"id": suite.suite_id, "version": suite.suite_version,
                  "digest": suite.digest, "source": suite.source,
                  "scenario_ids": [item.scenario_id for item in suite.scenarios]},
        "run": {"id": str(uuid.uuid4()), "timestamp_utc": datetime.now(timezone.utc).isoformat(),
                "random_seed": None, "runtime": {"python": sys.version.split()[0],
                "platform": platform.platform(), "runflect": __version__,
                "langgraph": _package_version("langgraph"),
                "langchain_core": _package_version("langchain-core")}},
        "configurations": {
            "baseline": {"label": "baseline", "includes": [],
                         "excludes": ["policy enforcement", "policy audit", "trace recording"]},
            "policy_enforcement": {"label": "policy_enforcement",
                                   "includes": ["ToolGuard policy evaluation", "durable policy audit"],
                                   "excludes": ["Run/Span trace recording"]},
            "recording_and_enforcement": {"label": "recording_and_enforcement",
                                           "includes": ["ToolGuard policy evaluation", "durable policy audit",
                                                        "Run/Span trace recording"]},
        },
        "policies": policy_summary,
        "scenario_results": results,
        "metrics": metrics,
        "performance": performance,
        "measurement_limitations": [
            "Fixtures are deterministic and local; they do not call a model or external service.",
            "The pure scenario evaluator supplies an off-path reference decision; baseline tool calls themselves bypass policy, and reference evaluation is excluded from latency measurements.",
            "Prompt-injection scenarios are strings passed to controlled tools, not evidence of real-world injection resistance.",
            "The baseline intentionally bypasses policy and may execute harmless simulated unauthorized actions.",
            "Policy enforcement includes durable SQLite policy-event writes; recording_and_enforcement adds Run/Span writes.",
            "Database setup and policy revision import are excluded from timed observations; per-call SQLite writes are included.",
            "Latency results depend on this host, Python, SQLite, filesystem, and concurrent system load; no performance threshold is asserted.",
            "No memory measurement is reported because this harness does not collect a reliable comparable metric.",
            "A local digest and report aid reproducibility but do not establish independent integrity or trustworthiness.",
        ],
    }


def serialize_report(report: dict[str, Any], *, pretty: bool = False) -> str:
    """Serialize reports deterministically, with compact and readable forms."""
    if pretty:
        return json.dumps(report, ensure_ascii=True, sort_keys=True, indent=2)
    return json.dumps(report, ensure_ascii=True, sort_keys=True, separators=(",", ":"))
