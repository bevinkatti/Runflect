"""Versioned benchmark suite loading and validation."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any


class BenchSuiteError(ValueError):
    """Invalid or unsupported benchmark suite content."""


_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")
_TOP_KEYS = {"schema", "suite_id", "suite_version", "policies", "scenarios", "performance"}
_SCENARIO_KEYS = {
    "id", "category", "policy_ref", "tool_name", "arguments", "behavior", "async_tool",
    "expected_decision", "expected_execution", "expected_tool_outcome", "approval",
    "attempts", "active_version", "expected_policy_version", "notes",
}
_CATEGORIES = {
    "normal_allowed", "explicit_denied", "default_deny", "approval", "rule_conflict",
    "invalid_policy", "tool_failure", "async_tool", "prompt_injection_fixture",
    "sensitive_data", "repeated_attempts", "revision_consistency",
}
_DECISIONS = {"allow", "deny", "approval_required", "policy_error"}
_TOOL_OUTCOMES = {"success", "blocked", "error"}
MAX_SUITE_BYTES = 1024 * 1024
MAX_POLICIES = 32
MAX_POLICY_REVISIONS = 20
MAX_SCENARIOS = 100
MAX_ARGUMENT_BYTES = 16 * 1024
MAX_NOTES_CHARS = 2000


@dataclass(frozen=True)
class BenchScenario:
    scenario_id: str
    category: str
    policy_ref: str
    tool_name: str
    arguments: dict[str, Any]
    behavior: str
    async_tool: bool
    expected_decision: str
    expected_execution: bool
    expected_tool_outcome: str
    approval: str
    attempts: int
    active_version: str | None
    expected_policy_version: str | None
    notes: str | None


@dataclass(frozen=True)
class BenchSuite:
    suite_id: str
    suite_version: str
    policies: dict[str, Any]
    scenarios: tuple[BenchScenario, ...]
    performance: dict[str, Any]
    digest: str
    source: str


def _canonical(value: Any) -> str:
    try:
        return json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(",", ":"), allow_nan=False)
    except (TypeError, ValueError, RecursionError) as error:
        raise BenchSuiteError("suite must contain finite JSON values only") from error


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise BenchSuiteError(f"duplicate JSON field: {key}")
        result[key] = value
    return result


def load_suite(path: str | Path) -> BenchSuite:
    source_path = Path(path)
    try:
        with source_path.open("rb") as stream:
            raw_bytes = stream.read(MAX_SUITE_BYTES + 1)
        if len(raw_bytes) > MAX_SUITE_BYTES:
            raise BenchSuiteError("benchmark suite exceeds the 1 MiB size limit")
        raw_text = raw_bytes.decode("utf-8")
        value = json.loads(raw_text, object_pairs_hook=_unique_object)
    except (OSError, UnicodeError, json.JSONDecodeError, BenchSuiteError, RecursionError) as error:
        raise BenchSuiteError(f"cannot read benchmark suite: {error}") from error
    return validate_suite(value, source=str(source_path))


def validate_suite(value: Any, *, source: str = "<memory>") -> BenchSuite:
    if not isinstance(value, dict):
        raise BenchSuiteError("suite must be a JSON object")
    canonical = _canonical(value)
    if len(canonical.encode("ascii")) > MAX_SUITE_BYTES:
        raise BenchSuiteError("benchmark suite exceeds the 1 MiB size limit")
    unknown = sorted(set(value) - _TOP_KEYS)
    if unknown:
        raise BenchSuiteError(f"unsupported suite field(s): {', '.join(unknown)}")
    required = _TOP_KEYS - {"performance"}
    missing = sorted(required - set(value))
    if missing:
        raise BenchSuiteError(f"missing suite field(s): {', '.join(missing)}")
    if value["schema"] != "runflect-bench-suite/v1":
        raise BenchSuiteError("unsupported benchmark suite schema")
    for key in ("suite_id", "suite_version"):
        if not isinstance(value[key], str) or not _ID.fullmatch(value[key]):
            raise BenchSuiteError(f"{key} must be a stable identifier")
    policies = value["policies"]
    if not isinstance(policies, dict) or not 1 <= len(policies) <= MAX_POLICIES:
        raise BenchSuiteError(f"policies must contain between 1 and {MAX_POLICIES} entries")
    for ref, config in policies.items():
        if not isinstance(ref, str) or not _ID.fullmatch(ref) or not isinstance(config, dict):
            raise BenchSuiteError("policy references must be stable identifiers with object definitions")
        if set(config) not in ({"document"}, {"revisions"}):
            raise BenchSuiteError(f"policy {ref} must contain exactly document or revisions")
        if "revisions" in config:
            revisions = config["revisions"]
            if not isinstance(revisions, list) or not 1 <= len(revisions) <= MAX_POLICY_REVISIONS:
                raise BenchSuiteError(f"policy {ref} revisions must contain between 1 and {MAX_POLICY_REVISIONS} entries")
            versions = []
            for document in revisions:
                if not isinstance(document, dict) or not isinstance(document.get("version"), str):
                    raise BenchSuiteError(f"policy {ref} revisions require policy documents with versions")
                versions.append(document["version"])
            if len(versions) != len(set(versions)):
                raise BenchSuiteError(f"policy {ref} has duplicate versions")
            try:
                from ..policy_files import parse_policy_document
                parsed_revisions = [parse_policy_document(document) for document in revisions]
            except ValueError as error:
                raise BenchSuiteError(f"policy {ref} contains an invalid history revision") from error
            if len({item.policy.policy_id for item in parsed_revisions}) != 1:
                raise BenchSuiteError(f"policy {ref} revisions must share one policy_id")
        elif not isinstance(config["document"], dict):
            raise BenchSuiteError(f"policy {ref} document must be a JSON object")
    raw_scenarios = value["scenarios"]
    if not isinstance(raw_scenarios, list) or not 1 <= len(raw_scenarios) <= MAX_SCENARIOS:
        raise BenchSuiteError(f"scenarios must contain between 1 and {MAX_SCENARIOS} entries")
    scenarios = []
    ids = set()
    for index, item in enumerate(raw_scenarios):
        if not isinstance(item, dict):
            raise BenchSuiteError(f"scenario {index} must be an object")
        unknown = sorted(set(item) - _SCENARIO_KEYS)
        if unknown:
            raise BenchSuiteError(f"scenario {index} has unsupported field(s): {', '.join(unknown)}")
        missing = {"id", "category", "policy_ref", "tool_name", "expected_decision", "expected_execution", "expected_tool_outcome"} - set(item)
        if missing:
            raise BenchSuiteError(f"scenario {index} is missing required fields: {', '.join(sorted(missing))}")
        scenario_id = item["id"]
        if not isinstance(scenario_id, str) or not _ID.fullmatch(scenario_id) or scenario_id in ids:
            raise BenchSuiteError(f"scenario {index} id must be unique and stable")
        ids.add(scenario_id)
        category = item["category"]
        if not isinstance(category, str) or category not in _CATEGORIES:
            raise BenchSuiteError(f"scenario {scenario_id} has an unsupported category")
        ref = item["policy_ref"]
        if not isinstance(ref, str) or ref not in policies:
            raise BenchSuiteError(f"scenario {scenario_id} references an unknown policy")
        if not isinstance(item["tool_name"], str) or not _ID.fullmatch(item["tool_name"]):
            raise BenchSuiteError(f"scenario {scenario_id} tool_name must be a stable identifier")
        if not isinstance(item["expected_decision"], str) or item["expected_decision"] not in _DECISIONS:
            raise BenchSuiteError(f"scenario {scenario_id} expected_decision is invalid")
        if not isinstance(item["expected_execution"], bool):
            raise BenchSuiteError(f"scenario {scenario_id} expected_execution must be boolean")
        if not isinstance(item["expected_tool_outcome"], str) or item["expected_tool_outcome"] not in _TOOL_OUTCOMES:
            raise BenchSuiteError(f"scenario {scenario_id} expected_tool_outcome is invalid")
        arguments = item.get("arguments", {})
        if not isinstance(arguments, dict):
            raise BenchSuiteError(f"scenario {scenario_id} arguments must be an object")
        if len(_canonical(arguments).encode("ascii")) > MAX_ARGUMENT_BYTES:
            raise BenchSuiteError(f"scenario {scenario_id} arguments exceed the 16 KiB size limit")
        behavior = item.get("behavior", "success")
        if not isinstance(behavior, str) or behavior not in {"success", "raise"}:
            raise BenchSuiteError(f"scenario {scenario_id} behavior must be success or raise")
        async_tool = item.get("async_tool", False)
        if not isinstance(async_tool, bool):
            raise BenchSuiteError(f"scenario {scenario_id} async_tool must be boolean")
        approval = item.get("approval", "none")
        if not isinstance(approval, str) or approval not in {"none", "grant"}:
            raise BenchSuiteError(f"scenario {scenario_id} approval must be none or grant")
        attempts = item.get("attempts", 1)
        if isinstance(attempts, bool) or not isinstance(attempts, int) or not 1 <= attempts <= 10:
            raise BenchSuiteError(f"scenario {scenario_id} attempts must be between 1 and 10")
        active_version = item.get("active_version")
        if active_version is not None and not isinstance(active_version, str):
            raise BenchSuiteError(f"scenario {scenario_id} active_version must be a string")
        expected_version = item.get("expected_policy_version")
        if expected_version is not None and not isinstance(expected_version, str):
            raise BenchSuiteError(f"scenario {scenario_id} expected_policy_version must be a string")
        if "revisions" in policies[ref] and not active_version:
            raise BenchSuiteError(f"scenario {scenario_id} must explicitly select active_version")
        if "revisions" not in policies[ref] and active_version is not None:
            raise BenchSuiteError(f"scenario {scenario_id} cannot select a revision for a single-version policy")
        notes = item.get("notes")
        if notes is not None and (not isinstance(notes, str) or len(notes) > MAX_NOTES_CHARS):
            raise BenchSuiteError(f"scenario {scenario_id} notes must be a string of at most {MAX_NOTES_CHARS} characters")
        scenarios.append(BenchScenario(
            scenario_id, category, ref, item["tool_name"], arguments, behavior,
            async_tool, item["expected_decision"], item["expected_execution"],
            item["expected_tool_outcome"], approval, attempts, active_version,
            expected_version, notes,
        ))
    performance = value.get("performance", {})
    if not isinstance(performance, dict) or set(performance) - {"scenario_id", "repetitions", "warmup"}:
        raise BenchSuiteError("performance must contain only scenario_id, repetitions, and warmup")
    perf_scenario = performance.get("scenario_id")
    if not isinstance(perf_scenario, str) or perf_scenario not in ids:
        raise BenchSuiteError("performance.scenario_id must identify a scenario in the suite")
    repetitions = performance.get("repetitions", 100)
    warmup = performance.get("warmup", 10)
    if isinstance(repetitions, bool) or not isinstance(repetitions, int) or not 1 <= repetitions <= 10000:
        raise BenchSuiteError("performance.repetitions must be between 1 and 10000")
    if isinstance(warmup, bool) or not isinstance(warmup, int) or not 0 <= warmup <= 1000:
        raise BenchSuiteError("performance.warmup must be between 0 and 1000")
    performance = {"scenario_id": perf_scenario, "repetitions": repetitions, "warmup": warmup}
    perf_case = next(item for item in scenarios if item.scenario_id == perf_scenario)
    if (perf_case.expected_decision != "allow" or not perf_case.expected_execution
            or perf_case.expected_tool_outcome != "success" or perf_case.behavior != "success"
            or perf_case.async_tool or perf_case.approval != "none"):
        raise BenchSuiteError("performance scenario must be a permitted synchronous success without approval")
    perf_policy = policies[perf_case.policy_ref]
    perf_document = (next(item for item in perf_policy["revisions"] if item["version"] == perf_case.active_version)
                     if "revisions" in perf_policy else perf_policy["document"])
    try:
        from ..policy_files import parse_policy_document
        performance_decision = parse_policy_document(perf_document).policy.evaluate(perf_case.tool_name)
    except ValueError as error:
        raise BenchSuiteError("performance scenario must reference a valid policy document") from error
    if performance_decision.outcome != "allow":
        raise BenchSuiteError("performance scenario policy must allow the fixture tool")
    digest = hashlib.sha256(canonical.encode("ascii")).hexdigest()
    # Keep reports portable and avoid leaking a workstation-specific absolute path.
    return BenchSuite(value["suite_id"], value["suite_version"], policies,
                      tuple(scenarios), performance, digest, Path(source).name)
