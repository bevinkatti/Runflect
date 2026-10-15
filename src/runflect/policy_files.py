"""Strict policy-file validation, immutable local history, and offline scenario evaluation."""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping

from . import storage
from .policy import PolicyConfigurationError, PolicyEvaluationError, ToolPolicy

_POLICY_KEYS = {
    "policy_id", "version", "default_deny", "allowed_tools", "denied_tools",
    "approval_required_tools", "change_summary",
}
_SCENARIO_KEYS = {
    "id", "tool_name", "arguments", "expected_decision", "expected_reason_code",
    "description", "policy_config",
}
_OUTCOMES = {"allow", "deny", "approval_required", "policy_error"}
_SAFE_TOOL_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")
_SAFE_SCENARIO_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")
_REASONS = {
    "explicit_allow", "explicit_deny", "approval_required_by_policy", "default_deny",
    "default_allow", "policy_evaluation_error", "policy_unavailable", "policy_configuration_invalid",
}


class PolicyFileError(ValueError):
    """A policy or scenario file is malformed or contains unsupported fields."""


class PolicyVersionCollisionError(PolicyFileError):
    """An immutable policy ID/version already exists with different content."""


class PolicyHistoryIntegrityError(PolicyFileError):
    """Stored policy history is incomplete, corrupted, or inconsistent."""


@dataclass(frozen=True)
class PolicyDocument:
    policy: ToolPolicy
    content: dict[str, Any]
    content_json: str
    content_digest: str
    change_summary: str | None
    warnings: tuple[str, ...] = ()


@dataclass(frozen=True)
class Scenario:
    scenario_id: str
    tool_name: Any
    expected_decision: str
    expected_reason_code: str | None = None
    arguments: Any = field(default=None, repr=False)
    description: str | None = None
    policy_config: Any = field(default=None, repr=False)


def _canonical(value: Any) -> str:
    try:
        return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False)
    except (TypeError, ValueError, UnicodeError) as error:
        raise PolicyFileError("content must contain only finite JSON values") from error


def _strict_json_loads(text: str) -> Any:
    def object_without_duplicates(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise PolicyFileError(f"duplicate JSON field: {key}")
            result[key] = value
        return result

    try:
        return json.loads(text, object_pairs_hook=object_without_duplicates)
    except json.JSONDecodeError as error:
        raise PolicyFileError("malformed JSON") from error


def parse_policy_document(value: Any) -> PolicyDocument:
    if not isinstance(value, dict):
        raise PolicyFileError("policy document must be a JSON object")
    unknown = sorted(set(value) - _POLICY_KEYS)
    if unknown:
        raise PolicyFileError(f"unsupported policy field(s): {', '.join(unknown)}")
    missing = sorted({"policy_id", "version", "default_deny", "allowed_tools", "denied_tools", "approval_required_tools"} - set(value))
    if missing:
        raise PolicyFileError(f"missing policy field(s): {', '.join(missing)}")
    for key in ("allowed_tools", "denied_tools", "approval_required_tools"):
        names = value[key]
        if not isinstance(names, list) or any(not isinstance(name, str) for name in names):
            raise PolicyFileError(f"{key} must be an array of tool-name strings")
        if len(names) != len(set(names)):
            raise PolicyFileError(f"{key} must not contain duplicate tool names")
    summary = value.get("change_summary")
    if summary is not None and (not isinstance(summary, str) or len(summary) > 2000):
        raise PolicyFileError("change_summary must be a string of at most 2000 characters")
    normalized = {
        "policy_id": value["policy_id"],
        "version": value["version"],
        "default_deny": value["default_deny"],
        "allowed_tools": list(value["allowed_tools"]),
        "denied_tools": list(value["denied_tools"]),
        "approval_required_tools": list(value["approval_required_tools"]),
    }
    if summary is not None:
        normalized["change_summary"] = summary
    try:
        policy = ToolPolicy(
            policy_id=normalized["policy_id"],
            version=normalized["version"],
            default_deny=normalized["default_deny"],
            allowed_tools=frozenset(normalized["allowed_tools"]),
            denied_tools=frozenset(normalized["denied_tools"]),
            approval_required_tools=frozenset(normalized["approval_required_tools"]),
        )
    except (PolicyConfigurationError, TypeError) as error:
        raise PolicyFileError(str(error)) from error
    conflicts = (
        set(policy.allowed_tools) & set(policy.denied_tools)
        | set(policy.allowed_tools) & set(policy.approval_required_tools)
        | set(policy.denied_tools) & set(policy.approval_required_tools)
    )
    warnings = ("overlapping tool rules use deny, approval-required, allow precedence",) if conflicts else ()
    content_json = _canonical(normalized)
    digest = hashlib.sha256(content_json.encode("utf-8")).hexdigest()
    return PolicyDocument(policy, normalized, content_json, digest, summary, warnings)


def read_policy_file(path: str | Path) -> PolicyDocument:
    try:
        value = _strict_json_loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, PolicyFileError) as error:
        raise PolicyFileError(f"cannot read policy JSON: {error}") from error
    return parse_policy_document(value)


def parse_scenarios(value: Any) -> list[Scenario]:
    if not isinstance(value, list):
        raise PolicyFileError("scenario document must be a JSON array")
    result: list[Scenario] = []
    seen: set[str] = set()
    for index, item in enumerate(value):
        if not isinstance(item, dict):
            raise PolicyFileError(f"scenario {index} must be a JSON object")
        unknown = sorted(set(item) - _SCENARIO_KEYS)
        if unknown:
            raise PolicyFileError(f"scenario {index} has unsupported field(s): {', '.join(unknown)}")
        required = {"id", "tool_name", "expected_decision"}
        if required - set(item):
            raise PolicyFileError(f"scenario {index} requires id, tool_name, and expected_decision")
        scenario_id = item["id"]
        if not isinstance(scenario_id, str) or not _SAFE_SCENARIO_ID.fullmatch(scenario_id) or scenario_id in seen:
            raise PolicyFileError(f"scenario {index} id must be a unique stable identifier")
        seen.add(scenario_id)
        if not isinstance(item["expected_decision"], str) or item["expected_decision"] not in _OUTCOMES:
            raise PolicyFileError(f"scenario {scenario_id} has an unsupported expected_decision")
        if "expected_reason_code" in item and (
            not isinstance(item["expected_reason_code"], str) or item["expected_reason_code"] not in _REASONS
        ):
            raise PolicyFileError(f"scenario {scenario_id} has an unsupported expected_reason_code")
        if "description" in item and not isinstance(item["description"], str):
            raise PolicyFileError(f"scenario {scenario_id} description must be a string")
        try:
            _canonical(item.get("arguments"))
        except PolicyFileError as error:
            raise PolicyFileError(f"scenario {scenario_id} arguments are not JSON-safe") from error
        result.append(Scenario(
            scenario_id=scenario_id,
            tool_name=item["tool_name"],
            expected_decision=item["expected_decision"],
            expected_reason_code=item.get("expected_reason_code"),
            arguments=item.get("arguments"),
            description=item.get("description"),
            policy_config=item.get("policy_config"),
        ))
    if not result:
        raise PolicyFileError("at least one scenario is required")
    return result


def read_scenarios(path: str | Path) -> list[Scenario]:
    try:
        value = _strict_json_loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, PolicyFileError) as error:
        raise PolicyFileError(f"cannot read scenario JSON: {error}") from error
    return parse_scenarios(value)


def evaluate_scenarios(policy: ToolPolicy | None, scenarios: Iterable[Scenario]) -> dict[str, Any]:
    """Evaluate decisions only; this function has no tool registry or execution path."""
    results = []
    for scenario in scenarios:
        actual = "policy_error"
        reason = "policy_unavailable"
        selected = policy
        if scenario.policy_config is not None:
            try:
                selected = parse_policy_document(scenario.policy_config).policy
            except PolicyFileError:
                selected = None
                reason = "policy_configuration_invalid"
        if selected is not None:
            try:
                decision = selected.evaluate(scenario.tool_name)
                actual, reason = decision.outcome, decision.reason_code
            except (PolicyEvaluationError, TypeError, ValueError):
                actual, reason = "policy_error", "policy_evaluation_error"
        passed = actual == scenario.expected_decision and (
            scenario.expected_reason_code is None or reason == scenario.expected_reason_code
        )
        # Deliberately omit arguments and policy_config: they may contain sensitive values.
        results.append({
            "scenario_id": scenario.scenario_id,
            "tool_name": scenario.tool_name if isinstance(scenario.tool_name, str) and _SAFE_TOOL_NAME.fullmatch(scenario.tool_name) else "<invalid>",
            "expected_decision": scenario.expected_decision,
            "actual_decision": actual,
            "expected_reason_code": scenario.expected_reason_code,
            "actual_reason_code": reason,
            "passed": passed,
        })
    return {
        "scenario_count": len(results),
        "passed_count": sum(item["passed"] for item in results),
        "passed": bool(results) and all(item["passed"] for item in results),
        "results": results,
    }


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


class PolicyStore:
    """Local SQLite policy history. Imports are immutable and never activate a revision."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)

    def import_file(self, path: str | Path) -> dict[str, Any]:
        return self.import_document(read_policy_file(path))

    def import_document(self, document: PolicyDocument) -> dict[str, Any]:
        policy = document.policy
        with storage.connection(self.db_path) as db:
            db.execute("BEGIN IMMEDIATE")
            existing = db.execute(
                "SELECT content_digest, imported_at, previous_version, validation_status FROM policy_revisions WHERE policy_id=? AND version=?",
                (policy.policy_id, policy.version),
            ).fetchone()
            if existing:
                if existing["content_digest"] != document.content_digest:
                    raise PolicyVersionCollisionError("policy ID/version already exists with different content")
                if existing["validation_status"] != "valid":
                    raise PolicyHistoryIntegrityError("stored revision has an invalid validation status")
                return {"policy_id": policy.policy_id, "version": policy.version,
                        "content_digest": document.content_digest, "imported_at": existing["imported_at"],
                        "previous_version": existing["previous_version"], "created": False, "active": self.is_active(policy.policy_id, policy.version)}
            previous = db.execute(
                "SELECT version FROM policy_revisions WHERE policy_id=? ORDER BY imported_at DESC, version DESC LIMIT 1",
                (policy.policy_id,),
            ).fetchone()
            previous_version = previous["version"] if previous else None
            imported_at = _utc_now()
            db.execute(
                "INSERT INTO policy_revisions VALUES(?,?,?,?,?,?,?,?,?)",
                (policy.policy_id, policy.version, document.content_digest, document.content_json,
                 imported_at, previous_version, document.change_summary, "valid", None),
            )
            return {"policy_id": policy.policy_id, "version": policy.version,
                    "content_digest": document.content_digest, "imported_at": imported_at,
                    "previous_version": previous_version, "created": True, "active": False}

    def is_active(self, policy_id: str, version: str) -> bool:
        with storage.connection(self.db_path) as db:
            row = db.execute("SELECT version FROM active_policies WHERE policy_id=?", (policy_id,)).fetchone()
            return bool(row and row["version"] == version)

    def _load_row(self, db: sqlite3.Connection, policy_id: str, version: str) -> tuple[PolicyDocument, sqlite3.Row]:
        row = db.execute("SELECT * FROM policy_revisions WHERE policy_id=? AND version=?", (policy_id, version)).fetchone()
        if row is None:
            raise PolicyFileError(f"policy revision not found: {policy_id}@{version}")
        if row["validation_status"] != "valid":
            raise PolicyHistoryIntegrityError("stored revision is not marked valid")
        try:
            raw = json.loads(row["content_json"])
            document = parse_policy_document(raw)
        except (json.JSONDecodeError, PolicyFileError) as error:
            raise PolicyHistoryIntegrityError("stored policy revision is malformed") from error
        if document.content_digest != row["content_digest"]:
            raise PolicyHistoryIntegrityError("stored policy revision digest does not match its content")
        if document.policy.policy_id != policy_id or document.policy.version != version:
            raise PolicyHistoryIntegrityError("stored policy identity does not match its history key")
        return document, row

    def load_revision(self, policy_id: str, version: str) -> ToolPolicy:
        with storage.connection(self.db_path) as db:
            return self._load_row(db, policy_id, version)[0].policy

    def activate(self, policy_id: str, version: str) -> dict[str, Any]:
        with storage.connection(self.db_path) as db:
            db.execute("BEGIN IMMEDIATE")
            document, _ = self._load_row(db, policy_id, version)
            activated_at = _utc_now()
            db.execute(
                "INSERT INTO active_policies(policy_id,version,activated_at) VALUES(?,?,?) "
                "ON CONFLICT(policy_id) DO UPDATE SET version=excluded.version, activated_at=excluded.activated_at",
                (policy_id, version, activated_at),
            )
            return {"policy_id": policy_id, "version": version, "content_digest": document.content_digest,
                    "activated_at": activated_at}

    def load_active(self, policy_id: str) -> ToolPolicy:
        with storage.connection(self.db_path) as db:
            row = db.execute("SELECT version FROM active_policies WHERE policy_id=?", (policy_id,)).fetchone()
            if row is None:
                raise PolicyFileError(f"no active policy for {policy_id}")
            return self._load_row(db, policy_id, row["version"])[0].policy

    def history(self, policy_id: str) -> dict[str, Any]:
        with storage.connection(self.db_path) as db:
            rows = db.execute("SELECT * FROM policy_revisions WHERE policy_id=? ORDER BY imported_at, version", (policy_id,)).fetchall()
            active = db.execute("SELECT version,activated_at FROM active_policies WHERE policy_id=?", (policy_id,)).fetchone()
            output = []
            known_versions = {row["version"] for row in rows}
            predecessor = {row["version"]: row["previous_version"] for row in rows}
            for row in rows:
                if row["previous_version"] is not None and (
                    row["previous_version"] == row["version"] or row["previous_version"] not in known_versions
                ):
                    raise PolicyHistoryIntegrityError("policy revision history has a missing or invalid predecessor")
                visited = set()
                cursor = row["version"]
                while cursor is not None:
                    if cursor in visited:
                        raise PolicyHistoryIntegrityError("policy revision history contains a predecessor cycle")
                    visited.add(cursor)
                    cursor = predecessor.get(cursor)
                _, verified = self._load_row(db, policy_id, row["version"])
                output.append({"version": verified["version"], "content_digest": verified["content_digest"],
                               "imported_at": verified["imported_at"], "previous_version": verified["previous_version"],
                               "change_summary": verified["change_summary"], "validation_status": verified["validation_status"],
                               "active": bool(active and active["version"] == verified["version"])})
            if active and active["version"] not in known_versions:
                raise PolicyHistoryIntegrityError("active selection points to a missing policy revision")
            result = {"policy_id": policy_id, "active_version": active["version"] if active else None,
                      "revisions": output}
        result["evaluations"] = self.evaluations(policy_id)
        return result

    def record_evaluation(self, policy_id: str, version: str, report: dict[str, Any]) -> dict[str, Any]:
        evaluation_id = str(uuid.uuid4())
        evaluated_at = _utc_now()
        with storage.connection(self.db_path) as db:
            document, _ = self._load_row(db, policy_id, version)
            db.execute(
                "INSERT INTO policy_evaluations VALUES(?,?,?,?,?,?,?,?)",
                (evaluation_id, policy_id, version, document.content_digest, evaluated_at,
                 report["scenario_count"], report["passed_count"], _canonical(report)),
            )
        return {"evaluation_id": evaluation_id, "evaluated_at": evaluated_at,
                "policy_id": policy_id, "version": version, "content_digest": document.content_digest}

    def evaluations(self, policy_id: str, version: str | None = None) -> list[dict[str, Any]]:
        with storage.connection(self.db_path) as db:
            if version is None:
                rows = db.execute("SELECT * FROM policy_evaluations WHERE policy_id=? ORDER BY evaluated_at", (policy_id,)).fetchall()
            else:
                rows = db.execute("SELECT * FROM policy_evaluations WHERE policy_id=? AND version=? ORDER BY evaluated_at", (policy_id, version)).fetchall()
            result = []
            for row in rows:
                document, _ = self._load_row(db, policy_id, row["version"])
                if row["content_digest"] != document.content_digest:
                    raise PolicyHistoryIntegrityError("evaluation references a mismatched policy digest")
                try:
                    report = json.loads(row["report_json"])
                except json.JSONDecodeError as error:
                    raise PolicyHistoryIntegrityError("stored evaluation report is malformed") from error
                if (not isinstance(report, dict) or report.get("scenario_count") != row["scenario_count"]
                        or report.get("passed_count") != row["passed_count"]):
                    raise PolicyHistoryIntegrityError("stored evaluation summary is inconsistent")
                result.append({"evaluation_id": row["evaluation_id"], "version": row["version"],
                               "content_digest": row["content_digest"], "evaluated_at": row["evaluated_at"],
                               "scenario_count": row["scenario_count"], "passed_count": row["passed_count"],
                               "report": report})
            return result


def validate_file(path: str | Path) -> dict[str, Any]:
    document = read_policy_file(path)
    return {"valid": True, "policy_id": document.policy.policy_id, "version": document.policy.version,
            "content_digest": document.content_digest, "warnings": list(document.warnings)}