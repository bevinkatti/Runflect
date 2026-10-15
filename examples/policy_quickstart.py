"""Deterministic policy and approval example; all tools are local fixtures."""

from __future__ import annotations

import os
from pathlib import Path

from runflect import ApprovalRequiredError, ToolGuard, ToolPolicy, run
from runflect.policy import policy_audit_context


def main() -> None:
    db_path = Path(os.environ.get("RUNFLECT_DB", ".runflect/policy.sqlite3"))
    policy = ToolPolicy(
        policy_id="quickstart",
        version="1",
        allowed_tools={"lookup"},
        denied_tools={"delete_record"},
        approval_required_tools={"publish_preview"},
        default_deny=True,
    )
    guard = ToolGuard(policy, db_path=db_path)
    lookup = guard.wrap("lookup", lambda query: f"local result for {query}")

    def delete_record(record_id: str) -> str:
        """A local destructive fixture; policy denies it before this runs."""
        raise AssertionError(f"must not execute for {record_id}")

    delete = guard.wrap("delete_record", delete_record)
    publish = guard.wrap("publish_preview", lambda name: f"published fixture: {name}")

    with run("policy-quickstart", db_path=db_path) as execution:
        with policy_audit_context(execution):
            print(lookup("refund policy"))
            try:
                delete("record-42")
            except PermissionError as error:
                print(f"Blocked: {error}")
            try:
                publish("preview-a")
            except ApprovalRequiredError as error:
                print(f"Approval requested for: {error.request.tool_name}")
                # A real application calls issue() only after its trusted approval step.
                grant = guard.approvals.issue(error.request)
            with guard.approval_context(grant):
                print(publish("preview-a"))
        print(f"Run ID: {execution.run_id}")
    print(f"Inspect with: runflect show {execution.run_id} --db {db_path}")


if __name__ == "__main__":
    main()
