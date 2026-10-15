"""Record deterministic LangGraph, fixed mock-model, tool, and failure spans."""

from __future__ import annotations

import os
import sqlite3
from pathlib import Path
from typing import TypedDict

from langchain_core.language_models.fake_chat_models import FakeListChatModel
from langchain_core.tools import tool
from langchain_core.runnables import RunnableConfig
from langgraph.graph import END, START, StateGraph

from runflect.integrations.langgraph import invoke


class WorkflowState(TypedDict, total=False):
    request: str
    nested: dict
    policy: str
    answer: str


@tool
def lookup_policy(query: str, credential: str) -> str:
    """Look up a fixed local policy fixture. No network or model is used."""
    del credential  # A fixture credential exercises redaction without being used.
    return f"Local policy result for: {query}"


def prepare(state: WorkflowState) -> WorkflowState:
    return {"request": state["request"]}


def use_policy_tool(state: WorkflowState, config: RunnableConfig) -> WorkflowState:
    if state["request"] == "trigger-failure":
        raise RuntimeError("deterministic example failure")
    result = lookup_policy.invoke(
        {"query": state["request"], "credential": "example-secret-never-store"},
        config=config,
    )
    return {"policy": result}


def build_graph():
    model = FakeListChatModel(responses=["Local policy result for: refund policy"])

    def compose(state: WorkflowState, config: RunnableConfig) -> WorkflowState:
        prompt = f"Answer using this local policy: {state['policy']}"
        response = model.invoke(prompt, config=config)
        return {"answer": response.content}

    builder = StateGraph(WorkflowState)
    builder.add_node("prepare", prepare)
    builder.add_node("lookup", use_policy_tool)
    builder.add_node("compose", compose)
    builder.add_edge(START, "prepare")
    builder.add_edge("prepare", "lookup")
    builder.add_edge("lookup", "compose")
    builder.add_edge("compose", END)
    return builder.compile()


def main() -> None:
    db_path = Path(os.environ.get("RUNFLECT_DB", ".runflect/langgraph.sqlite3"))
    graph = build_graph()
    success = invoke(
        graph,
        {
            "request": "refund policy",
            "nested": {"headers": {"authorization": "sample-user-secret"}},
        },
        name="langgraph-success",
        db_path=db_path,
        capture_inputs=True,
        capture_outputs=True,
    )
    print(f"Success: {success.output['answer']}")
    print(f"Run ID: {success.run_id}")

    try:
        invoke(
            graph,
            {"request": "trigger-failure"},
            name="langgraph-failure",
            db_path=db_path,
        )
    except RuntimeError as error:
        # The integration intentionally records the exception type but omits
        # its message by default, since arbitrary exception strings may contain secrets.
        connection = sqlite3.connect(db_path)
        try:
            failed_run_id = connection.execute(
                "SELECT run_id FROM runs WHERE name=? ORDER BY started_at DESC LIMIT 1",
                ("langgraph-failure",),
            ).fetchone()[0]
        finally:
            connection.close()
        print(f"Failure recorded ({type(error).__name__}); run ID: {failed_run_id}")
        print(f"Inspect with: runflect show {failed_run_id} --db {db_path}")


if __name__ == "__main__":
    main()
