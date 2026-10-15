"""Deterministic async LangGraph trace example; no model API or network access."""

from __future__ import annotations

import asyncio
import os
from pathlib import Path
from typing import TypedDict

from langgraph.graph import END, START, StateGraph

from runflect.integrations.langgraph import ainvoke


class State(TypedDict, total=False):
    request: str
    answer: str


async def answer(state: State) -> dict[str, str]:
    await asyncio.sleep(0)
    return {"answer": f"async result: {state['request']}"}


def build_graph():
    builder = StateGraph(State)
    builder.add_node("answer", answer)
    builder.add_edge(START, "answer")
    builder.add_edge("answer", END)
    return builder.compile()


async def main() -> None:
    db_path = Path(os.environ.get("RUNFLECT_DB", ".runflect/langgraph_async.sqlite3"))
    result = await ainvoke(
        build_graph(),
        {"request": "local fixture"},
        name="async-quickstart",
        db_path=db_path,
    )
    print(f"Run ID: {result.run_id}")
    print(f"Output: {result.output}")
    print(f"Database: {db_path}")


if __name__ == "__main__":
    asyncio.run(main())
