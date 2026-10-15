"""A dependency-free example of recording one real agent-like workflow."""

import os
from pathlib import Path

from runflect import run

db_path = Path(os.environ.get("RUNFLECT_DB", ".runflect/traces.sqlite3"))

with run("support-answer", db_path) as execution:
    with execution.span("retrieve-context", input={"query": "refund policy"}) as retrieval:
        documents = ["Refunds are available within 30 days of purchase."]
        retrieval.set_output({"documents": documents, "count": len(documents)})

    with execution.span(
        "compose-answer",
        input={"question": "Can I get a refund?"},
        component_id="file:examples/quickstart.py",
    ) as response:
        answer = f"Yes. {documents[0]}"
        response.set_output({"answer": answer, "source_count": len(documents)})

print(f"Recorded run {execution.run_id} in {db_path}")
