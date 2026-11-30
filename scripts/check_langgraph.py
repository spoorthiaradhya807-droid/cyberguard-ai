from typing import TypedDict

from langgraph.checkpoint.memory import InMemorySaver
from langgraph.graph import END, START, StateGraph
from langgraph.types import Command, interrupt


class DemoState(TypedDict):
    finding: str
    decision: str


def analyze(state: DemoState) -> dict:
    return {"finding": "Suspicious login burst from 203.0.113.7"}


def approval(state: DemoState) -> dict:
    decision = interrupt(
        {"question": "Approve this finding?", "finding": state["finding"]}
    )
    return {"decision": decision}


builder = StateGraph(DemoState)
builder.add_node("analyze", analyze)
builder.add_node("approval", approval)
builder.add_edge(START, "analyze")
builder.add_edge("analyze", "approval")
builder.add_edge("approval", END)
graph = builder.compile(checkpointer=InMemorySaver())

config = {"configurable": {"thread_id": "demo-1"}}

first = graph.invoke({"finding": "", "decision": ""}, config)
print("Paused with:", first.get("__interrupt__"))

final = graph.invoke(Command(resume="approved"), config)
print("Final state:", final)
