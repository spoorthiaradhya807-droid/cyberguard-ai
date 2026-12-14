from langgraph.graph import END, START, StateGraph

from app.agents.approval import make_finalize_node, make_human_approval_node
from app.agents.registry import WorkerSpec, default_workers
from app.agents.state import InvestigationState
from app.agents.supervisor import make_supervisor_node


def build_graph(llm, checkpointer, workers: dict[str, WorkerSpec] | None = None, max_steps: int = 12):
    """Hub-and-spoke graph: every agent reports back to the supervisor.

    supervisor -> (specialists ...) -> supervisor -> verification -> supervisor
               -> human_approval (PAUSES) -> finalize -> END
    """
    workers = workers or default_workers(llm)
    graph = StateGraph(InvestigationState)

    graph.add_node("supervisor", make_supervisor_node(llm, workers, max_steps))
    for name, spec in workers.items():
        graph.add_node(name, spec.node)
    graph.add_node("human_approval", make_human_approval_node())
    graph.add_node("finalize", make_finalize_node())

    graph.add_edge(START, "supervisor")
    routes = {name: name for name in workers}
    routes["human_approval"] = "human_approval"
    graph.add_conditional_edges("supervisor", lambda state: state["next_agent"], routes)
    for name in workers:
        graph.add_edge(name, "supervisor")
    graph.add_edge("human_approval", "finalize")
    graph.add_edge("finalize", END)

    return graph.compile(checkpointer=checkpointer)
