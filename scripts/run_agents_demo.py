"""Run the agent workflow in the terminal, with human approval, without the API or database.

  python -m scripts.run_agents_demo --fake     (no Gemini calls, checks the plumbing)
  python -m scripts.run_agents_demo            (real Gemini, uses about 3 model calls)
"""
import argparse
from pathlib import Path

from langgraph.checkpoint.memory import InMemorySaver
from langgraph.types import Command

from app.agents.graph import build_graph
from app.agents.state import initial_state
from app.config import get_settings


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--file", default="data/samples/sample_alert.txt")
    parser.add_argument("--fake", action="store_true", help="use a fake model (no API calls)")
    args = parser.parse_args()

    settings = get_settings()
    if args.fake:
        from tests.fakes import FakeLLM

        llm = FakeLLM()
        print("[using FAKE model - no Gemini calls]")
    else:
        if not settings.google_api_key:
            raise SystemExit("GOOGLE_API_KEY is empty. Check your .env file.")
        from app.llm import get_agent_llm

        llm = get_agent_llm()
        print(f"[using Gemini model: {settings.gemini_model}, backup: {settings.gemini_fallback_model or 'none'}]")

    alert_text = Path(args.file).read_text(encoding="utf-8")
    graph = build_graph(llm, InMemorySaver(), max_steps=settings.max_agent_steps)
    config = {"configurable": {"thread_id": "demo"}}

    print("\nRunning agents...\n")
    graph.invoke(initial_state("demo", "Demo investigation", alert_text), config)
    snapshot = graph.get_state(config)
    values = snapshot.values

    print("=== Agent activity ===")
    for entry in values["trace"]:
        print(f"  {entry['agent']:<24} {entry['summary']}")

    check = values["verification"]
    print("\n=== Verification ===")
    print(f"  supported {len(check['supported'])}/{check['checked']}, "
          f"confidence (heuristic) {check['overall_confidence']}")
    for item in check["unsupported"]:
        print(f"  UNSUPPORTED {item['id']}: {item['reason']}")

    print("\n=== Draft report ===\n")
    print(values["report_markdown"])

    print(f"Workflow is paused before: {snapshot.next}")
    while True:
        answer = input("Approve this report? [a]pprove / [r]eject: ").strip().lower()
        if answer in {"a", "r"}:
            break
    comment = input("Comment (optional): ").strip()
    graph.invoke(
        Command(resume={"decision": "approve" if answer == "a" else "reject",
                        "comment": comment, "decided_by": "terminal"}),
        config,
    )
    final = graph.get_state(config).values
    print(f"\nFinal status: {final['status']}")
    print(final["report_markdown"].split("## Analyst decision")[-1])


if __name__ == "__main__":
    main()
