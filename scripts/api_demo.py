"""Use the running API from the terminal: log in, start an investigation, approve it.

  1) In one terminal:   python -m uvicorn app.main:app
  2) In a second one:   python -m scripts.api_demo
"""
import argparse
import getpass
import os
import sys
import time
from pathlib import Path

import httpx


def fail(message: str) -> None:
    print(f"\nERROR: {message}")
    raise SystemExit(1)


def show_error(response: httpx.Response) -> str:
    try:
        return f"HTTP {response.status_code}: {response.json().get('detail', response.text)}"
    except Exception:  # noqa: BLE001
        return f"HTTP {response.status_code}: {response.text[:300]}"


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--url", default="http://127.0.0.1:8000")
    parser.add_argument("--file", default="data/samples/sample_alert.txt")
    parser.add_argument("--title", default="API demo investigation")
    parser.add_argument("--wait", type=int, default=240, help="max seconds to wait for the agents")
    args = parser.parse_args()

    alert_text = Path(args.file).read_text(encoding="utf-8")
    client = httpx.Client(base_url=args.url, timeout=60)

    try:
        client.get("/health").raise_for_status()
    except Exception as exc:  # noqa: BLE001
        fail(f"Cannot reach the server at {args.url}. Is uvicorn running? ({type(exc).__name__})")

    email = input("Email: ").strip()
    password = os.environ.get("CYBERGUARD_PASSWORD") or getpass.getpass("Password (hidden): ")

    login = client.post("/auth/login", data={"username": email, "password": password})
    if login.status_code == 401:
        answer = input("Login failed. Create a NEW account with this email and password? [y/n]: ").strip().lower()
        if answer != "y":
            fail("Login failed. Use the email you registered with.")
        reg = client.post("/auth/register", json={"email": email, "password": password, "full_name": ""})
        if reg.status_code != 201:
            fail("Could not register. " + show_error(reg))
        print("Account created.")
        login = client.post("/auth/login", data={"username": email, "password": password})
    if login.status_code != 200:
        fail("Login problem. " + show_error(login))
    client.headers["Authorization"] = "Bearer " + login.json()["access_token"]
    print("Logged in.")

    created = client.post("/investigations", json={"title": args.title, "alert_text": alert_text})
    if created.status_code != 202:
        fail("Could not start the investigation. " + show_error(created))
    investigation_id = created.json()["id"]
    print(f"Investigation started: {investigation_id}")

    print("Waiting for the agents (this can take a while if Gemini is busy)...")
    last_status = None
    deadline = time.time() + args.wait
    detail: dict = {}
    while time.time() < deadline:
        response = client.get(f"/investigations/{investigation_id}")
        if response.status_code != 200:
            fail("Could not read the investigation. " + show_error(response))
        detail = response.json()
        if detail["status"] != last_status:
            last_status = detail["status"]
            print(f"  status: {last_status}")
        if detail["status"] != "running":
            break
        time.sleep(3)

    if detail.get("status") == "running":
        fail("Still running after the wait limit. Check the server terminal for errors.")
    if detail["status"] == "failed":
        fail("The investigation failed: " + str(detail.get("error_message")))

    print(f"\nSeverity: {detail['severity']}   Confidence (heuristic): {detail['confidence']}")
    print("\n" + detail["report_markdown"])

    if detail["status"] == "awaiting_approval":
        while True:
            choice = input("Approve this report? [a]pprove / [r]eject: ").strip().lower()
            if choice in {"a", "r"}:
                break
        comment = input("Comment (optional): ").strip()
        result = client.post(
            f"/investigations/{investigation_id}/approval",
            json={"decision": "approve" if choice == "a" else "reject", "comment": comment},
        )
        if result.status_code != 200:
            fail("Approval failed. " + show_error(result))
        final = result.json()
        print(f"\nFinal status: {final['status']}")
        print(final["report_markdown"].split("## Analyst decision")[-1])

        again = client.post(f"/investigations/{investigation_id}/approval", json={"decision": "approve"})
        print(f"Safety check - deciding a second time is refused: HTTP {again.status_code} (expected 409)")

    history = client.get("/investigations").json()
    print(f"\nYour investigation history now has {len(history)} entr{'y' if len(history) == 1 else 'ies'}.")


if __name__ == "__main__":
    sys.exit(main())