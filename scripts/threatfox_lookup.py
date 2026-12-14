"""Check your ThreatFox Auth-Key and the connection. This SENDS the value you type to abuse.ch.

Examples (PowerShell, from the project folder, venv active):
    python -m scripts.threatfox_lookup ip 1.2.3.4
    python -m scripts.threatfox_lookup domain bad-example.net
    python -m scripts.threatfox_lookup hash <md5 or sha256>
"""
import argparse
import sys

from app.tools.threat_intel import ThreatIntelError, get_threatfox_client, select_lookups


def main() -> int:
    parser = argparse.ArgumentParser(description="Look up one indicator in ThreatFox (abuse.ch).")
    parser.add_argument("kind", choices=["ip", "domain", "hash"])
    parser.add_argument("value")
    args = parser.parse_args()
    client = get_threatfox_client()
    if client is None:
        print("ThreatFox is not configured. Put THREATFOX_AUTH_KEY=... in your .env file (key from https://auth.abuse.ch/).")
        return 1
    # The same safety rules the agent uses decide whether the value may be sent at all.
    kind = {"hash": "file_hash"}.get(args.kind, args.kind)
    check = select_lookups([{"type": kind, "value": args.value, "role": "suspicious"}],
                           [{"id": "E1", "content": args.value}])
    if not check["lookups"]:
        print("Not sent:", check["skipped"][0]["reason"])
        return 1
    item = check["lookups"][0]
    print(f"Sending {item['type']} {item['value']} to threatfox-api.abuse.ch ...")
    try:
        matches = client.search(item["type"], item["value"])
    except ThreatIntelError as exc:
        print("FAILED:", exc)
        return 1
    if not matches:
        print("No match. (ThreatFox returns only IOCs from about the last 6 months; no match does not mean safe.)")
    for m in matches:
        print(f"\n{m['ioc']}  {m['threat_type']}  malware: {m['malware']}  reporter confidence: {m['confidence_level']}%")
        print(f"  first seen {m['first_seen']}  last seen {m['last_seen']}  tags: {', '.join(m['tags']) or 'none'}")
        print("  ", m["url"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
