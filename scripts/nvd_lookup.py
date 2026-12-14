"""Check the NVD connection and see what the Vulnerability Research agent will receive.

Examples (PowerShell, from the project folder, venv active):
    python -m scripts.nvd_lookup CVE-2021-44228
    python -m scripts.nvd_lookup --software apache:log4j:2.14.1
"""
import argparse
import sys

from app.tools.nvd import NvdError, cvss_text, get_nvd_client, kev_text


def main() -> int:
    parser = argparse.ArgumentParser(description="Look up CVEs in the public NVD database.")
    parser.add_argument("cve_id", nargs="?", help="for example CVE-2021-44228")
    parser.add_argument("--software", help="vendor:product:version, for example apache:log4j:2.14.1")
    args = parser.parse_args()
    if not args.cve_id and not args.software:
        parser.error("give a CVE id or --software vendor:product:version")
    client = get_nvd_client()
    if client is None:
        print("NVD lookups are disabled (NVD_ENABLED=false).")
        return 1
    print("API key:", "set" if client.api_key else "not set (slower: about 6 seconds per request)")
    try:
        if args.cve_id:
            record = client.get_cve(args.cve_id)
            records, total = ([record] if record else []), None
        else:
            vendor, product, version = args.software.split(":")
            records, total = client.cves_for_software(vendor, product, version)
    except (NvdError, ValueError) as exc:
        print("FAILED:", exc)
        return 1
    if total is not None:
        print(f"NVD matched {total} CVE(s); showing the top {len(records)} (known-exploited first, then CVSS).")
    if not records:
        print("NVD returned no matching CVE.")
    for rec in records:
        print(f"\n{rec['id']}  {cvss_text(rec)}  |  {kev_text(rec)}  |  status {rec['status']}  |  published {rec['published']}")
        print("  CWE:", ", ".join(rec["cwes"]) or "none listed")
        print("  ", rec["description"][:300])
        print("  ", rec["url"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
