"""Download the official MITRE ATT&CK Enterprise data (STIX 2.1 JSON, about 55 MB).

Usage:  python -m scripts.download_attack

Source: https://github.com/mitre-attack/attack-stix-data
ATT&CK is (c) The MITRE Corporation. Read the terms of use at https://attack.mitre.org/resources/terms-of-use/
and credit "MITRE ATT&CK(R)" wherever you show its content.
"""
import sys
import urllib.request
from pathlib import Path

from app.rag.attack_loader import AttackDataError, parse_bundle

URL = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"
TARGET = Path("data/raw/mitre/enterprise-attack.json")
MIN_BYTES = 10_000_000  # the real file is far larger; a tiny file means an error page


def main() -> None:
    TARGET.parent.mkdir(parents=True, exist_ok=True)
    temp = TARGET.with_suffix(".part")
    print(f"Downloading {URL}")
    try:
        with urllib.request.urlopen(URL, timeout=120) as response, open(temp, "wb") as out:
            total = 0
            while chunk := response.read(1024 * 1024):
                out.write(chunk)
                total += len(chunk)
                print(f"\r  {total / 1_000_000:.1f} MB", end="", flush=True)
        print()
    except Exception as exc:  # noqa: BLE001
        temp.unlink(missing_ok=True)
        print(f"PROBLEM: download failed: {type(exc).__name__}: {exc}")
        sys.exit(1)
    if temp.stat().st_size < MIN_BYTES:
        print("PROBLEM: the file is too small to be the ATT&CK data. Delete it and try again.")
        temp.unlink(missing_ok=True)
        sys.exit(1)
    temp.replace(TARGET)
    try:
        meta, techniques = parse_bundle(TARGET)
    except AttackDataError as exc:
        print(f"PROBLEM: {exc}")
        sys.exit(1)
    print(f"Saved {TARGET}: {meta['name']} v{meta['version']}, {len(techniques)} active techniques "
          f"({meta['skipped_revoked_or_deprecated']} revoked/deprecated left out).")


if __name__ == "__main__":
    main()
