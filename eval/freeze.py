"""Record the hashes of the targets, data and scoring rules. Run ONCE, before the first evaluation.

    python -m eval.freeze
"""
import sys
from datetime import datetime, timezone

from eval.common import FROZEN_FILE, current_hashes


def main() -> None:
    if FROZEN_FILE.exists():
        print("FROZEN.sha256 already exists. It is not overwritten: that would defeat its purpose.")
        sys.exit(2)
    lines = [f"# Frozen {datetime.now(timezone.utc).isoformat(timespec='seconds')} - before any evaluation result"]
    lines += [f"{digest}  {name}" for name, digest in current_hashes().items()]
    FROZEN_FILE.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
