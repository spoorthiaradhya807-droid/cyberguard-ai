"""Shared helpers for the evaluation scripts: frozen-file check and result writing."""
import hashlib
import json
import platform
import sys
from datetime import datetime, timezone
from pathlib import Path

EVAL_DIR = Path(__file__).resolve().parent
FROZEN_FILE = EVAL_DIR / "FROZEN.sha256"
FROZEN_PATHS = ["data/attack_mapping_eval.json", "data/scenarios.json", "scoring.py", "TARGETS.md"]
RESULTS_DIR = EVAL_DIR / "results"


def sha256_of(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def current_hashes() -> dict[str, str]:
    return {name: sha256_of(EVAL_DIR / name) for name in FROZEN_PATHS}


def frozen_status() -> dict:
    """Do the data, scoring rules and targets still match the hashes recorded before the first run?"""
    if not FROZEN_FILE.is_file():
        return {"frozen": False, "matches": False, "note": "FROZEN.sha256 does not exist"}
    recorded = {}
    for line in FROZEN_FILE.read_text(encoding="utf-8").splitlines():
        if line.strip() and not line.startswith("#"):
            digest, name = line.split(maxsplit=1)
            recorded[name.strip()] = digest
    now = current_hashes()
    changed = [n for n in FROZEN_PATHS if recorded.get(n) != now[n]]
    return {"frozen": True, "matches": not changed, "changed_files": changed}


def result_path(name: str, attempt: int) -> Path:
    return RESULTS_DIR / f"{name}_attempt{attempt}.json"


def write_result(name: str, attempt: int, payload: dict) -> Path:
    """One file per (evaluation, attempt). Never overwrites: a re-run must be a new, declared attempt."""
    path = result_path(name, attempt)
    if path.exists():
        print(f"REFUSED: {path.name} already exists. A repeat run must use --attempt {attempt + 1}, "
              f"and the earlier attempt stays in the report.")
        sys.exit(2)
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    body = {
        "evaluation": name, "attempt": attempt,
        "run_at_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "frozen_check": frozen_status(), "python": platform.python_version(),
        **payload,
    }
    path.write_text(json.dumps(body, indent=2, ensure_ascii=False), encoding="utf-8")
    return path
