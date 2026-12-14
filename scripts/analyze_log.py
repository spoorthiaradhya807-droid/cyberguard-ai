"""Run the parsers and detection rules on a log file. No AI, no database, no internet.

Usage:  python -m scripts.analyze_log data/samples/auth.log
"""
import sys
from pathlib import Path

from app.tools.log_analysis import analyze_log_bytes


def main() -> None:
    path = Path(sys.argv[1] if len(sys.argv) > 1 else "data/samples/sample_alert.txt")
    result = analyze_log_bytes(path.read_bytes(), path.name)
    s = result["summary"]
    print(f"File: {path}  format={s['format']}  events={s['events_parsed']}  lines={s['total_lines']}")
    print(f"Range: {s['first_event']} -> {s['last_event']}")
    for note in s["notes"]:
        print(f"Note: {note}")
    print(f"\nDetections ({len(result['detections'])}):")
    for d in result["detections"]:
        print(f"  {d['id']:<4}{d['severity']:<9}{d['rule']:<24}{d['title']}  (lines {d['line_numbers'][:6]})")
    print("\nTimeline:")
    for row in result["timeline"][:25]:
        print(f"  {row['time'] or '-':<22}{row['detection_id']:<4}{row['text'][:90]}")


if __name__ == "__main__":
    main()
