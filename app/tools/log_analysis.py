"""One entry point: raw upload bytes -> summary, detections, timeline and evidence."""
from app.tools.detections import build_evidence, build_summary, build_timeline, run_detections
from app.tools.log_parsers import parse_log


def decode_bytes(data: bytes) -> str:
    """Windows exports are often UTF-16; everything else is read as UTF-8."""
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data.decode("utf-16", errors="replace")
    return data.decode("utf-8-sig", errors="replace")


def analyze_log_bytes(data: bytes, filename: str = "", limit: int = 50_000) -> dict:
    parsed = parse_log(decode_bytes(data), filename=filename, limit=limit)
    detections = run_detections(parsed.events)
    summary = build_summary(parsed, detections)
    evidence = build_evidence(summary, detections)  # also sets each detection's evidence_id
    return {
        "summary": summary,
        "detections": [d.to_dict() for d in detections],
        "timeline": build_timeline(parsed.events, detections),
        "evidence": evidence,
    }
