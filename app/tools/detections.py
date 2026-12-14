"""Detection rules in plain Python. No AI: the same logs always give the same detections.

Every rule is a simple, readable check with thresholds you can change below.
The AI agent later explains and prioritises these results; it cannot add or remove them.
"""
import ipaddress
import re
from collections import defaultdict
from dataclasses import asdict, dataclass, field
from datetime import datetime

from app.tools.log_parsers import LogEvent, ParseResult

# ---- thresholds (tune these for your environment) ----
BRUTE_FORCE_MIN_FAILURES = 10
SPRAY_MIN_DISTINCT_USERS = 5
SUCCESS_AFTER_MIN_FAILURES = 5
OFF_HOURS_START, OFF_HOURS_END = 0, 5  # 00:00-04:59 UTC
SUSPICIOUS_PORTS = {4444, 5555, 1337, 31337, 6666, 6667, 9001, 12345}
OFFICE_PARENTS = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "acrord32.exe", "msaccess.exe"}
SCRIPT_CHILDREN = {
    "powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe",
    "rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe",
}
ENCODED_PS = re.compile(r"(?:\s-(?:e|ec|enc|encodedcommand)\s+[A-Za-z0-9+/=]{8,})|frombase64string", re.I)
HIDDEN_WINDOW = re.compile(r"-w(?:indowstyle)?\s+hidden", re.I)

SEVERITY_ORDER = ["informational", "low", "medium", "high", "critical"]
MAX_DETECTIONS = 30
MAX_LINES_PER_DETECTION = 20
MAX_TIMELINE = 100
SAMPLE_LINES = 3
SAMPLE_CHARS = 300


def severity_rank(value: str | None) -> int:
    return SEVERITY_ORDER.index(value) if value in SEVERITY_ORDER else 0


def max_severity(*values: str | None) -> str | None:
    known = [v for v in values if v in SEVERITY_ORDER]
    return max(known, key=severity_rank) if known else None


@dataclass
class Detection:
    id: str
    rule: str
    severity: str
    title: str
    description: str
    event_count: int
    line_numbers: list[int]
    entities: dict
    first_seen: str | None = None
    last_seen: str | None = None
    samples: list[str] = field(default_factory=list)
    evidence_id: str | None = None

    def to_dict(self) -> dict:
        return asdict(self)


def _iso(value: datetime | None) -> str | None:
    return value.isoformat(timespec="seconds") + "Z" if value else None


_INTERNAL_NETS = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16",
    "::1/128", "fc00::/7", "fe80::/10",
)]


def _is_public(ip: str | None) -> bool:
    """True for addresses outside private/loopback/link-local ranges.

    Documentation ranges (203.0.113.x, 198.51.100.x) count as external so the sample data works.
    """
    try:
        addr = ipaddress.ip_address(ip) if ip else None
    except ValueError:
        return False
    if addr is None or addr.is_multicast or addr.is_unspecified:
        return False
    return not any(addr in net for net in _INTERNAL_NETS if net.version == addr.version)


def _base(name: str | None) -> str:
    return re.split(r"[\\/]", (name or "").strip())[-1].lower()


def _span(events: list[LogEvent]) -> tuple[str | None, str | None]:
    times = [e.timestamp for e in events if e.timestamp]
    return (_iso(min(times)), _iso(max(times))) if times else (None, None)


def _make(rule, severity, title, description, events, entities) -> Detection:
    first, last = _span(events)
    return Detection(
        id="",
        rule=rule,
        severity=severity,
        title=title,
        description=description,
        event_count=sum(e.count for e in events),
        line_numbers=sorted({e.line_no for e in events})[:MAX_LINES_PER_DETECTION],
        entities={k: v for k, v in entities.items() if v},
        first_seen=first,
        last_seen=last,
        samples=[e.raw[:SAMPLE_CHARS] for e in events[:SAMPLE_LINES]],
    )


def _earliest(events: list[LogEvent]) -> LogEvent:
    return min(events, key=lambda e: (e.timestamp is None, e.timestamp or datetime.max, e.line_no))


def run_detections(events: list[LogEvent]) -> list[Detection]:
    found: list[Detection] = []
    failures = [e for e in events if e.action == "auth_failure"]
    successes = [e for e in events if e.action == "auth_success"]

    # 1) Brute force: many failures from one source address (or against one user if no address).
    groups: dict[tuple, list[LogEvent]] = defaultdict(list)
    for e in failures:
        groups[("ip", e.src_ip) if e.src_ip else ("user", e.user)].append(e)
    brute_sources: dict[str, list[LogEvent]] = {}
    for (kind, key), group in groups.items():
        total = sum(e.count for e in group)
        if key and total >= BRUTE_FORCE_MIN_FAILURES:
            users = sorted({e.user for e in group if e.user})
            who = f"{key}" if kind == "ip" else f"user {key}"
            found.append(_make(
                "brute_force", "high" if total >= 3 * BRUTE_FORCE_MIN_FAILURES else "medium",
                f"Repeated failed logons ({total}) from {who}",
                f"{total} failed logon attempts were recorded from {who}"
                + (f" against {', '.join(users[:5])}" if users else "") + ".",
                group, {"src_ip": key if kind == "ip" else None, "users": users[:10]},
            ))
            if kind == "ip":
                brute_sources[key] = group

    # 2) Password spray: one source tries many different accounts.
    by_ip: dict[str, list[LogEvent]] = defaultdict(list)
    for e in failures + [e for e in events if e.action == "other" and e.src_ip and e.user]:
        if e.src_ip:
            by_ip[e.src_ip].append(e)
    for ip, group in by_ip.items():
        users = sorted({e.user for e in group if e.user})
        if len(users) >= SPRAY_MIN_DISTINCT_USERS:
            found.append(_make(
                "password_spray", "high", f"{ip} tried {len(users)} different accounts",
                f"Source {ip} attempted logons for {len(users)} distinct accounts, which is typical of password spraying.",
                group, {"src_ip": ip, "users": users[:10]},
            ))

    # 3) Success after failures: the most important brute-force follow-up.
    for s in successes:
        if not s.user:
            continue
        prior = [
            f for f in failures
            if f.user == s.user and (not s.src_ip or not f.src_ip or f.src_ip == s.src_ip)
            and (f.timestamp is None or s.timestamp is None or f.timestamp <= s.timestamp)
            and f.line_no <= s.line_no
        ]
        total = sum(f.count for f in prior)
        if total >= SUCCESS_AFTER_MIN_FAILURES:
            found.append(_make(
                "success_after_failures", "critical" if s.src_ip and _is_public(s.src_ip) else "high",
                f"Successful logon for {s.user} after {total} failures",
                f"User {s.user} logged on successfully"
                + (f" from {s.src_ip}" if s.src_ip else "") + f" after {total} earlier failed attempts.",
                prior + [s], {"user": s.user, "src_ip": s.src_ip, "host": s.host},
            ))

    # 4) Successful logon at unusual hours (UTC).
    off = [s for s in successes if s.timestamp and OFF_HOURS_START <= s.timestamp.hour < OFF_HOURS_END]
    if off:
        users = sorted({s.user for s in off if s.user})
        found.append(_make(
            "off_hours_logon", "low", f"{len(off)} successful logon(s) between 00:00 and 05:00 UTC",
            "Successful logons happened at unusual hours (UTC). This is only a weak signal on its own.",
            off, {"users": users[:10]},
        ))

    # 5) Process chains: Office app launching a shell or script host.
    chains = [
        e for e in events if e.action == "process_start"
        and _base(e.parent_process) in OFFICE_PARENTS and _base(e.process) in SCRIPT_CHILDREN
    ]
    if chains:
        first = _earliest(chains)
        found.append(_make(
            "office_spawns_shell", "high",
            f"{_base(first.parent_process)} launched {_base(first.process)}",
            "An Office or document application started a command interpreter or script host, "
            "a common sign of a malicious document.",
            chains, {"host": first.host, "user": first.user,
                     "parent_process": _base(first.parent_process), "process": _base(first.process)},
        ))

    # 6) Encoded or hidden PowerShell command lines.
    encoded = [
        e for e in events if e.action == "process_start" and e.command_line
        and (ENCODED_PS.search(e.command_line) or
             (HIDDEN_WINDOW.search(e.command_line) and "powershell" in e.command_line.lower()))
    ]
    if encoded:
        first = _earliest(encoded)
        found.append(_make(
            "encoded_powershell", "high", "PowerShell with encoded or hidden-window arguments",
            "A PowerShell command line used encoded content or a hidden window, which attackers use to hide activity.",
            encoded, {"host": first.host, "user": first.user, "command_line": first.command_line[:300]},
        ))

    # 7) Outbound connections to unusual ports on public addresses.
    out = [
        e for e in events if e.action == "network_connection"
        and e.dst_port in SUSPICIOUS_PORTS and (e.dst_ip is None or _is_public(e.dst_ip))
    ]
    if out:
        first = _earliest(out)
        found.append(_make(
            "unusual_outbound", "high" if _is_public(first.dst_ip) else "medium",
            f"Outbound connection to {first.dst_ip}:{first.dst_port}",
            "A host connected to a public address on a port often used by remote-access tools.",
            out, {"host": first.host, "dst_ip": first.dst_ip, "dst_port": first.dst_port},
        ))

    # 8) Single-event rules.
    for action, rule, severity, title, text in [
        ("log_cleared", "log_cleared", "high", "Audit log cleared",
         "An audit log was cleared, which is often done to hide activity."),
        ("account_created", "account_created", "medium", "New user account created",
         "A new account was created. Confirm it was authorised."),
        ("group_member_added", "group_membership_change", "medium", "Group membership changed",
         "An account was added to a security group. Confirm it was authorised."),
        ("service_installed", "service_installed", "medium", "New service installed",
         "A service was installed, a common persistence method."),
        ("scheduled_task_created", "scheduled_task_created", "medium", "Scheduled task created",
         "A scheduled task was created, a common persistence method."),
    ]:
        group = [e for e in events if e.action == action]
        if group:
            first = _earliest(group)
            found.append(_make(rule, severity, title, text, group,
                               {"host": first.host, "user": first.user}))

    found.sort(key=lambda d: (-severity_rank(d.severity), d.first_seen or "~", d.rule))
    found = found[:MAX_DETECTIONS]
    for i, d in enumerate(found, start=1):
        d.id = f"D{i}"
    return found


def build_summary(parsed: ParseResult, detections: list[Detection]) -> dict:
    events = parsed.events
    actions: dict[str, int] = defaultdict(int)
    for e in events:
        actions[e.action] += e.count
    times = [e.timestamp for e in events if e.timestamp]
    return {
        "format": parsed.format,
        "total_lines": parsed.total_lines,
        "events_parsed": len(events),
        "truncated": parsed.truncated,
        "first_event": _iso(min(times)) if times else None,
        "last_event": _iso(max(times)) if times else None,
        "action_counts": dict(sorted(actions.items())),
        "detections": len(detections),
        "notes": parsed.notes,
    }


def build_timeline(events: list[LogEvent], detections: list[Detection]) -> list[dict]:
    """Key events in time order. Failed logons are collapsed into one row per detection."""
    by_line: dict[int, list[Detection]] = defaultdict(list)
    for d in detections:
        for line in d.line_numbers:
            by_line[line].append(d)
    rows: list[dict] = []
    used: set[tuple[str, str]] = set()
    for e in events:
        for d in by_line.get(e.line_no, []):
            if e.action == "auth_failure":
                key = (d.id, "failures")
                if key in used:
                    continue
                used.add(key)
                text = f"Failed logons begin ({d.event_count} total in detection {d.id})"
            else:
                text = f"{e.action}: {e.raw[:140]}"
            rows.append({
                "time": _iso(e.timestamp), "line": e.line_no,
                "detection_id": d.id, "rule": d.rule, "text": text,
            })
    rows.sort(key=lambda r: (r["time"] is None, r["time"] or "", r["line"]))
    return rows[:MAX_TIMELINE]


def build_evidence(summary: dict, detections: list[Detection], start_index: int = 2) -> list[dict]:
    """Evidence records created by CODE. Content includes the exact values findings may quote."""
    evidence = [{
        "id": f"E{start_index}", "source": "log_parser", "kind": "log_summary",
        "content": (
            f"Parsed {summary['events_parsed']} events from {summary['total_lines']} lines "
            f"(format {summary['format']}). Range {summary['first_event']} to {summary['last_event']}. "
            f"Event counts: {summary['action_counts']}. Detections: {summary['detections']}."
            + (" The file was truncated at the event limit." if summary["truncated"] else "")
        ),
    }]
    for i, d in enumerate(detections, start=start_index + 1):
        d.evidence_id = f"E{i}"
        entities = "; ".join(f"{k}={v}" for k, v in d.entities.items())
        samples = " | ".join(d.samples)
        evidence.append({
            "id": d.evidence_id, "source": "log_detection", "kind": d.rule,
            "content": (
                f"[{d.id}] rule={d.rule} severity={d.severity}. {d.description} "
                f"Events={d.event_count}. Lines={d.line_numbers}. "
                f"First={d.first_seen} Last={d.last_seen}. Entities: {entities}. Sample lines: {samples}"
            ),
        })
    return evidence
