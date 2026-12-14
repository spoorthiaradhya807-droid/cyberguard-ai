"""Turn raw log text into normalized events. Standard library only; no AI involved.

Supported: syslog/auth.log (SSH, sudo, useradd), JSON array / JSON lines (Windows event
exports and similar), CSV with a header row, and generic text lines (key=value pairs and
plain sentences such as an analyst's pasted alert).
"""
import csv
import io
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone

MAX_LINE_CHARS = 2000

# Windows Security / System event IDs we understand.
EVENT_ID_ACTIONS = {
    "4625": "auth_failure",
    "4624": "auth_success",
    "4688": "process_start",
    "4720": "account_created",
    "4728": "group_member_added",
    "4732": "group_member_added",
    "4756": "group_member_added",
    "4698": "scheduled_task_created",
    "7045": "service_installed",
    "1102": "log_cleared",
    "4672": "privilege_use",
}

ALIASES = {
    "timestamp": ["timestamp", "time", "timecreated", "@timestamp", "systemtime", "eventtime",
                  "datetime", "date", "utctime", "time_created"],
    "event_id": ["eventid", "event_id", "eventcode"],
    "host": ["computer", "computername", "host", "hostname", "machine"],
    "user": ["targetusername", "username", "user", "account", "accountname", "subjectusername"],
    "src_ip": ["ipaddress", "sourceip", "sourcenetworkaddress", "src_ip", "srcip", "source_ip",
               "clientip", "remoteip", "src"],
    "dst_ip": ["destinationip", "destip", "dst_ip", "dstip", "destination_ip", "destinationaddress"],
    "dst_port": ["destinationport", "destport", "dst_port", "dstport", "destination_port"],
    "process": ["newprocessname", "image", "process", "processname", "exe"],
    "parent_process": ["parentprocessname", "parentimage", "parent_process", "parentprocess",
                       "creatorprocessname"],
    "command_line": ["commandline", "cmdline", "command_line", "processcommandline"],
}

IP_RE = r"(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F:]{3,39})"
SYSLOG_RE = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+"
    r"(?P<proc>[\w\-\./]+)(?:\[\d+\])?:\s+(?P<msg>.*)$"
)
FAILED_PW = re.compile(rf"Failed (?:password|publickey) for (?:invalid user )?(?P<user>\S+) from (?P<ip>{IP_RE}) port \d+")
ACCEPTED = re.compile(rf"Accepted (?:password|publickey|keyboard-interactive/pam) for (?P<user>\S+) from (?P<ip>{IP_RE}) port \d+")
INVALID_USER = re.compile(rf"Invalid user (?P<user>\S+) from (?P<ip>{IP_RE})")
SUDO = re.compile(r"^\s*(?P<user>\S+)\s*:\s.*COMMAND=(?P<cmd>.*)$")
USERADD = re.compile(r"new user: name=(?P<user>[^,\s]+)")

SPAWNED = re.compile(r"(?P<parent>\S+\.exe)\s+spawned\s+(?P<child>\S+\.exe)(?P<args>.*)", re.I)
OUTBOUND = re.compile(rf"outbound connection(?: from (?P<src>\S+))? to (?P<ip>{IP_RE}):(?P<port>\d{{1,5}})", re.I)
FROM_IP = re.compile(r"\bfrom (?P<ip>\d{1,3}(?:\.\d{1,3}){3})")
FOR_USER = re.compile(r"\bfor (?:user )?(?P<user>[\w\.\-\\$@]+) from ", re.I)
KV = re.compile(r"(\w+)=(\S+)")
MULTIPLIER = re.compile(r"\bx(\d{1,6})\b")


@dataclass
class LogEvent:
    line_no: int
    raw: str
    timestamp: datetime | None = None
    ts_inferred: bool = False
    host: str | None = None
    user: str | None = None
    src_ip: str | None = None
    dst_ip: str | None = None
    dst_port: int | None = None
    event_id: str | None = None
    action: str = "other"
    process: str | None = None
    parent_process: str | None = None
    command_line: str | None = None
    count: int = 1


@dataclass
class ParseResult:
    format: str
    events: list[LogEvent]
    total_lines: int
    truncated: bool = False
    notes: list[str] = field(default_factory=list)


def parse_timestamp(value, assumed_year: int | None = None) -> datetime | None:
    """Return a naive UTC datetime. Times without a timezone are treated as UTC."""
    if value is None:
        return None
    try:
        text = re.sub(r"\s+", " ", str(value).strip())
        if not text:
            return None
        if re.fullmatch(r"\d{10,13}(\.\d+)?", text):
            number = float(text)
            if number > 1e12:
                number /= 1000.0
            return datetime.fromtimestamp(number, tz=timezone.utc).replace(tzinfo=None)
        text = re.sub(r"(\.\d{6})\d+", r"\1", text)  # Windows writes 7+ fractional digits
        try:
            parsed = datetime.fromisoformat(text)
        except ValueError:
            parsed = None
            year = assumed_year or datetime.now(timezone.utc).year
            for fmt in ("%Y %b %d %H:%M:%S", "%m/%d/%Y %I:%M:%S %p", "%d/%b/%Y:%H:%M:%S"):
                candidate = f"{year} {text}" if fmt.startswith("%Y") else text
                try:
                    parsed = datetime.strptime(candidate, fmt)
                    break
                except ValueError:
                    continue
            if parsed is None:
                return None
        if parsed.tzinfo is not None:
            parsed = parsed.astimezone(timezone.utc).replace(tzinfo=None)
        return parsed
    except (ValueError, OverflowError, OSError):
        return None


def _flatten(obj, out: dict, prefix: str = "", depth: int = 0) -> None:
    if depth > 6:
        return
    if isinstance(obj, dict):
        for key, value in obj.items():
            _flatten(value, out, f"{prefix}{key}.", depth + 1)
    elif isinstance(obj, list):
        for i, value in enumerate(obj[:20]):
            _flatten(value, out, f"{prefix}{i}.", depth + 1)
    else:
        leaf = prefix.rstrip(".").split(".")[-1].lower()
        out.setdefault(leaf, obj)


def _pick(flat: dict, names):
    for name in names:
        value = flat.get(name)
        if value not in (None, "", "-"):
            return value
    return None


def _str(value) -> str | None:
    return None if value is None else str(value).strip()[:500]


def _to_int(value) -> int | None:
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


def _event_from_record(record: dict, line_no: int, raw: str, assumed_year: int | None) -> LogEvent:
    flat: dict = {}
    _flatten(record, flat)
    flat = {str(k).lower(): v for k, v in flat.items()}
    event_id = _pick(flat, ALIASES["event_id"])
    event_id = str(event_id).strip() if event_id is not None else None
    event = LogEvent(
        line_no=line_no,
        raw=raw[:MAX_LINE_CHARS],
        timestamp=parse_timestamp(_pick(flat, ALIASES["timestamp"]), assumed_year),
        host=_str(_pick(flat, ALIASES["host"])),
        user=_str(_pick(flat, ALIASES["user"])),
        src_ip=_str(_pick(flat, ALIASES["src_ip"])),
        dst_ip=_str(_pick(flat, ALIASES["dst_ip"])),
        dst_port=_to_int(_pick(flat, ALIASES["dst_port"])),
        event_id=event_id,
        process=_str(_pick(flat, ALIASES["process"])),
        parent_process=_str(_pick(flat, ALIASES["parent_process"])),
        command_line=_str(_pick(flat, ALIASES["command_line"])),
    )
    event.action = EVENT_ID_ACTIONS.get(event_id or "", "other")
    if event.action == "other" and event_id == "1" and (event.process or event.command_line):
        event.action = "process_start"  # Sysmon process creation
    if event.action == "other" and event_id == "3" and event.dst_ip:
        event.action = "network_connection"  # Sysmon network connection
    if event.src_ip in {"-", "::1", "127.0.0.1"}:
        event.src_ip = None
    return event


def _classify_text(event: LogEvent, text: str) -> None:
    """Fill action and fields from free text (used for generic lines)."""
    lower = text.lower()
    spawned = SPAWNED.search(text)
    outbound = OUTBOUND.search(text)
    if event.action == "other":
        if spawned:
            event.action = "process_start"
            event.parent_process = spawned.group("parent").split("=")[-1]
            event.process = spawned.group("child")
            event.command_line = (spawned.group("child") + spawned.group("args")).strip()
        elif outbound:
            event.action = "network_connection"
            event.dst_ip = outbound.group("ip")
            event.dst_port = int(outbound.group("port"))
            if outbound.group("src"):
                event.host = event.host or outbound.group("src")
        elif re.search(r"failed (?:logon|login|password)|authentication fail|logon failure", lower):
            event.action = "auth_failure"
        elif re.search(r"successful (?:logon|login)|logon success|accepted (?:password|publickey)", lower):
            event.action = "auth_success"
        elif "audit log" in lower and "clear" in lower:
            event.action = "log_cleared"
    if event.action in {"auth_failure", "auth_success"}:
        ip = FROM_IP.search(text)
        if ip and not event.src_ip:
            event.src_ip = ip.group("ip")
        who = FOR_USER.search(text)
        if who and not event.user:
            event.user = who.group("user")
        if event.action == "auth_failure":
            multiplier = MULTIPLIER.search(text)
            if multiplier:
                event.count = max(1, min(int(multiplier.group(1)), 1_000_000))


def _parse_syslog_line(line: str, line_no: int, assumed_year: int) -> LogEvent | None:
    match = SYSLOG_RE.match(line)
    if not match:
        return None
    event = LogEvent(
        line_no=line_no,
        raw=line[:MAX_LINE_CHARS],
        timestamp=parse_timestamp(f"{match['mon']} {match['day']} {match['time']}", assumed_year),
        host=match["host"],
    )
    message, proc = match["msg"], match["proc"].lower()
    if (m := FAILED_PW.search(message)):
        event.action, event.user, event.src_ip = "auth_failure", m["user"], m["ip"]
    elif (m := ACCEPTED.search(message)):
        event.action, event.user, event.src_ip = "auth_success", m["user"], m["ip"]
    elif (m := INVALID_USER.search(message)):
        event.user, event.src_ip = m["user"], m["ip"]  # recorded, but not counted as a failure
    elif proc == "sudo" and (m := SUDO.match(message)):
        event.action, event.user, event.process, event.command_line = "sudo", m["user"], "sudo", m["cmd"].strip()
    elif proc == "useradd" and (m := USERADD.search(message)):
        event.action, event.user = "account_created", m["user"]
    return event


def _parse_generic_line(line: str, line_no: int, context: dict, assumed_year: int) -> LogEvent:
    event = LogEvent(line_no=line_no, raw=line[:MAX_LINE_CHARS])
    first = line.split(None, 1)[0] if line.strip() else ""
    event.timestamp = parse_timestamp(first, assumed_year)
    flat = {k.lower(): v.strip(",;") for k, v in KV.findall(line)}
    event.host = _str(_pick(flat, ALIASES["host"])) or context.get("host")
    event.user = _str(_pick(flat, ALIASES["user"])) or context.get("user")
    event.src_ip = _str(_pick(flat, ALIASES["src_ip"]))
    event_id = _pick(flat, ALIASES["event_id"])
    if event_id is not None:
        event.event_id = str(event_id)
        event.action = EVENT_ID_ACTIONS.get(event.event_id, "other")
    _classify_text(event, line)
    if event.timestamp is None and context.get("timestamp") is not None:
        event.timestamp, event.ts_inferred = context["timestamp"], True
    return event


def _from_json(text: str, limit: int):
    records: list[tuple[int, dict, str]] = []
    try:
        data = json.loads(text)
        items = data if isinstance(data, list) else data.get("events") or data.get("records") or [data]
        for i, item in enumerate(items[:limit], start=1):
            if isinstance(item, dict):
                records.append((i, item, json.dumps(item, ensure_ascii=False)))
        return "json", records, len(items)
    except (ValueError, RecursionError, AttributeError):
        pass
    lines = text.splitlines()
    parsed_ok = nonempty = 0
    for i, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        nonempty += 1
        try:
            item = json.loads(line)
        except (ValueError, RecursionError):
            continue
        if isinstance(item, dict) and len(records) < limit:
            records.append((i, item, line))
            parsed_ok += 1
    if nonempty and parsed_ok / nonempty >= 0.5:
        return "jsonl", records, len(lines)
    return None, [], len(lines)


def _looks_like_csv(first_line: str) -> bool:
    cells = [c.strip().lower().strip('"') for c in first_line.split(",")]
    known = {name for names in ALIASES.values() for name in names}
    return len(cells) >= 3 and sum(1 for c in cells if c in known) >= 2


def _tz_note(notes: list[str]) -> list[str]:
    return notes + ["Timestamps without a timezone are treated as UTC."]


def parse_log(text: str, filename: str = "", assumed_year: int | None = None, limit: int = 50_000) -> ParseResult:
    text = text.lstrip("﻿")
    year = assumed_year or datetime.now(timezone.utc).year
    notes: list[str] = []

    if text.lstrip()[:1] in {"[", "{"}:
        fmt, records, total = _from_json(text, limit)
        if fmt:
            events = [_event_from_record(rec, n, raw, year) for n, rec, raw in records]
            return ParseResult(fmt, events, total, truncated=total > limit, notes=_tz_note(notes))

    lines = text.splitlines()
    first = next((ln for ln in lines if ln.strip()), "")

    if first and _looks_like_csv(first):
        try:
            reader = csv.DictReader(io.StringIO(text))
            events = []
            for i, row in enumerate(reader, start=2):
                if len(events) >= limit:
                    break
                events.append(_event_from_record(row, i, ",".join(str(v) for v in row.values()), year))
            return ParseResult("csv", events, len(lines), truncated=len(events) >= limit, notes=_tz_note(notes))
        except csv.Error:
            notes.append("CSV parsing failed; treated as plain text.")

    sample = [ln[:MAX_LINE_CHARS] for ln in lines if ln.strip()][:50]
    syslog_hits = sum(1 for ln in sample if SYSLOG_RE.match(ln))
    if sample and syslog_hits / len(sample) >= 0.3:
        notes.append(f"Syslog timestamps have no year; {year} was assumed.")
        events, truncated = [], False
        for i, line in enumerate(lines, start=1):
            if not line.strip():
                continue
            if len(events) >= limit:
                truncated = True
                break
            ev = _parse_syslog_line(line[:MAX_LINE_CHARS], i, year)
            if ev:
                events.append(ev)
        return ParseResult("syslog", events, len(lines), truncated, _tz_note(notes))

    events, context, truncated = [], {}, False
    for i, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        if len(events) >= limit:
            truncated = True
            break
        ev = _parse_generic_line(line[:MAX_LINE_CHARS], i, context, year)
        events.append(ev)
        if ev.timestamp is not None and not ev.ts_inferred:
            context["timestamp"] = ev.timestamp
        if ev.host:
            context["host"] = ev.host
        if ev.user:
            context["user"] = ev.user
    if any(e.ts_inferred for e in events):
        notes.append("Some lines had no timestamp; the previous line's time was used.")
    return ParseResult("text", events, len(lines), truncated, _tz_note(notes))
