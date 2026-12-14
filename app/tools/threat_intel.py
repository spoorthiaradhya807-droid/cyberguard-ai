"""Threat-intelligence lookups against abuse.ch ThreatFox (https://threatfox.abuse.ch/api/).

Two rules protect the analyst's data:
1. select_lookups() decides, in code, which values may EVER be sent: only public IPs, plausible domains and
   MD5/SHA-256 hashes that really appear in the evidence. Nothing else (no logs, hosts, users, URLs).
2. The agent shows that exact list to a human and sends nothing until the human approves.
"""
import ipaddress
import logging
import re
import time
from functools import lru_cache

import httpx

from app.agents.state import normalize_text
from app.config import get_settings

logger = logging.getLogger(__name__)

THREATFOX_URL = "https://threatfox-api.abuse.ch/api/v1/"
MAX_LOOKUPS = 10
MAX_MATCHES_KEPT = 5
RETRY_STATUS = {429, 500, 502, 503, 504}
DOMAIN_RE = re.compile(r"^(?=.{4,253}$)([a-z0-9]([a-z0-9\-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$")
HASH_RE = re.compile(r"^(?:[a-f0-9]{32}|[a-f0-9]{64})$")
# Looks like a domain but is a file name, or is a name that exists only inside a private network.
FILE_LIKE_TLDS = {"exe", "dll", "sys", "ps1", "bat", "cmd", "vbs", "js", "jar", "msi", "scr", "lnk", "tmp", "log",
                  "txt", "doc", "docx", "xls", "xlsx", "pdf", "zip", "rar", "py", "sh", "ini", "dat", "bin", "evtx"}
PRIVATE_TLDS = {"local", "lan", "internal", "corp", "home", "localdomain", "localhost", "test", "example", "invalid",
                "intranet", "private"}


class ThreatIntelError(Exception):
    """ThreatFox could not be reached or gave an unusable answer."""


def _classify(item: dict) -> tuple[str | None, str, str | None]:
    """Returns (kind, value, reason_not_sent). kind is None when the value must not be sent."""
    kind = str(item.get("type", "")).lower()
    value = str(item.get("value", "")).strip()
    if kind == "ip":
        try:
            address = ipaddress.ip_address(value.strip("[]"))
        except ValueError:
            return None, value, "not a valid IP address"
        if not address.is_global:
            return None, value, "not a public routable address (private, reserved or documentation range)"
        return "ip", str(address), None
    if kind == "domain":
        domain = value.lower().rstrip(".")
        tld = domain.rsplit(".", 1)[-1]
        if not DOMAIN_RE.match(domain):
            return None, value, "not a valid domain name"
        if tld in FILE_LIKE_TLDS:
            return None, value, "looks like a file name, not a domain"
        if tld in PRIVATE_TLDS:
            return None, value, "private or reserved domain name"
        return "domain", domain, None
    if kind == "file_hash":
        digest = value.lower()
        if not HASH_RE.match(digest):
            return None, value, "only MD5 and SHA-256 hashes are supported"
        return "hash", digest, None
    if kind == "url":
        return None, value, "URL lookups are not supported (URLs can contain secrets)"
    return None, value, f"indicator type '{kind or 'unknown'}' is not looked up"


def select_lookups(indicators: list[dict], evidence: list[dict]) -> dict:
    """Pick the values that MAY be sent. Returns {"lookups": [{type, value}], "skipped": [{value, reason}]}."""
    haystack = " ".join(normalize_text(str(e.get("content", ""))) for e in evidence)
    lookups: list[dict] = []
    skipped: list[dict] = []
    seen: set[tuple[str, str]] = set()
    for item in indicators:
        if item.get("role") != "suspicious":
            continue
        kind, value, reason = _classify(item)
        if kind is None:
            skipped.append({"value": value[:200], "reason": reason})
            continue
        if normalize_text(value) not in haystack:  # a value the model invented never leaves the system
            skipped.append({"value": value[:200], "reason": "does not appear in the evidence"})
            continue
        if (kind, value) in seen:
            continue
        seen.add((kind, value))
        if len(lookups) >= MAX_LOOKUPS:
            skipped.append({"value": value, "reason": f"limit of {MAX_LOOKUPS} lookups per investigation"})
            continue
        lookups.append({"type": kind, "value": value})
    return {"lookups": lookups, "skipped": skipped}


def _parse_ioc(raw: dict) -> dict | None:
    if not isinstance(raw, dict) or not raw.get("ioc"):
        return None
    level = raw.get("confidence_level")
    return {
        "id": str(raw.get("id", "")), "ioc": str(raw["ioc"]), "ioc_type": raw.get("ioc_type"),
        "threat_type": raw.get("threat_type_desc") or raw.get("threat_type") or "unknown",
        "malware": raw.get("malware_printable") or raw.get("malware") or "unknown",
        "confidence_level": level if isinstance(level, int) else None,
        "first_seen": raw.get("first_seen"), "last_seen": raw.get("last_seen"),
        "tags": [str(t) for t in (raw.get("tags") or [])][:8] if isinstance(raw.get("tags"), list) else [],
        "url": f"https://threatfox.abuse.ch/ioc/{raw['id']}/" if raw.get("id") else "https://threatfox.abuse.ch/",
    }


def _same_indicator(kind: str, value: str, ioc: str) -> bool:
    ioc = ioc.lower().strip()
    if kind == "ip":  # ThreatFox stores IPs as ip:port
        return ioc == value or ioc.startswith(value + ":")
    return ioc == value


class ThreatFoxClient:
    def __init__(self, auth_key: str, timeout: float = 20, http: httpx.Client | None = None,
                 sleep=time.sleep, max_retries: int = 2, min_interval: float = 0.3):
        self.auth_key = auth_key.strip()
        self.timeout = timeout
        self.http = http or httpx.Client()
        self.sleep = sleep
        self.max_retries = max_retries
        self.min_interval = min_interval
        self._last = 0.0

    def search(self, kind: str, value: str) -> list[dict]:
        """Matching IOC records for this exact indicator (empty list = no match)."""
        body = {"query": "search_ioc", "search_term": value, "exact_match": kind != "ip"}
        problem = "unknown problem"
        for attempt in range(self.max_retries + 1):
            wait = self.min_interval - (time.monotonic() - self._last)
            if wait > 0:
                self.sleep(wait)
            self._last = time.monotonic()
            try:
                response = self.http.post(THREATFOX_URL, json=body, headers={"Auth-Key": self.auth_key},
                                          timeout=self.timeout)
            except httpx.HTTPError as exc:
                problem = f"network error ({type(exc).__name__})"
            else:
                if response.status_code in (401, 403):
                    raise ThreatIntelError("ThreatFox rejected the Auth-Key (check THREATFOX_AUTH_KEY).")
                if response.status_code == 200:
                    return self._records(kind, value, response)
                if response.status_code not in RETRY_STATUS:
                    raise ThreatIntelError(f"ThreatFox answered HTTP {response.status_code}.")
                problem = f"HTTP {response.status_code} (rate limit or temporary problem)"
            if attempt < self.max_retries:
                self.sleep(5 * (attempt + 1))
        raise ThreatIntelError(f"ThreatFox not available: {problem}.")

    @staticmethod
    def _records(kind: str, value: str, response: httpx.Response) -> list[dict]:
        try:
            data = response.json()
        except ValueError as exc:
            raise ThreatIntelError("ThreatFox returned something that is not JSON.") from exc
        if not isinstance(data, dict):
            raise ThreatIntelError("ThreatFox returned an unexpected answer.")
        status = data.get("query_status")
        if status == "no_result":
            return []
        if status != "ok":
            raise ThreatIntelError(f"ThreatFox answered query_status '{str(status)[:60]}'.")
        records = [r for r in (_parse_ioc(x) for x in data.get("data") or [] if isinstance(x, dict)) if r]
        records = [r for r in records if _same_indicator(kind, value, r["ioc"])]
        records.sort(key=lambda r: (r["confidence_level"] or 0, r["last_seen"] or ""), reverse=True)
        return records[:MAX_MATCHES_KEPT]


@lru_cache
def get_threatfox_client() -> ThreatFoxClient | None:
    settings = get_settings()
    if not settings.threatfox_enabled or not settings.threatfox_auth_key.strip():
        return None
    return ThreatFoxClient(settings.threatfox_auth_key, timeout=settings.threatfox_timeout)
