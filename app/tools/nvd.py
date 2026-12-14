"""Client for the public NVD CVE API 2.0 (https://services.nvd.nist.gov/rest/json/cves/2.0).

Only CVE ids and product names are sent to NVD. Answers are cached on disk, and a failure
raises NvdError so the agent can report it instead of inventing results.
"""
import hashlib
import json
import logging
import re
import time
from functools import lru_cache
from pathlib import Path
from urllib.parse import quote

import httpx

from app.config import get_settings

logger = logging.getLogger(__name__)

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
# One software item per line, written exactly like:  software: apache:log4j:2.14.1   (vendor:product:version)
SOFTWARE_RE = re.compile(
    r"^[ \t]*software[ \t]*:[ \t]*([a-z0-9][a-z0-9_.\-]*):([a-z0-9][a-z0-9_.\-]*):([a-z0-9][a-z0-9_.\-]*)[ \t]*$",
    re.IGNORECASE | re.MULTILINE,
)
MAX_CVE_IDS = 10
MAX_SOFTWARE = 5
RETRY_STATUS = {403, 429, 500, 502, 503, 504}  # NVD answers 403 when you go over the rate limit


class NvdError(Exception):
    """NVD could not be reached or gave an unusable answer."""


def extract_targets(text: str) -> dict:
    """What to look up, taken only from the analyst's alert text, with hard limits."""
    cve_ids: list[str] = []
    for match in CVE_RE.findall(text or ""):
        cid = match.upper()
        if cid not in cve_ids:
            cve_ids.append(cid)
    software: list[dict] = []
    for vendor, product, version in SOFTWARE_RE.findall(text or ""):
        item = {"vendor": vendor.lower(), "product": product.lower(), "version": version.lower()}
        if item not in software:
            software.append(item)
    return {"cve_ids": cve_ids[:MAX_CVE_IDS], "software": software[:MAX_SOFTWARE]}


def parse_cve(cve: dict) -> dict | None:
    """Turn one NVD 'cve' object into a small, flat record. Missing fields are tolerated."""
    cid = cve.get("id")
    if not isinstance(cid, str) or not CVE_RE.fullmatch(cid):
        return None
    description = next(
        (d.get("value", "") for d in cve.get("descriptions") or [] if d.get("lang") == "en"), ""
    )
    metrics = cve.get("metrics") or {}
    cvss = None
    for key, version in (("cvssMetricV31", "3.1"), ("cvssMetricV40", "4.0"),
                         ("cvssMetricV30", "3.0"), ("cvssMetricV2", "2.0")):
        items = metrics.get(key) or []
        if not items:
            continue
        item = next((i for i in items if i.get("type") == "Primary"), items[0])
        data = item.get("cvssData") or {}
        score = data.get("baseScore")
        if isinstance(score, (int, float)):
            cvss = {
                "version": version, "score": float(score),
                "severity": str(data.get("baseSeverity") or item.get("baseSeverity") or "").upper() or None,
                "vector": data.get("vectorString"),
            }
            break
    kev = None
    if cve.get("cisaExploitAdd"):
        kev = {"added": cve.get("cisaExploitAdd"), "due": cve.get("cisaActionDue"),
               "name": cve.get("cisaVulnerabilityName")}
    cwes = sorted({
        d.get("value") for w in cve.get("weaknesses") or [] for d in w.get("description") or []
        if str(d.get("value", "")).startswith("CWE-")
    })
    return {
        "id": cid.upper(), "status": cve.get("vulnStatus") or "unknown",
        "published": cve.get("published"), "description": description.strip(),
        "cvss": cvss, "kev": kev, "cwes": cwes,
        "url": f"https://nvd.nist.gov/vuln/detail/{cid.upper()}",
    }


def rank_key(record: dict):
    """Known-exploited first, then higher CVSS, then newer."""
    cvss = record["cvss"]["score"] if record.get("cvss") else -1.0
    return (record.get("kev") is not None, cvss, record.get("published") or "")


def cvss_text(record: dict) -> str:
    cvss = record.get("cvss")
    if not cvss:
        return "CVSS: not scored"
    return f"CVSS v{cvss['version']}: {cvss['score']} {cvss['severity'] or ''}".strip()


def kev_text(record: dict) -> str:
    kev = record.get("kev")
    return f"CISA KEV: listed (added {kev['added']})" if kev else "CISA KEV: not listed"


class NvdClient:
    def __init__(self, api_key: str = "", cache_dir: str | Path | None = None, cache_hours: float = 24,
                 timeout: float = 20, http: httpx.Client | None = None, min_interval: float | None = None,
                 sleep=time.sleep, max_retries: int = 2):
        self.api_key = api_key.strip()
        self.cache_dir = Path(cache_dir) if cache_dir else None
        self.cache_seconds = cache_hours * 3600
        self.timeout = timeout
        self.http = http or httpx.Client()
        # NVD allows 5 requests / 30 s without a key and 50 / 30 s with one.
        self.min_interval = min_interval if min_interval is not None else (0.7 if self.api_key else 6.5)
        self.sleep = sleep
        self.max_retries = max_retries
        self._last_request = 0.0

    # ----- cache -----
    def _cache_path(self, url: str) -> Path | None:
        if self.cache_dir is None:
            return None
        return self.cache_dir / (hashlib.sha256(url.encode()).hexdigest()[:32] + ".json")

    def _read_cache(self, url: str):
        path = self._cache_path(url)
        try:
            if path and path.is_file() and time.time() - path.stat().st_mtime < self.cache_seconds:
                return json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            pass
        return None

    def _write_cache(self, url: str, data: dict) -> None:
        path = self._cache_path(url)
        try:
            if path:
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(json.dumps(data), encoding="utf-8")
        except OSError:
            logger.warning("Could not write the NVD cache.")

    # ----- requests -----
    def _pace(self) -> None:
        wait = self.min_interval - (time.monotonic() - self._last_request)
        if wait > 0:
            self.sleep(wait)
        self._last_request = time.monotonic()

    def _get(self, query: str) -> dict:
        url = f"{NVD_URL}?{query}"
        cached = self._read_cache(url)
        if cached is not None:
            return cached
        headers = {"apiKey": self.api_key} if self.api_key else {}
        problem = "unknown problem"
        for attempt in range(self.max_retries + 1):
            self._pace()
            try:
                response = self.http.get(url, headers=headers, timeout=self.timeout)
            except httpx.HTTPError as exc:
                problem = f"network error ({type(exc).__name__})"
            else:
                if response.status_code == 200:
                    try:
                        data = response.json()
                    except ValueError as exc:
                        raise NvdError("NVD returned something that is not JSON.") from exc
                    if not isinstance(data, dict):
                        raise NvdError("NVD returned an unexpected answer.")
                    self._write_cache(url, data)
                    return data
                if response.status_code not in RETRY_STATUS:
                    raise NvdError(f"NVD answered HTTP {response.status_code}.")
                problem = f"HTTP {response.status_code} (rate limit or temporary NVD problem)"
            if attempt < self.max_retries:
                self.sleep(5 * (attempt + 1))
        raise NvdError(f"NVD not available: {problem}.")

    def get_cve(self, cve_id: str) -> dict | None:
        data = self._get(f"cveId={quote(cve_id.upper())}")
        for item in data.get("vulnerabilities") or []:
            record = parse_cve(item.get("cve") or {})
            if record and record["id"] == cve_id.upper():
                return record
        return None

    def cves_for_software(self, vendor: str, product: str, version: str, keep: int = 5) -> tuple[list[dict], int]:
        """CVEs that NVD lists as affecting this exact version. Returns (top records, total matches)."""
        cpe = f"cpe:2.3:a:{vendor}:{product}:{version}:*:*:*:*:*:*:*"
        data = self._get(f"cpeName={quote(cpe, safe=':*')}&isVulnerable&resultsPerPage=100")
        records = [r for r in (parse_cve(v.get("cve") or {}) for v in data.get("vulnerabilities") or []) if r]
        total = data.get("totalResults")
        total = total if isinstance(total, int) else len(records)
        return sorted(records, key=rank_key, reverse=True)[:keep], total


@lru_cache
def get_nvd_client() -> NvdClient | None:
    settings = get_settings()
    if not settings.nvd_enabled:
        return None
    return NvdClient(api_key=settings.nvd_api_key, cache_dir=settings.nvd_cache_dir,
                     cache_hours=settings.nvd_cache_hours, timeout=settings.nvd_timeout)
