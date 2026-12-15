"""Thin client for the CyberGuard API. No Streamlit code here, so it can be tested on its own.

The login token lives only in the caller's memory (Streamlit session state). It is never written
to disk and never put in a URL.
"""
import os

import httpx

DEFAULT_API_URL = "http://127.0.0.1:8001"
TIMEOUT = httpx.Timeout(30.0, connect=5.0)
DECIDE_TIMEOUT = httpx.Timeout(240.0, connect=5.0)


class ApiError(Exception):
    """The API answered with an error, or could not be reached."""

    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status
        self.message = message


def api_url() -> str:
    return os.environ.get("CYBERGUARD_API_URL", DEFAULT_API_URL).rstrip("/")


def _detail(response: httpx.Response) -> str:
    try:
        body = response.json()
    except ValueError:
        return f"Server error ({response.status_code})."
    detail = body.get("detail") if isinstance(body, dict) else None
    if isinstance(detail, str):
        return detail
    if isinstance(detail, list):  # FastAPI validation errors
        parts = []
        for item in detail:
            where = ".".join(str(x) for x in item.get("loc", [])[1:]) or "input"
            parts.append(f"{where}: {item.get('msg', 'invalid')}")
        return "; ".join(parts) or "Invalid input."
    return f"Request failed ({response.status_code})."


class ApiClient:
    def __init__(self, base_url: str | None = None, token: str | None = None, http: httpx.Client | None = None):
        self.base_url = (base_url or api_url()).rstrip("/")
        self.token = token
        self._http = http or httpx.Client(timeout=TIMEOUT)

    # ------------------------------------------------------------------ plumbing
    def _request(self, method: str, path: str, **kwargs) -> httpx.Response:
        headers = dict(kwargs.pop("headers", {}))
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        try:
            response = self._http.request(method, self.base_url + path, headers=headers, **kwargs)
        except httpx.TimeoutException as exc:
            raise ApiError(0, "The server took too long to answer. The work may still be running on the "
                              "server; wait a little and refresh the investigation.") from exc
        except httpx.HTTPError as exc:
            raise ApiError(0, f"Cannot reach the API at {self.base_url} ({type(exc).__name__}). "
                              f"Is the server running?") from exc
        if response.status_code >= 400:
            raise ApiError(response.status_code, _detail(response))
        return response

    # ------------------------------------------------------------------ auth
    def register(self, email: str, password: str, full_name: str) -> dict:
        return self._request("POST", "/auth/register",
                             json={"email": email, "password": password, "full_name": full_name}).json()

    def login(self, email: str, password: str) -> str:
        data = self._request("POST", "/auth/login", data={"username": email, "password": password}).json()
        self.token = data["access_token"]
        return self.token

    def me(self) -> dict:
        return self._request("GET", "/auth/me").json()

    # ------------------------------------------------------------------ uploads and investigations
    def upload(self, filename: str, content: bytes) -> dict:
        return self._request("POST", "/uploads", files={"file": (filename, content)}).json()

    def start(self, title: str, alert_text: str, upload_id: str | None = None) -> dict:
        body = {"title": title, "alert_text": alert_text, "upload_id": upload_id}
        return self._request("POST", "/investigations", json=body).json()

    def list_investigations(self) -> list[dict]:
        return self._request("GET", "/investigations").json()

    def dashboard_stats(self) -> dict:
        return self._request("GET", "/dashboard/stats").json()

    def get_investigation(self, investigation_id: str) -> dict:
        return self._request("GET", f"/investigations/{investigation_id}").json()

    def decide(self, investigation_id: str, decision: str, comment: str = "") -> dict:
        if decision not in ("approve", "reject"):
            raise ValueError("decision must be 'approve' or 'reject'")
        # The server resumes the agents before it answers, which can take a while (AI calls).
        return self._request("POST", f"/investigations/{investigation_id}/approval",
                             json={"decision": decision, "comment": comment}, timeout=DECIDE_TIMEOUT).json()
