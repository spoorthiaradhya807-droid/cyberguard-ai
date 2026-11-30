import json
import urllib.error
import urllib.request

from app.config import get_settings

key = get_settings().google_api_key
url = "https://generativelanguage.googleapis.com/v1beta/models?pageSize=100"
request = urllib.request.Request(url, headers={"x-goog-api-key": key})

try:
    with urllib.request.urlopen(request, timeout=30) as response:
        data = json.load(response)
        print("HTTP", response.status, "- key accepted by Google")
        print("Models that support generateContent:")
        for model in data.get("models", []):
            if "generateContent" in model.get("supportedGenerationMethods", []):
                print("  ", model["name"])
except urllib.error.HTTPError as error:
    body = error.read().decode("utf-8", "replace")
    print("HTTP", error.code)
    try:
        err = json.loads(body)["error"]
        print("status:", err.get("status"))
        print("message:", err.get("message"))
        for detail in err.get("details", []):
            if "reason" in detail:
                print("reason:", detail["reason"])
    except Exception:
        print(body[:500])
except urllib.error.URLError as error:
    print("Network problem:", error.reason)