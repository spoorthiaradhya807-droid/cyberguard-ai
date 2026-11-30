from app.config import get_settings

key = get_settings().google_api_key

print("length:", len(key))
print("starts with:", key[:4])
print("has space:", " " in key)
print("has quote:", '"' in key or "'" in key)
