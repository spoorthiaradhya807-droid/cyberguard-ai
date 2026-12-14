import socket
import time
from urllib.parse import urlparse

from app.config import get_settings


def main() -> None:
    url = urlparse(get_settings().database_url)
    host = url.hostname
    port = url.port or 5432
    if not host or host == "localhost":
        print("DATABASE_URL does not point to a remote host. Host found:", host)
        raise SystemExit(1)

    print(f"Host: {host}  Port: {port}")
    print("Username:", url.username, "| password length:", len(url.password or ""))

    try:
        print("1) DNS lookup...")
        ip = socket.gethostbyname(host)
        print("   resolved to", ip)
    except OSError as error:
        print("   DNS FAILED:", error)
        raise SystemExit(1)

    print(f"2) Opening a TCP connection to port {port} (waits up to 15 s)...")
    start = time.time()
    try:
        with socket.create_connection((host, port), timeout=15):
            print(f"   reachable in {time.time() - start:.1f} s")
    except OSError as error:
        print("   FAILED:", error)
        print("   Port", port, "is probably blocked by this network or firewall.")
        raise SystemExit(1)


if __name__ == "__main__":
    main()
