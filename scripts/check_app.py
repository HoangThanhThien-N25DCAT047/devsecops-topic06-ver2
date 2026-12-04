"""Kiểm tra HTTP của ứng dụng lab chỉ qua loopback."""
import json
from urllib.request import urlopen


if __name__ == "__main__":
    with urlopen("http://127.0.0.1:8080/health", timeout=5) as response:
        if response.status != 200 or json.load(response) != {"status": "ok"}:
            raise SystemExit("Health check failed")
    print("Health check passed")
