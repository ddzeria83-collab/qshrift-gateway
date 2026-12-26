import json
import urllib.request


class QshriftClient:
    """Minimal zero-dependency Python client for Qshrift AI Security Gateway v0.2."""

    def __init__(self, base_url: str, api_key: str):
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key

    def _request(self, method: str, path: str, payload: dict | None = None) -> dict:
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        headers = {"Authorization": f"Bearer {self.api_key}"}
        if data is not None:
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(
            f"{self.base_url}{path}",
            data=data,
            headers=headers,
            method=method,
        )
        with urllib.request.urlopen(req) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def health(self) -> dict:
        return self._request("GET", "/health")

    def seal(self, password: str) -> str:
        return self._request("POST", "/v1/seal", {"password": password})["token"]

    def verify(self, token: str, password: str) -> bool:
        return self._request("POST", "/v1/verify", {"token": token, "password": password})["valid"]

    def redact(self, text: str) -> dict:
        return self._request("POST", "/v1/redact", {"text": text})

    def restore(self, text: str) -> str:
        return self._request("POST", "/v1/restore", {"text": text})["restored_text"]
