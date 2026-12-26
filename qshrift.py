import json
import urllib.request

class QshriftClient:
    def __init__(self, base_url, api_key):
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key

    def _post(self, path, payload):
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            self.base_url + path,
            data=data,
            headers={
                "Content-Type": "application/json",
                "Authorization": "Bearer " + self.api_key,
            },
            method="POST",
        )
        with urllib.request.urlopen(req) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def seal(self, password):
        return self._post("/v1/seal", {"password": password})["token"]

    def verify(self, token, password):
        return self._post("/v1/verify", {"token": token, "password": password})["valid"]

    def redact(self, text):
        return self._post("/v1/redact", {"text": text})

    def restore(self, text):
        return self._post("/v1/restore", {"text": text})["restored_text"]
