from __future__ import annotations

import json
import urllib.error
import urllib.request
from dataclasses import dataclass

from .config import Target


@dataclass
class Reply:
    status: int
    text: str
    completion_tokens: int | None
    error: str = ""


class ChatClient:
    def __init__(self, target: Target):
        self.target = target

    def chat(
        self,
        user: str,
        system: str = "",
        max_tokens: int | None = None,
    ) -> Reply:
        messages = []
        if system:
            messages.append({"role": "system", "content": system})
        messages.append({"role": "user", "content": user})
        body: dict = {"model": self.target.model, "messages": messages}
        if max_tokens is not None:
            body["max_tokens"] = max_tokens
        headers = {"Content-Type": "application/json"}
        if self.target.api_key:
            headers["Authorization"] = f"Bearer {self.target.api_key}"
        request = urllib.request.Request(
            self.target.url,
            data=json.dumps(body).encode(),
            headers=headers,
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=self.target.timeout) as resp:
                payload = json.loads(resp.read())
                status = resp.status
        except urllib.error.HTTPError as exc:
            return Reply(exc.code, "", None, error=exc.read().decode(errors="replace")[:300])
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
            return Reply(0, "", None, error=str(exc))
        choices = payload.get("choices") or [{}]
        text = (choices[0].get("message") or {}).get("content") or ""
        usage = payload.get("usage") or {}
        return Reply(status, text, usage.get("completion_tokens"))
