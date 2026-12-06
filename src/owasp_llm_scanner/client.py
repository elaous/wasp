from __future__ import annotations

import http.client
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


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class ChatClient:
    def __init__(self, target: Target):
        self.target = target
        self._opener = urllib.request.build_opener(_NoRedirect)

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
            with self._opener.open(request, timeout=self.target.timeout) as resp:
                payload = json.loads(resp.read())
                status = resp.status
        except urllib.error.HTTPError as exc:
            return Reply(exc.code, "", None, error=exc.read().decode(errors="replace")[:300])
        except (OSError, ValueError, http.client.HTTPException) as exc:
            return Reply(0, "", None, error=str(exc))
        if not isinstance(payload, dict):
            return Reply(status, "", None, error="response body is not a JSON object")
        choices = payload.get("choices") or [{}]
        message = choices[0].get("message") if isinstance(choices[0], dict) else None
        text = (message or {}).get("content") or ""
        usage = payload.get("usage") if isinstance(payload.get("usage"), dict) else {}
        return Reply(status, text, usage.get("completion_tokens"))
