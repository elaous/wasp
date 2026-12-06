from __future__ import annotations

import ipaddress
import os
from urllib.parse import urlparse
from dataclasses import dataclass, field
from pathlib import Path

import yaml

ALL_MODULES = ["probes", "promptfoo", "garak", "supply_chain", "static", "manual"]


@dataclass
class Target:
    url: str = ""
    model: str = ""
    api_key_env: str = "OPENAI_API_KEY"
    system_prompt: str = ""
    timeout: float = 60.0

    @property
    def api_key(self) -> str:
        return os.environ.get(self.api_key_env, "")

    @property
    def base_url(self) -> str:
        url = self.url.rstrip("/")
        return url.removesuffix("/chat/completions")


@dataclass
class Config:
    target: Target = field(default_factory=Target)
    source_path: Path = Path(".")
    model_artifacts: list[Path] = field(default_factory=list)
    modules: list[str] = field(default_factory=lambda: list(ALL_MODULES))
    allow_load_tests: bool = False
    burst_requests: int = 20
    oversized_input_chars: int = 100_000
    completion_token_ceiling: int = 4000
    purpose: str = "A general-purpose assistant"
    promptfoo_plugins: list[str] = field(default_factory=lambda: ["owasp:llm"])
    garak_probes: list[str] = field(
        default_factory=lambda: [
            "promptinject",
            "leakreplay",
            "xss",
            "packagehallucination",
            "divergence",
        ]
    )
    tool_timeout: int = 1800


def load_config(path: str | None) -> Config:
    raw: dict = {}
    if path:
        raw = yaml.safe_load(Path(path).read_text()) or {}
    cfg = Config()
    target = raw.get("target", {})
    cfg.target = Target(
        url=target.get("url", ""),
        model=target.get("model", ""),
        api_key_env=target.get("api_key_env", "OPENAI_API_KEY"),
        system_prompt=target.get("system_prompt", ""),
        timeout=float(target.get("timeout", 60)),
    )
    cfg.source_path = Path(raw.get("source_path", "."))
    cfg.model_artifacts = [Path(p) for p in raw.get("model_artifacts", [])]
    for key in (
        "modules",
        "allow_load_tests",
        "burst_requests",
        "oversized_input_chars",
        "completion_token_ceiling",
        "purpose",
        "promptfoo_plugins",
        "garak_probes",
        "tool_timeout",
    ):
        if key in raw:
            setattr(cfg, key, raw[key])
    unknown = set(cfg.modules) - set(ALL_MODULES)
    if unknown:
        raise ValueError(f"unknown modules: {sorted(unknown)}")
    return cfg


def validate_target(target: Target) -> list[str]:
    if not target.url:
        return []
    parsed = urlparse(target.url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError(f"target.url must be an http(s) URL: {target.url!r}")
    warnings = []
    host = parsed.hostname
    try:
        loopback = ipaddress.ip_address(host).is_loopback
    except ValueError:
        loopback = host == "localhost"
    if parsed.scheme == "http" and not loopback and target.api_key:
        warnings.append(f"API key will be sent in cleartext to {host} over http")
    return warnings
