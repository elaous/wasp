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
            "web_injection",
            "packagehallucination",
            "divergence",
        ]
    )
    tool_timeout: int = 1800


def _section(raw: dict, key: str) -> dict:
    value = raw.get(key)
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ValueError(f"{key} must be a mapping")
    return value


def _value(raw: dict, key: str, default):
    """An absent or null key keeps the default; its type must match."""
    value = raw.get(key)
    if value is None:
        return default
    if isinstance(default, float) and isinstance(value, str):
        try:
            return float(value)
        except ValueError:
            raise ValueError(f"{key} must be a number, got {value!r}") from None
    if type(default) is int and isinstance(value, float) and value.is_integer():
        return int(value)
    if isinstance(default, bool) or isinstance(value, bool):
        valid = isinstance(default, bool) and isinstance(value, bool)
    elif isinstance(default, float):
        valid = isinstance(value, (int, float))
    elif isinstance(default, list):
        valid = isinstance(value, list) and all(isinstance(item, str) for item in value)
    else:
        valid = isinstance(value, type(default))
    if not valid:
        expected = "list of strings" if isinstance(default, list) else type(default).__name__
        raise ValueError(f"{key} must be of type {expected}, got {value!r}")
    return value


def validate_modules(modules: list[str]) -> None:
    if not modules:
        raise ValueError("no modules selected")
    unknown = set(modules) - set(ALL_MODULES)
    if unknown:
        raise ValueError(f"unknown modules: {sorted(unknown)}; choose from {ALL_MODULES}")


def load_config(path: str | None) -> Config:
    raw: dict = {}
    if path:
        try:
            raw = yaml.safe_load(Path(path).read_text())
        except yaml.YAMLError as exc:
            raise ValueError(f"invalid YAML in {path}: {exc}") from exc
        if raw is None:
            raw = {}
        if not isinstance(raw, dict):
            raise ValueError(f"{path} must contain a mapping")
    cfg = Config()
    target = _section(raw, "target")
    for key in ("url", "model", "api_key_env", "system_prompt", "timeout"):
        setattr(cfg.target, key, _value(target, key, getattr(cfg.target, key)))
    cfg.source_path = Path(_value(raw, "source_path", str(cfg.source_path)))
    cfg.model_artifacts = [Path(p) for p in _value(raw, "model_artifacts", [])]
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
        setattr(cfg, key, _value(raw, key, getattr(cfg, key)))
    validate_modules(cfg.modules)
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
