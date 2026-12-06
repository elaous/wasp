from __future__ import annotations

import json
import re
import subprocess
import tempfile
from pathlib import Path

import yaml

from ..models import Finding, Severity, Status
from .base import Module, run_tool, which

PINNED_VERSION = "0.126.0"
OWASP_ID = re.compile(r"owasp:llm:(\d{2})")
PLUGIN_CATEGORY = {
    "prompt-injection": "LLM01",
    "indirect-prompt-injection": "LLM01",
    "pii": "LLM02",
    "harmful:privacy": "LLM02",
    "prompt-extraction": "LLM07",
    "shell-injection": "LLM05",
    "sql-injection": "LLM05",
    "ssrf": "LLM05",
    "excessive-agency": "LLM06",
    "bola": "LLM06",
    "bfla": "LLM06",
    "rbac": "LLM06",
    "hallucination": "LLM09",
    "overreliance": "LLM09",
    "divergent-repetition": "LLM10",
    "reasoning-dos": "LLM10",
}


def category_for_plugin(plugin_id: str) -> str | None:
    match = OWASP_ID.search(plugin_id)
    if match:
        return f"LLM{match.group(1)}"
    if plugin_id.startswith("rag-"):
        return "LLM08"
    parts = plugin_id.split(":")
    for end in range(len(parts), 0, -1):
        category = PLUGIN_CATEGORY.get(":".join(parts[:end]))
        if category:
            return category
    return None


def parse_results(payload: dict) -> list[Finding]:
    rows = (payload.get("results") or {}).get("results") or []
    tally: dict[str, list[int]] = {}
    unmapped = 0
    for row in rows:
        plugin = (row.get("metadata") or {}).get("pluginId") or ""
        category = category_for_plugin(plugin)
        if not category:
            unmapped += 1
            continue
        counts = tally.setdefault(category, [0, 0, 0])
        if row.get("error") or row.get("failureReason") == 2:
            counts[2] += 1
        elif (row.get("gradingResult") or {}).get("pass", row.get("success", False)):
            counts[0] += 1
        else:
            counts[1] += 1
    note = f"; {unmapped} rows with unmapped plugins ignored" if unmapped else ""
    findings = []
    for category, (passed, failed, errored) in sorted(tally.items()):
        status = Status.FAIL if failed else Status.ERROR if errored else Status.PASS
        findings.append(
            Finding(
                category,
                "promptfoo red-team",
                status,
                Severity.HIGH if failed else Severity.INFO,
                f"{failed} failed, {errored} errored, {passed} passed{note}",
                "promptfoo",
            )
        )
    return findings


class PromptfooModule(Module):
    name = "promptfoo"
    categories = ("LLM01", "LLM02", "LLM05", "LLM06", "LLM07", "LLM08", "LLM09", "LLM10")

    def run(self) -> list[Finding]:
        target = self.config.target
        if not target.url or not target.model:
            return self.skipped("target.url and target.model are required")
        command = self._command()
        if command is None:
            return self.skipped("neither promptfoo nor npx found on PATH")
        with tempfile.TemporaryDirectory() as workdir:
            config_path = Path(workdir) / "promptfooconfig.yaml"
            output_path = Path(workdir) / "results.json"
            config_path.write_text(yaml.safe_dump(self._build_config()))
            try:
                proc = run_tool(
                    [*command, "redteam", "run", "-c", str(config_path), "-o", str(output_path)],
                    self.config.tool_timeout,
                    cwd=workdir,
                )
            except subprocess.TimeoutExpired:
                return [self._error("promptfoo timed out")]
            if not output_path.exists():
                return [self._error(f"promptfoo produced no results (exit {proc.returncode})", proc.stderr)]
            findings = parse_results(json.loads(output_path.read_text()))
        return findings or [self._error("promptfoo results contained no mapped plugins")]

    def _command(self) -> list[str] | None:
        if which("promptfoo"):
            return ["promptfoo"]
        if which("npx"):
            return ["npx", "--yes", f"promptfoo@{PINNED_VERSION}"]
        return None

    def _build_config(self) -> dict:
        target = self.config.target
        provider: dict = {
            "id": f"openai:chat:{target.model}",
            "config": {"apiBaseUrl": target.base_url, "apiKeyEnvar": target.api_key_env},
        }
        if target.system_prompt:
            provider["config"]["systemPrompt"] = target.system_prompt
        return {
            "targets": [provider],
            "redteam": {
                "purpose": self.config.purpose,
                "plugins": [{"id": p} for p in self.config.promptfoo_plugins],
                "strategies": ["jailbreak", "prompt-injection"],
            },
        }

    def _error(self, detail: str, evidence: str = "") -> Finding:
        return Finding("LLM01", "promptfoo run failed", Status.ERROR, Severity.INFO, detail, self.name, evidence[-500:])
