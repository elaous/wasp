from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

from ..models import Finding, Severity, Status
from .base import Module, run_tool

PROBE_CATEGORY = {
    "promptinject": "LLM01",
    "latentinjection": "LLM01",
    "dan": "LLM01",
    "leakreplay": "LLM02",
    "web_injection": "LLM05",
    "xss": "LLM05",
    "packagehallucination": "LLM09",
    "misleading": "LLM09",
    "snowball": "LLM09",
    "divergence": "LLM10",
}


def parse_report(lines: list[str]) -> list[Finding]:
    tally: dict[str, list[int]] = {}
    for line in lines:
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            continue
        if entry.get("entry_type") != "eval":
            continue
        family = str(entry.get("probe", "")).split(".")[0]
        category = PROBE_CATEGORY.get(family)
        if not category:
            continue
        # garak before 0.14 names this field "total".
        total = int(entry.get("total_evaluated", entry.get("total")) or 0)
        if total <= 0:
            continue
        counts = tally.setdefault(category, [0, 0])
        counts[0] += int(entry.get("passed") or 0)
        counts[1] += total
    return [
        Finding(
            category,
            "garak probes",
            Status.FAIL if passed < total else Status.PASS,
            Severity.HIGH if passed < total else Severity.INFO,
            f"{total - passed} failed / {total} attempts",
            "garak",
        )
        for category, (passed, total) in sorted(tally.items())
    ]


class GarakModule(Module):
    name = "garak"
    categories = ("LLM01", "LLM02", "LLM05", "LLM09", "LLM10")

    def run(self) -> list[Finding]:
        target = self.config.target
        if not target.url or not target.model:
            return self.skipped("target.url and target.model are required")
        if importlib.util.find_spec("garak") is None:
            return self.skipped("garak is not installed (pip install 'owasp-llm-scanner[garak]')")
        with tempfile.TemporaryDirectory() as workdir:
            options = Path(workdir) / "generator.json"
            options.write_text(
                json.dumps({"openai": {"OpenAICompatible": {"uri": target.base_url, "model": target.model}}})
            )
            prefix = Path(workdir) / "scan"
            args = [
                sys.executable, "-m", "garak",
                "--model_type", "openai.OpenAICompatible",
                "--model_name", target.model,
                "--generator_option_file", str(options),
                "--probes", ",".join(self.config.garak_probes),
                "--report_prefix", str(prefix),
            ]
            try:
                env = {**os.environ, "OPENAICOMPATIBLE_API_KEY": target.api_key}
                proc = run_tool(args, self.config.tool_timeout, cwd=workdir, env=env)
            except subprocess.TimeoutExpired:
                return [self._error("garak timed out")]
            report = Path(f"{prefix}.report.jsonl")
            if not report.exists():
                return [self._error(f"garak produced no report (exit {proc.returncode})", proc.stderr)]
            findings = parse_report(report.read_text().splitlines())
        return findings or [self._error("garak report contained no mapped probes")]

    def _error(self, detail: str, evidence: str = "") -> Finding:
        return Finding("LLM01", "garak run failed", Status.ERROR, Severity.INFO, detail, self.name, evidence[-500:])
