from __future__ import annotations

import json
import subprocess
from importlib import resources

from ..models import Finding, Severity, Status
from .base import Module, run_tool, which

SEMGREP_SEVERITY = {"ERROR": Severity.HIGH, "WARNING": Severity.MEDIUM, "INFO": Severity.LOW}
RULE_CATEGORIES = ("LLM02", "LLM03", "LLM05", "LLM06", "LLM08", "LLM10")


class StaticModule(Module):
    name = "static"
    categories = RULE_CATEGORIES

    def run(self) -> list[Finding]:
        if not which("semgrep"):
            return self.skipped("semgrep not on PATH (pip install 'owasp-llm-scanner[static]')")
        rules = resources.files("owasp_llm_scanner").joinpath("rules/llm.yml")
        with resources.as_file(rules) as rules_path:
            try:
                proc = run_tool(
                    [
                        "semgrep", "--config", str(rules_path), "--json",
                        "--metrics=off", "--quiet", str(self.config.source_path),
                    ],
                    self.config.tool_timeout,
                )
            except subprocess.TimeoutExpired:
                return [self.finding("LLM05", "semgrep timed out", Status.ERROR)]
        try:
            results = json.loads(proc.stdout).get("results") or []
        except json.JSONDecodeError:
            return [self.finding("LLM05", "semgrep failed", Status.ERROR, evidence=proc.stderr)]
        findings: list[Finding] = []
        hit_categories = set()
        for hit in results:
            extra = hit.get("extra") or {}
            category = (extra.get("metadata") or {}).get("owasp")
            if category not in RULE_CATEGORIES:
                continue
            hit_categories.add(category)
            findings.append(
                self.finding(
                    category,
                    extra.get("message", hit.get("check_id", "semgrep rule")),
                    Status.FAIL,
                    SEMGREP_SEVERITY.get(extra.get("severity"), Severity.MEDIUM),
                    f"{hit.get('path')}:{(hit.get('start') or {}).get('line')}",
                    hit.get("check_id", ""),
                )
            )
        findings += [
            self.finding(category, "No static rule matches", Status.PASS)
            for category in RULE_CATEGORIES
            if category not in hit_categories
        ]
        return findings
