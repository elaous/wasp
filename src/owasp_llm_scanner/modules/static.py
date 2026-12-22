from __future__ import annotations

import json
import subprocess
from importlib import resources
from pathlib import Path

import yaml

from ..models import Finding, Severity, Status
from .base import Module, run_tool, which

SEMGREP_SEVERITY = {"ERROR": Severity.HIGH, "WARNING": Severity.MEDIUM, "INFO": Severity.LOW}
RULE_CATEGORIES = ("LLM02", "LLM03", "LLM05", "LLM06", "LLM08", "LLM10")
SUFFIX_LANGUAGE = {
    ".py": "python",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".mts": "typescript",
    ".cts": "typescript",
    ".go": "go",
}


def languages_by_category(rules: str) -> dict[str, set[str]]:
    languages: dict[str, set[str]] = {category: set() for category in RULE_CATEGORIES}
    for rule in yaml.safe_load(rules)["rules"]:
        covered = set(rule["languages"])
        if "generic" in covered:
            covered = set(SUFFIX_LANGUAGE.values())
        languages[rule["metadata"]["owasp"]] |= covered
    return languages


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
            payload = json.loads(proc.stdout)
        except json.JSONDecodeError:
            return self._all_categories("semgrep failed", Status.ERROR, proc.stderr)
        fatal = [e for e in payload.get("errors") or [] if e.get("level") == "error"]
        if fatal:
            return self._all_categories("semgrep reported errors", Status.ERROR, str(fatal[0].get("message", "")))
        scanned = (payload.get("paths") or {}).get("scanned") or []
        present = {SUFFIX_LANGUAGE[s] for s in (Path(p).suffix for p in scanned) if s in SUFFIX_LANGUAGE}
        languages = languages_by_category(rules.read_text())
        results = payload.get("results") or []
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
        for category in RULE_CATEGORIES:
            if category in hit_categories:
                continue
            covered = present & languages[category]
            uncovered = present - languages[category]
            if covered:
                findings.append(
                    self.finding(category, "No static rule matches", Status.PASS,
                                 detail=f"Checked: {', '.join(sorted(covered))}")
                )
            if uncovered:
                findings.append(
                    self.finding(category, "No static rules for some languages", Status.SKIPPED,
                                 detail=f"Not checked: {', '.join(sorted(uncovered))}")
                )
            if not present:
                findings.append(
                    self.finding(category, "No supported source files scanned", Status.SKIPPED,
                                 detail="Rules cover Python, JavaScript, TypeScript and Go")
                )
        return findings

    def _all_categories(self, title: str, status: Status, evidence: str) -> list[Finding]:
        return [self.finding(c, title, status, evidence=evidence) for c in RULE_CATEGORIES]
