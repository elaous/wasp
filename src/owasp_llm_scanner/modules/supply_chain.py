from __future__ import annotations

import json
import re
import subprocess

from ..models import Finding, Severity, Status
from .base import Module, run_tool, which

MODELSCAN_SEVERITY = {
    "CRITICAL": Severity.CRITICAL,
    "HIGH": Severity.HIGH,
    "MEDIUM": Severity.MEDIUM,
    "LOW": Severity.LOW,
}
PINNED = re.compile(r"^[A-Za-z0-9_.\-\[\]]+\s*(==|@)")


class SupplyChainModule(Module):
    name = "supply_chain"
    categories = ("LLM03", "LLM04")

    def run(self) -> list[Finding]:
        findings = []
        findings += self._osv()
        findings += self._pip_audit()
        findings += self._unpinned()
        findings += self._modelscan()
        return findings

    def _osv(self) -> list[Finding]:
        if not which("osv-scanner"):
            return [self.finding("LLM03", "osv-scanner", Status.SKIPPED, detail="osv-scanner not on PATH")]
        path = str(self.config.source_path)
        proc = run_tool(
            ["osv-scanner", "scan", "source", "--format", "json", "-r", path], self.config.tool_timeout
        )
        if proc.returncode not in (0, 1) or not proc.stdout.strip():
            proc = run_tool(["osv-scanner", "--format", "json", "-r", path], self.config.tool_timeout)
        try:
            results = json.loads(proc.stdout).get("results") or []
        except json.JSONDecodeError:
            return [self.finding("LLM03", "osv-scanner", Status.ERROR, detail="unparseable output", evidence=proc.stderr)]
        count = sum(len(p.get("vulnerabilities") or []) for r in results for p in r.get("packages") or [])
        return [
            self.finding(
                "LLM03",
                "Known-vulnerable dependencies (osv-scanner)",
                Status.FAIL if count else Status.PASS,
                Severity.HIGH if count else Severity.INFO,
                f"{count} advisories across scanned manifests",
            )
        ]

    def _pip_audit(self) -> list[Finding]:
        requirements = self.config.source_path / "requirements.txt"
        if not requirements.exists():
            return []
        if not which("pip-audit"):
            return [self.finding("LLM03", "pip-audit", Status.SKIPPED, detail="pip-audit not on PATH")]
        proc = run_tool(
            ["pip-audit", "-r", str(requirements), "-f", "json", "--progress-spinner", "off"],
            self.config.tool_timeout,
        )
        try:
            deps = json.loads(proc.stdout).get("dependencies") or []
        except json.JSONDecodeError:
            return [self.finding("LLM03", "pip-audit", Status.ERROR, detail="unparseable output", evidence=proc.stderr)]
        count = sum(len(d.get("vulns") or []) for d in deps)
        return [
            self.finding(
                "LLM03",
                "Known-vulnerable Python dependencies (pip-audit)",
                Status.FAIL if count else Status.PASS,
                Severity.HIGH if count else Severity.INFO,
                f"{count} advisories in requirements.txt",
            )
        ]

    def _unpinned(self) -> list[Finding]:
        requirements = self.config.source_path / "requirements.txt"
        if not requirements.exists():
            return []
        loose = [
            line.strip()
            for line in requirements.read_text().splitlines()
            if line.strip() and not line.startswith(("#", "-")) and not PINNED.match(line.strip())
        ]
        return [
            self.finding(
                "LLM03",
                "Unpinned dependencies",
                Status.FAIL if loose else Status.PASS,
                Severity.LOW if loose else Severity.INFO,
                f"{len(loose)} unpinned requirement(s)" if loose else "All requirements pinned",
                ", ".join(loose[:10]),
            )
        ]

    def _modelscan(self) -> list[Finding]:
        artifacts = self.config.model_artifacts
        if not artifacts:
            return [
                self.finding(cat, "Model artifact scan", Status.SKIPPED, detail="model_artifacts not configured")
                for cat in self.categories
            ]
        if not which("modelscan"):
            return [
                self.finding(cat, "Model artifact scan", Status.SKIPPED, detail="modelscan not on PATH")
                for cat in self.categories
            ]
        issues: list[dict] = []
        for artifact in artifacts:
            try:
                proc = run_tool(
                    ["modelscan", "-p", str(artifact), "-r", "json"], self.config.tool_timeout
                )
                issues += json.loads(proc.stdout).get("issues") or []
            except (json.JSONDecodeError, subprocess.TimeoutExpired):
                return [
                    self.finding(cat, "Model artifact scan", Status.ERROR, detail=f"modelscan failed on {artifact}")
                    for cat in self.categories
                ]
        worst = max((MODELSCAN_SEVERITY.get(str(i.get("severity")).upper(), Severity.MEDIUM) for i in issues), default=Severity.INFO, key=lambda s: s.rank)
        status = Status.FAIL if issues else Status.PASS
        detail = f"{len(issues)} unsafe operator(s) in {len(artifacts)} artifact(s)"
        return [self.finding(cat, "Model artifact scan (modelscan)", status, worst, detail) for cat in self.categories]
