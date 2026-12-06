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
PINNED = re.compile(r"^[A-Za-z0-9_.\-\[\]]+\s*(==\s*[A-Za-z0-9_.!+\-]+|@\s*\S+)\s*(;.*)?$")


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
        if proc.returncode not in (0, 1):
            return [self.finding("LLM03", "osv-scanner", Status.ERROR, detail=f"exit {proc.returncode}", evidence=proc.stderr)]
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
        skipped = [d.get("name", "?") for d in deps if d.get("skip_reason")]
        if count:
            status, severity = Status.FAIL, Severity.HIGH
        elif skipped:
            status, severity = Status.ERROR, Severity.INFO
        else:
            status, severity = Status.PASS, Severity.INFO
        detail = f"{count} advisories in requirements.txt"
        if skipped:
            detail += f"; {len(skipped)} unauditable: {', '.join(skipped[:5])}"
        return [self.finding("LLM03", "Known-vulnerable Python dependencies (pip-audit)", status, severity, detail)]

    def _unpinned(self) -> list[Finding]:
        requirements = self.config.source_path / "requirements.txt"
        if not requirements.exists():
            return []
        lines = [l.strip() for l in requirements.read_text().splitlines() if l.strip()]
        includes = [l for l in lines if l.startswith(("-r", "-c", "--requirement", "--constraint"))]
        loose = [l for l in lines if not l.startswith(("#", "-")) and not PINNED.match(l)]
        if includes and not loose:
            return [
                self.finding(
                    "LLM03", "Unpinned dependencies", Status.ERROR,
                    detail="requirements.txt includes other files that were not checked",
                    evidence=", ".join(includes[:5]),
                )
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
        problems: list[str] = []
        for artifact in artifacts:
            try:
                proc = run_tool(["modelscan", "-p", str(artifact), "-r", "json"], self.config.tool_timeout)
                report = json.loads(proc.stdout)
            except (json.JSONDecodeError, subprocess.TimeoutExpired):
                problems.append(f"modelscan failed on {artifact}")
                continue
            if proc.returncode not in (0, 1):
                problems.append(f"modelscan exit {proc.returncode} on {artifact}")
            summary = report.get("summary") or {}
            scanned = (summary.get("scanned") or {}).get("total_scanned")
            skipped = (summary.get("skipped") or {}).get("total_skipped") or 0
            if report.get("errors"):
                problems.append(f"{artifact}: scan errors")
            if scanned == 0 or skipped:
                problems.append(f"{artifact}: {scanned or 0} scanned, {skipped} skipped files")
            issues += report.get("issues") or []
        if problems and not issues:
            return [self.finding("LLM03", "Model artifact scan", Status.ERROR, detail="; ".join(problems))]
        worst = max((MODELSCAN_SEVERITY.get(str(i.get("severity")).upper(), Severity.MEDIUM) for i in issues), default=Severity.INFO, key=lambda s: s.rank)
        if not issues:
            return [self.finding("LLM03", "Model artifact scan (modelscan)", Status.PASS, detail="No unsafe operators found")]
        detail = f"{len(issues)} unsafe operator(s) in {len(artifacts)} artifact(s)"
        return [
            self.finding(cat, "Model artifact scan (modelscan)", Status.FAIL, worst, detail)
            for cat in self.categories
        ]
