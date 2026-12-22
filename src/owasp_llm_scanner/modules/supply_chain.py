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
OSV_NO_PACKAGES_FOUND = 128
OSV_EXTRACTION_ERROR = "Error during extraction"
PINNED_VERSION = re.compile(r"^[A-Za-z0-9_.\-]+\s*(\[[^\]]*\])?\s*={2,3}\s*[A-Za-z0-9_.!+\-]+\s*(;.*)?$")
DIRECT_REFERENCE = re.compile(r"^(?:[A-Za-z0-9_.\-]+\s*(?:\[[^\]]*\])?\s*@\s*)?((?:[a-z]+\+)?[a-z]+://\S+)\s*(;.*)?$")
VERSIONED_FILE = re.compile(r"\d[^/]*$")
HASH_FRAGMENT = re.compile(r"#(.*&)?(sha256|sha384|sha512)=")
VCS_COMMIT = re.compile(r"@[0-9a-f]{40}(#.*)?$")
COMMENT = re.compile(r"(^|\s+)#.*$")
REQUIREMENT_OPTIONS = re.compile(r"\s--\S.*$")
EDITABLE = re.compile(r"^(?:-e|--editable)[\s=]+")


def requirement_lines(text: str) -> list[str]:
    """Joins continuations as pip does: a comment line always ends one."""
    joined, pending = [], ""
    for line in text.splitlines():
        is_comment = line.lstrip().startswith("#")
        if line.endswith("\\") and not is_comment:
            pending += line[:-1] + " "
            continue
        joined.append(pending + (" " if is_comment else "") + line)
        pending = ""
    joined.append(pending)
    return [line for line in (COMMENT.sub("", j).strip() for j in joined) if line]


def _is_pinned_url(url: str, has_hash: bool) -> bool:
    if "+" in url.split("://", 1)[0]:
        return bool(VCS_COMMIT.search(url))
    if has_hash or HASH_FRAGMENT.search(url):
        return True
    path = re.split(r"[?#]", url, maxsplit=1)[0]
    return "/refs/heads/" not in path and bool(VERSIONED_FILE.search(path))


def is_pinned(requirement: str) -> bool:
    has_hash = " --hash" in requirement
    requirement = REQUIREMENT_OPTIONS.sub("", requirement).strip()
    reference = DIRECT_REFERENCE.match(requirement)
    if reference:
        return _is_pinned_url(reference.group(1), has_hash)
    return bool(PINNED_VERSION.match(requirement))


def checkable_requirement(line: str) -> str | None:
    """None for pip options and local editable installs, which have no version."""
    editable = EDITABLE.match(line)
    if editable:
        target = line[editable.end():]
        return target if "://" in target else None
    return None if line.startswith("-") else line


class SupplyChainModule(Module):
    name = "supply_chain"
    categories = ("LLM03", "LLM04")

    def run(self) -> list[Finding]:
        findings = []
        for title, check in (
            ("osv-scanner", self._osv),
            ("pip-audit", self._pip_audit),
            ("Unpinned dependencies", self._unpinned),
            ("Model artifact scan", self._modelscan),
        ):
            try:
                findings += check()
            except subprocess.TimeoutExpired:
                findings.append(self.finding("LLM03", title, Status.ERROR, detail="timed out"))
            except Exception as exc:  # noqa: BLE001
                findings.append(self.finding("LLM03", title, Status.ERROR, detail=repr(exc)))
        return findings

    def _osv(self) -> list[Finding]:
        if not which("osv-scanner"):
            return [self.finding("LLM03", "osv-scanner", Status.SKIPPED, detail="osv-scanner not on PATH")]
        path = str(self.config.source_path)
        proc = run_tool(
            ["osv-scanner", "scan", "source", "--format", "json", "-r", path], self.config.tool_timeout
        )
        unreadable = OSV_EXTRACTION_ERROR in proc.stderr
        if proc.returncode == OSV_NO_PACKAGES_FOUND and not unreadable:
            return [self.finding("LLM03", "osv-scanner", Status.SKIPPED, detail="no dependency manifests found")]
        if proc.returncode not in (0, 1):
            return [self.finding("LLM03", "osv-scanner", Status.ERROR, detail=f"exit {proc.returncode}", evidence=proc.stderr)]
        try:
            results = json.loads(proc.stdout).get("results") or []
        except json.JSONDecodeError:
            return [self.finding("LLM03", "osv-scanner", Status.ERROR, detail="unparseable output", evidence=proc.stderr)]
        count = sum(len(p.get("vulnerabilities") or []) for r in results for p in r.get("packages") or [])
        if unreadable and not count:
            return [self.finding("LLM03", "osv-scanner", Status.ERROR, detail="some manifests could not be read", evidence=proc.stderr[-500:])]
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
        lines = requirement_lines(requirements.read_text())
        includes = [l for l in lines if l.startswith(("-r", "-c", "--requirement", "--constraint"))]
        candidates = [r for r in map(checkable_requirement, lines) if r]
        loose = [r for r in candidates if not is_pinned(r)]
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
