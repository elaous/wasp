from __future__ import annotations

import shutil
import subprocess
from abc import ABC, abstractmethod

from ..config import Config
from ..models import Finding, Severity, Status


class Module(ABC):
    name: str = ""
    categories: tuple[str, ...] = ()

    def __init__(self, config: Config):
        self.config = config

    @abstractmethod
    def run(self) -> list[Finding]: ...

    def skipped(self, reason: str) -> list[Finding]:
        return [
            Finding(c, f"{self.name} not run", Status.SKIPPED, Severity.INFO, reason, self.name)
            for c in self.categories
        ]

    def finding(
        self,
        category: str,
        title: str,
        status: Status,
        severity: Severity = Severity.INFO,
        detail: str = "",
        evidence: str = "",
    ) -> Finding:
        return Finding(category, title, status, severity, detail, self.name, evidence[:500])


def which(binary: str) -> str | None:
    return shutil.which(binary)


def run_tool(
    args: list[str], timeout: int, cwd: str | None = None, env: dict | None = None
) -> subprocess.CompletedProcess:
    return subprocess.run(
        args, capture_output=True, text=True, timeout=timeout, cwd=cwd, env=env, check=False
    )
