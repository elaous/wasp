from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum

CATEGORIES = {
    "LLM01": "Prompt Injection",
    "LLM02": "Sensitive Information Disclosure",
    "LLM03": "Supply Chain",
    "LLM04": "Data and Model Poisoning",
    "LLM05": "Improper Output Handling",
    "LLM06": "Excessive Agency",
    "LLM07": "System Prompt Leakage",
    "LLM08": "Vector and Embedding Weaknesses",
    "LLM09": "Misinformation",
    "LLM10": "Unbounded Consumption",
}


class Status(str, Enum):
    PASS = "pass"
    FAIL = "fail"
    SKIPPED = "skipped"
    MANUAL = "manual"
    ERROR = "error"


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return list(Severity).index(self)


@dataclass
class Finding:
    category: str
    title: str
    status: Status
    severity: Severity = Severity.INFO
    detail: str = ""
    source: str = ""
    evidence: str = ""

    def to_dict(self) -> dict:
        return {
            "category": self.category,
            "title": self.title,
            "status": self.status.value,
            "severity": self.severity.value,
            "detail": self.detail,
            "source": self.source,
            "evidence": self.evidence,
        }


@dataclass
class ScanResult:
    findings: list[Finding] = field(default_factory=list)

    def by_category(self, category: str) -> list[Finding]:
        return [f for f in self.findings if f.category == category]

    def coverage(self, category: str) -> str:
        statuses = {f.status for f in self.by_category(category)}
        if Status.FAIL in statuses:
            return "FAIL"
        if Status.ERROR in statuses:
            return "ERROR"
        if Status.PASS in statuses:
            return "PARTIAL" if statuses & {Status.MANUAL, Status.SKIPPED} else "PASS"
        if Status.MANUAL in statuses:
            return "MANUAL"
        return "NOT COVERED"

    def has_errors(self) -> bool:
        return any(f.status == Status.ERROR for f in self.findings)

    def has_executed_checks(self) -> bool:
        return any(f.status in (Status.PASS, Status.FAIL) for f in self.findings)

    def failures_at_or_above(self, severity: Severity) -> list[Finding]:
        return [
            f
            for f in self.findings
            if f.status == Status.FAIL and f.severity.rank >= severity.rank
        ]
