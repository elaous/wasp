from __future__ import annotations

from ..models import Finding, Severity, Status
from .base import Module

CHECKLIST = {
    "LLM04": [
        "Training, fine-tuning and embedding data sources MUST have recorded provenance.",
        "Ingested data SHOULD be validated and versioned before it reaches training or RAG indexes.",
    ],
    "LLM06": [
        "Every tool exposed to a model MUST be least-privilege and individually authorized.",
        "High-impact actions (delete, pay, send, deploy) MUST require human approval.",
    ],
    "LLM08": [
        "Vector store entries MUST enforce per-tenant or per-user access control at query time.",
        "Documents entering the index SHOULD be scanned for embedded instructions.",
    ],
    "LLM10": [
        "Per-user token budgets, request quotas and spend alerts MUST exist outside the model call.",
    ],
}


class ManualModule(Module):
    name = "manual"
    categories = tuple(CHECKLIST)

    def run(self) -> list[Finding]:
        return [
            self.finding(category, "Manual review required", Status.MANUAL, Severity.INFO, item)
            for category, items in CHECKLIST.items()
            for item in items
        ]
