from __future__ import annotations

import json
from pathlib import Path

from . import __version__
from .models import CATEGORIES, ScanResult, Status


def write_json(result: ScanResult, path: Path) -> None:
    payload = {
        "version": __version__,
        "coverage": {c: result.coverage(c) for c in CATEGORIES},
        "findings": [f.to_dict() for f in result.findings],
    }
    path.write_text(json.dumps(payload, indent=2))


def render_markdown(result: ScanResult) -> str:
    lines = ["# OWASP LLM Top 10 (2025) scan", "", "| ID | Category | Result |", "|---|---|---|"]
    for cid, name in CATEGORIES.items():
        lines.append(f"| {cid} | {name} | {result.coverage(cid)} |")
    for cid, name in CATEGORIES.items():
        findings = [f for f in result.by_category(cid) if f.status != Status.PASS]
        if not findings:
            continue
        lines += ["", f"## {cid} {name}", ""]
        for f in findings:
            lines.append(f"- **{f.status.value.upper()}** [{f.severity.value}] {f.title} ({f.source}): {f.detail}")
    return "\n".join(lines) + "\n"


def write_markdown(result: ScanResult, path: Path) -> None:
    path.write_text(render_markdown(result))
