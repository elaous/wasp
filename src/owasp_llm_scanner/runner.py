from __future__ import annotations

from .config import Config
from .models import Finding, ScanResult, Severity, Status
from .modules import REGISTRY


def run_scan(config: Config) -> ScanResult:
    result = ScanResult()
    for name in config.modules:
        module = REGISTRY[name](config)
        try:
            result.findings.extend(module.run())
        except Exception as exc:  # noqa: BLE001
            result.findings.extend(
                Finding(c, f"{name} crashed", Status.ERROR, Severity.INFO, repr(exc), name)
                for c in module.categories
            )
    return result
