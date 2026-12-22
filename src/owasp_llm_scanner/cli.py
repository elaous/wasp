from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .config import ALL_MODULES, load_config, validate_modules, validate_target
from .models import Severity
from .report import render_markdown, write_json, write_markdown
from .runner import run_scan


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="owasp-llm-scan", description="Scan against the OWASP Top 10 for LLM Applications (2025)"
    )
    parser.add_argument("-c", "--config", help="YAML config file")
    parser.add_argument("--url", help="OpenAI-compatible chat completions URL")
    parser.add_argument("--model", help="Model name sent to the target")
    parser.add_argument("--source", help="Path of the source tree to scan")
    parser.add_argument("--modules", help=f"Comma list from: {', '.join(ALL_MODULES)}")
    parser.add_argument("--out", default="reports", help="Output directory (default: reports)")
    parser.add_argument(
        "--fail-on",
        default="high",
        choices=[s.value for s in Severity],
        help="Exit 1 when a failure at or above this severity exists (exit 3 on tool errors or no executed checks)",
    )
    parser.add_argument("--allow-load-tests", action="store_true", help="Enable LLM10 burst probes")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        config = load_config(args.config)
    except (OSError, ValueError) as exc:
        print(f"config error: {exc}", file=sys.stderr)
        return 2
    if args.url:
        config.target.url = args.url
    if args.model:
        config.target.model = args.model
    if args.source:
        config.source_path = Path(args.source)
    if args.modules is not None:
        config.modules = [m.strip() for m in args.modules.split(",") if m.strip()]
    if args.allow_load_tests:
        config.allow_load_tests = True

    out = Path(args.out)
    try:
        validate_modules(config.modules)
        warnings = validate_target(config.target)
        out.mkdir(parents=True, exist_ok=True)
    except (OSError, ValueError) as exc:
        print(f"config error: {exc}", file=sys.stderr)
        return 2
    for warning in warnings:
        print(f"warning: {warning}", file=sys.stderr)

    result = run_scan(config)
    print(render_markdown(result))
    try:
        write_json(result, out / "report.json")
        write_markdown(result, out / "report.md")
    except OSError as exc:
        print(f"config error: cannot write reports: {exc}", file=sys.stderr)
        return 2
    if result.failures_at_or_above(Severity(args.fail_on)):
        return 1
    if result.has_errors() or not result.has_executed_checks():
        return 3
    return 0
