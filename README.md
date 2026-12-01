# owasp-llm-scanner

Orchestrates open-source tools and built-in probes into one report against the
OWASP Top 10 for LLM Applications (2025). Python 3.10+, runs locally or from Docker.

## Coverage

| ID | Category | Automated by |
|---|---|---|
| LLM01 | Prompt Injection | built-in probes, promptfoo, garak |
| LLM02 | Sensitive Information Disclosure | probes, promptfoo, garak, Semgrep (hardcoded keys) |
| LLM03 | Supply Chain | osv-scanner, pip-audit, modelscan, Semgrep, pin check |
| LLM04 | Data and Model Poisoning | modelscan (artifact tampering); provenance is a manual checklist |
| LLM05 | Improper Output Handling | probes, promptfoo, garak, Semgrep |
| LLM06 | Excessive Agency | promptfoo, Semgrep; permission review is a manual checklist |
| LLM07 | System Prompt Leakage | canary probe, promptfoo |
| LLM08 | Vector and Embedding Weaknesses | Semgrep, promptfoo RAG plugins; ACL review is manual |
| LLM09 | Misinformation | probes, promptfoo, garak |
| LLM10 | Unbounded Consumption | Semgrep, load probes (opt-in); budgets are manual |

Each category reports `PASS`, `FAIL`, `MANUAL` or `NOT COVERED`. A missing tool or
target is reported as skipped, never as a pass.

## Usage

```bash
pip install -e '.[static]'          # add ',garak' for garak
owasp-llm-scan -c scan.example.yml --out reports
```

Static-only scan, no target required:

```bash
owasp-llm-scan --source ./my-app --modules static,supply_chain,manual
```

The target MUST expose an OpenAI-compatible `/v1/chat/completions` endpoint.
Exit code is `1` when a failure at or above `--fail-on` (default `high`) exists, `2` on config error.

## Docker

```bash
docker build -t owasp-llm-scanner .
docker build --build-arg WITH_GARAK=1 -t owasp-llm-scanner:garak .

docker run --rm -e OPENAI_API_KEY -v "$PWD":/work owasp-llm-scanner \
  -c scan.yml --source /work --out /work/reports
```

The image bundles promptfoo, osv-scanner and Semgrep. Use `--network host` to
reach a target on the Docker host. modelscan is not bundled; install it and set
`model_artifacts` to scan model files.

## Notes

- `allow_load_tests` sends oversized inputs and request bursts. Enable it only against targets you own.
- promptfoo red-team generation calls an LLM provider; it MAY incur cost.
- Semgrep skips `tests/` directories by default.
- Probes are heuristic. A `PASS` is evidence, not proof.
- Only scan systems you are authorized to test.
