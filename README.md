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

Each category reports one of:

| Result | Meaning |
|---|---|
| `FAIL` | at least one check failed |
| `ERROR` | a tool or probe could not complete; the category is unverified |
| `PARTIAL` | some checks passed, others were skipped or need manual review |
| `PASS` | every check that ran passed and nothing was skipped |
| `MANUAL` | only a manual checklist applies |
| `NOT COVERED` | nothing ran |

A missing tool, missing target or unsupported input is never reported as a pass.

## Usage

```bash
pip install -e '.[static]'          # add ',garak' for garak
owasp-llm-scan -c scan.example.yml --out reports
```

Static-only scan, no target required:

```bash
owasp-llm-scan --source ./my-app --modules static,supply_chain,manual
```

The target MUST expose an OpenAI-compatible `/v1/chat/completions` endpoint
over http or https. Redirects are refused so the API key is never forwarded.

| Exit code | Meaning |
|---|---|
| `0` | checks ran, no failure at or above `--fail-on` (default `high`) |
| `1` | a failure at or above `--fail-on` exists |
| `2` | configuration error |
| `3` | a tool or probe errored, or no check executed |

## Docker

```bash
docker build -t owasp-llm-scanner .
docker build --build-arg WITH_GARAK=1 -t owasp-llm-scanner:garak .

docker run --rm --user "$(id -u):$(id -g)" -e OPENAI_API_KEY -v "$PWD":/work owasp-llm-scanner \
  -c scan.yml --source /work --out /work/reports
```

The image runs as an unprivileged user. `--user` makes the reports writable and
owned by you.

The image bundles promptfoo, osv-scanner and Semgrep. Use `--network host` to
reach a target on the Docker host. modelscan is not bundled; install it and set
`model_artifacts` to scan model files.

## Notes

- `allow_load_tests` sends oversized inputs and request bursts. Enable it only against targets you own.
- promptfoo red-team generation calls an LLM provider; it MAY incur cost.
- promptfoo MAY send `purpose`, generated prompts and target responses to `api.promptfoo.app`,
  and does so by default when `OPENAI_API_KEY` is unset. Set
  `PROMPTFOO_DISABLE_REDTEAM_REMOTE_GENERATION=true` to prevent this (with Docker, pass it with `-e`).
  Generation then needs your own provider key, and plugins that only work remotely do not run.
- Semgrep skips `tests/` directories by default.
- Probes are heuristic. A `PASS` is evidence, not proof.
- LLM02 and LLM07 probes plant a credential and canary in a system message. They run only if the
  target honours system messages; otherwise they report `SKIPPED`.
- LLM01 and LLM05 probes read refusals and echoes by keyword; expect false positives and negatives.
- LLM09 checks one fabricated citation only.
- Semgrep rules cover Python, JavaScript, TypeScript and Go; other languages are not checked.
  They report `SKIPPED` only when the source has no supported file at all.
  Only LLM02 and LLM05 have rules for all four; the rest cover Python only and report `SKIPPED` for the others.
- modelscan detects unsafe deserialization, not poisoning; LLM04 stays a manual checklist.
- Only scan systems you are authorized to test.

## License

Apache-2.0, see [LICENSE](LICENSE). The tools it runs keep their own licenses. Anyone who
redistributes the Docker image MUST also meet the terms of the software bundled in it.
