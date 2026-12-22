# Contributing

## Setup and tests

```bash
pip install -e '.[dev,static]'
pytest -q
```

## Pull requests

- Changes to behaviour MUST come with a test.
- A missing tool, missing target or unsupported input MUST NOT be reported as a pass.
- New dependencies SHOULD be avoided.
- Contributions are licensed under Apache-2.0, see [LICENSE](LICENSE).

Report security problems as described in [SECURITY.md](SECURITY.md).
