# Security Policy

## Reporting a vulnerability

Please do not open a public issue for a security problem.

Use GitHub's private vulnerability reporting: the "Report a vulnerability" button
under the repository's Security tab
(<https://github.com/elaous/wasp/security/advisories/new>). If it is not
available, open an issue asking the maintainer to contact you privately, without
describing the problem.

Include the impact, steps to reproduce and any suggested fix.

Only the latest commit on `main` is supported.

## Scope

In scope: a scan that reports `PASS` for something it did not check or that
failed, leaking the target's API key, and code execution from scanned sources or
configuration. Problems in the third-party tools wasp runs SHOULD be reported to
their projects.
