---
name: jpleaks
description: Audit a repository, logs, or CSV/SQL dumps for leaked Japanese SaaS API keys and checksum-verified Japanese PII (My Number, Driver's License, JCB), and wire jpleaks or gitleaks-jp.toml into pre-commit and GitHub Actions.
---

# jpleaks Setup & Audit Procedure

Use this procedure when asked to scan a project for Japanese secret/PII leaks or set up `jpleaks` in CI / `pre-commit`.

## Safety Rules

1. **Never pass `--no-redact` when pasting output into chat, PRs, issues, or CI logs.** Default redaction (`cJrA****oysX`) prevents re-leaking secrets.
2. **Never commit real secrets or real My Numbers into test fixtures.** Use synthetic invalid values or comment-marked test vectors (`jpleaks:allow`).
3. **Treat `CRITICAL` Japanese PII findings (My Number, JCB PAN) and production keys (kintone, SmartHR, PAY.JP, PayPay, Sakura Cloud) as immediate rotation incidents** — deleting a line in `HEAD` does not remove it from Git history.

## Step 1: Install or Verify Binary

Check if `jpleaks` is installed:

```sh
jpleaks --version
```

If missing, install from source (`cargo install --git https://github.com/ronskii2/jpleaks`) or download a prebuilt binary from GitHub Releases (`https://github.com/ronskii2/jpleaks/releases/latest`).

If the user already uses `gitleaks` and only wants Japanese SaaS rules without adding a new binary:

```sh
curl -sLO https://raw.githubusercontent.com/ronskii2/jpleaks/main/gitleaks-jp.toml
gitleaks detect --config gitleaks-jp.toml --source .
```

## Step 2: Run an Initial Non-Interactive Audit

Scan the working tree (use `--format json` for structured parsing, `--lang ja` for Japanese remediation text):

```sh
jpleaks scan . --format json --lang ja --no-exit-code
```

To also audit Git commit history (catches secrets that were committed and later deleted):

```sh
jpleaks scan . --git-history --format json --lang ja --no-exit-code
```

To audit raw CSV/SQL exports or application logs where My Numbers appear without column headers or keywords:

```sh
cat export.csv | jpleaks scan - --strict-pii --lang ja
```

## Step 3: Triage Findings

For each finding reported:
1. Confirm whether it is a real secret/PII or an intentional fixture.
2. **Real leak:**
   - Do **not** print the full value.
   - Give the user the exact revocation instructions and `docs_url` from the finding.
   - Move credentials to environment variables / secret manager and rewrite Git history (`git filter-repo`) if already pushed.
3. **Intentional test fixture:**
   - Add an inline `jpleaks:allow` comment on the line, or add the fixture path to `.jpleaksignore`.

## Step 4: Wire Continuous Protection

Choose one or both:

- **Local `pre-commit` hook** (`.pre-commit-config.yaml`):
  ```yaml
  repos:
    - repo: https://github.com/ronskii2/jpleaks
      rev: v0.1.0
      hooks:
        - id: jpleaks
  ```
- **GitHub Actions workflow** (`.github/workflows/jpleaks.yml`):
  ```yaml
  name: jpleaks
  on: [push, pull_request]
  jobs:
    scan:
      runs-on: ubuntu-latest
      permissions:
        security-events: write
      steps:
        - uses: actions/checkout@v4
        - uses: ronskii2/jpleaks@v0.1.0
          with:
            lang: ja
            sarif-file: jpleaks.sarif
        - uses: github/codeql-action/upload-sarif@v3
          if: always()
          with:
            sarif_file: jpleaks.sarif
  ```

## Exit Codes

- `0`: No leaks found (or `--no-exit-code` passed).
- `1`: One or more potential leaks detected.
- `2`: Operational/CLI error (invalid path, git command failure, unreadable target).
