# Contributing to jpleaks

Thank you for helping improve secret and Japanese PII detection for Japanese engineering teams.

## Prerequisites

- Rust 1.80+ (`cargo`, `rustfmt`, `clippy`)
- Optional: Docker (to verify exported `gitleaks-jp.toml` against `zricethezav/gitleaks`)

## Adding a New Japanese SaaS or PII Rule

1. **Verify the official format** from vendor documentation (prefix, length, character set, HTTP header name, common env var names, and official revocation/rotation docs URL).
2. Add the rule in `src/rules.rs` with:
   - `title_en` and `title_ja`
   - `remediation_en` and `remediation_ja` (clear, concrete rotation steps)
   - `docs_url`
   - `keywords` for fast prefiltering and `min_entropy` to prevent false positives
3. Add **both** true-positive and false-positive/placeholder test cases in `tests/rules_integration.rs`.
4. Regenerate `gitleaks-jp.toml`:
   ```sh
   cargo run -- export-gitleaks -o gitleaks-jp.toml
   ```
5. Run the full verification gate:
   ```sh
   cargo fmt --all -- --check
   cargo clippy --all-targets -- -D warnings
   cargo test --all-targets
   cargo run -- scan .
   ```

## Pull Requests

- Keep rules high-signal: test any new rule against at least one real Japanese open-source repository and confirm zero unexpected false positives.
- Never include real credentials or real Japanese PII in tests, commits, or PR descriptions.
