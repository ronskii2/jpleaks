# jpleaks — rules for contributors and coding agents

## Engineering Axioms

1. **100% offline.** Zero telemetry, zero outbound HTTP/DNS calls, zero runtime network dependencies. `jpleaks` must remain safe to run on confidential corporate repositories, logs, and database dumps.
2. **Linear-time regexes only.** Every rule pattern in `src/rules.rs` must compile under Rust's `regex` crate (RE2-compatible, no lookarounds, immune to ReDoS) and export cleanly to `gitleaks-jp.toml` when `gitleaks_exportable = true`.
3. **Redacted by default.** Terminal, JSON, and SARIF output must mask secret middles unless `--no-redact` is explicitly requested by a human locally.
4. **No invented token formats.** Every new Japanese SaaS/payment/cloud rule must cite official vendor documentation (format, length, header/env convention, and official key-rotation URL) and include both positive and negative (placeholder / false-positive) tests in `tests/rules_integration.rs`.
5. **Checksum-backed Japanese PII.** Algorithmic validators in `src/validators.rs` must follow official statutory specifications (MIC Mod-11 for My Number, 51 Public Safety Commission codes + Mod-11 for Driver's License, NTA Mod-9 for Corporate Number, BIN + Luhn for JCB) and handle full-width Japanese digits (`０-９`) without corrupting katakana `ー` (`U+30FC`).

## Verification Gate

Before committing or opening a PR, all of the following must pass:

```sh
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo run -- export-gitleaks -o /tmp/gitleaks-jp.toml && diff -u gitleaks-jp.toml /tmp/gitleaks-jp.toml
cargo run -- scan .
```

When changing `src/rules.rs`, regenerate `gitleaks-jp.toml` via `cargo run -- export-gitleaks -o gitleaks-jp.toml` and verify it loads cleanly in `zricethezav/gitleaks`.
