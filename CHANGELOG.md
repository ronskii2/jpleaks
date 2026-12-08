# Changelog

All notable changes to `jpleaks` are documented in this file.

## [0.1.0] - 2026-12-08

### Added
- Initial release of `jpleaks`, a fast offline secret and Japanese PII scanner in Rust.
- **30 built-in rules** covering Japanese business SaaS (kintone, Chatwork, Backlog, LINE Messaging API, Sansan, freee, SmartHR, MoneyForward), Japanese payment/EC platforms (PAY.JP, PayPay OPA, Rakuten RMS, GMO-PG, KOMOJU, EC-CUBE), Japanese cloud/dev platforms (Sakura Cloud, microCMS, Qiita, esa.io, DocBase, Yahoo! JAPAN), and Japanese PII.
- **Algorithmic Japanese PII validators** with full-width Japanese digit normalization (`０-９`):
  - My Number (マイナンバー) Modulo-11 check digit (`--strict-pii` bare mode for CSV/SQL dumps & logs)
  - Driver's License Number (運転免許証番号) 51 prefectural Public Safety Commission codes + Modulo-11 11th-digit check
  - Basic Pension Number (基礎年金番号)
  - JCB Credit Card BIN `3528`–`3589` + Luhn check (excluding float fractions and test cards)
  - Corporate Number (法人番号) Modulo-9 check (opt-in via `--include-public-id`)
- **Drop-in `gitleaks-jp.toml`** (`jpleaks export-gitleaks`) extending default Gitleaks rules, verified against `zricethezav/gitleaks`.
- Scan modes: working tree (respecting `.gitignore` and `.jpleaksignore`), Git staged diff (`--staged`), Git commit history (`--git-history`), and stdin (`-`).
- Output formats: bilingual terminal report (`--lang ja` / `--lang en` with per-service revocation steps), JSON, and SARIF 2.1.0.
- GitHub Action (`action.yml`), `pre-commit` hook (`.pre-commit-hooks.yaml`), `llms.txt`, and AI agent setup skill (`skills/jpleaks/SKILL.md`).
