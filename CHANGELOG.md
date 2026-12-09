# Changelog

All notable changes to `jpleaks` are documented in this file.

## [0.1.1] - 2026-12-09

### Fixed
- **Legacy Japanese encodings (Shift-JIS / CP932 & EUC-JP):** Automatically decodes non-UTF-8 Shift-JIS and EUC-JP CSV exports and logs so Japanese PII keywords (`マイナンバー`, `運転免許証番号`, `基礎年金番号`) are detected instead of turning into U+FFFD replacement characters.
- **False positives on code/env references:** Filtered out shell/template variables (`$GMO_SHOP_PASS`, `${VAR}`), dotted env/config expressions (`process.env.FREEE_OAUTH_CLIENT_SECRET_PROD`, `config.smarthr_token`), and plain digit-less `snake_case`/`SCREAMING_SNAKE_CASE` identifiers (`get_shop_pass`).
- **`.jpleaksignore` in Git modes:** `--staged` and `--git-history` now honor `.jpleaksignore` consistently with filesystem scans.
- **Long single-line JSON/SQL dumps:** Raised per-line scan ceiling from 16 KiB to 512 KiB so single-line structured logs and SQL `INSERT` dumps are no longer silently skipped.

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
