# jpleaks

[![CI](https://github.com/ronskii2/jpleaks/actions/workflows/ci.yml/badge.svg)](https://github.com/ronskii2/jpleaks/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/ronskii2/jpleaks)](https://github.com/ronskii2/jpleaks/releases/latest)
[![License](https://img.shields.io/badge/license-MIT%20%2F%20Apache--2.0-blue.svg)](LICENSE-MIT)
[![Rust](https://img.shields.io/badge/rust-1.80%2B-orange.svg)](Cargo.toml)

> **[日本語版 README はこちら (README.ja.md)](./README.ja.md)**

**jpleaks** is a fast, 100% offline secret and Japanese PII scanner written in Rust — paired with a drop-in [`gitleaks-jp.toml`](./gitleaks-jp.toml) ruleset for teams already running Gitleaks.

```text
  Git repos · --staged · --git-history · logs · CSV/SQL dumps · stdin (AI prompts)
                                      │
                                      ▼
  ┌─────────────────────────────────────────────────────────────────────────┐
  │                        jpleaks (single Rust binary)                     │
  │  30 rules: JP SaaS · Payments/EC · Cloud/Dev · Checksum-verified PII    │
  │  Full-width (０-９) normalizer · Entropy & placeholder filter · Offline  │
  └───────────────────┬─────────────────────────────────┬───────────────────┘
                      │                                 │
                      ▼                                 ▼
     Text (JA/EN revocation steps)             Export gitleaks-jp.toml
     JSON · SARIF 2.1.0 (GitHub Security)      (extends default Gitleaks)
```

Global secret scanners cover AWS, GitHub, and Stripe well, yet leave major Japanese platforms and statutory Japanese personal identifiers almost completely uncovered:

- **Gitleaks default config**: **0** rules for kintone, Chatwork, Backlog, freee, SmartHR, MoneyForward, Rakuten RMS, GMO-PG, PAY.JP, PayPay, Sakura Cloud, microCMS, Sansan, or EC-CUBE.
- **TruffleHog (917 detectors)**: only LINE Messaging API (and the retired LINE Notify).
- **GitHub Secret Scanning partner patterns**: only Backlog out of the 20 major Japanese platforms checked.
- **Japanese PII**: regex-only scanners cannot verify **My Number (マイナンバー)** Modulo-11 check digits, **Driver's License** prefectural Public Safety Commission codes + Modulo-11, or **full-width Japanese digits (`１２３４－５６７８－９０１２`)**.

---

## Install

**Option 1 — Drop-in ruleset for existing Gitleaks (zero new binaries):**

```sh
curl -sLO https://raw.githubusercontent.com/ronskii2/jpleaks/main/gitleaks-jp.toml
gitleaks detect --config gitleaks-jp.toml --source .
```

**Option 2 — Prebuilt binaries (Linux / macOS):**

Download static archives and `checksums.txt` from [GitHub Releases](https://github.com/ronskii2/jpleaks/releases/latest).

**Option 3 — Install with Cargo (Rust 1.80+):**

```sh
cargo install --git https://github.com/ronskii2/jpleaks
```

**Option 4 — Build from source:**

```sh
git clone https://github.com/ronskii2/jpleaks.git
cd jpleaks
cargo build --release   # produces single ~2.6 MB binary at target/release/jpleaks
```

---

## Quick Start

```sh
# Scan current repository (auto-selects Japanese output if LANG=ja*)
jpleaks scan .

# Scan with Japanese remediation instructions and official key-rotation links
jpleaks scan . --lang ja

# Pre-commit mode: scan only staged git changes
jpleaks scan . --staged

# Audit git commit history (catches secrets committed and later deleted)
jpleaks scan . --git-history

# Scan logs, SQL/CSV dumps, or LLM prompts via stdin (bare Mod-11 My Number mode)
cat app.log | jpleaks scan - --strict-pii --lang ja

# Output SARIF 2.1.0 for GitHub Code Scanning
jpleaks scan . --format sarif > jpleaks.sarif

# Export / refresh gitleaks-jp.toml directly from the binary
jpleaks export-gitleaks -o gitleaks-jp.toml
```

Sample output (`--lang ja`):

```text
[1] CRITICAL kintone-api-token — Cybozu kintone APIトークン
    場所:   <stdin>:1:21
    検出値: cJrA****oysX
    対処法: kintoneの「アプリの設定」→「カスタマイズ／サービス連携」→「APIトークン」から該当トークンを削除・再発行し、Git履歴からも除去してください。
    参考:   https://jp.cybozu.help/k/ja/app/api/api_token.html

[2] CRITICAL jp-my-number — マイナンバー（個人番号・チェックディジット検証済）
    場所:   <stdin>:2:8
    検出値: 111****118
    対処法: 特定個人情報（マイナンバー）の漏洩は個人情報保護委員会への報告義務対象です。直ちにファイル・Git履歴・ログから削除し、漏洩対応手順を実施してください。
    参考:   https://www.ppc.go.jp/legal/rouei/
```

Suppress an intentional test line with an inline `# jpleaks:allow` (or `// jpleaks:allow`, `gitleaks:allow`) comment, or list ignored paths in `.jpleaksignore`.

---

## Measured Comparison

Tested on a 12-line fixture containing **11 real-format Japanese leaks** (kintone API token, kintone `X-Cybozu-Authorization`, Chatwork, Backlog URL key, Rakuten RMS `ESA` header, GMO-PG `shop_pass`, Yahoo! Japan AppID, SmartHR token, full-width valid My Number, Tokyo Driver's License, full-width valid JCB card) plus **1 invalid Mod-11 My Number trap**:

| Tool | Detected (of 11) | Invalid My Number trap | Exact JP service RuleID | Checksum + full-width PII |
|---|---:|---:|---|---|
| Default `gitleaks` | 4 / 11 (36%) | 0 | No (`generic-api-key` only) | No |
| `gitleaks -c gitleaks-jp.toml` | 8 / 11 (73%) | 0 | Yes (all 8 SaaS/payment keys) | No (regex-only) |
| **`jpleaks`** | **11 / 11 (100%)** | **0** | **Yes** | **Yes** |

### Real-World False-Positive & Speed Benchmark (5 Japanese OSS Repositories)

| Repository | Files | Lines | Time | False Positives |
|---|---:|---:|---:|---:|
| `EC-CUBE/ec-cube` (incl. hidden files) | 2,214 | 351,578 | 423 ms | **0** |
| `kintone/js-sdk` | 335 | 34,316 | 48 ms | **0** |
| `line/line-bot-sdk-nodejs` | 503 | 29,846 | 40 ms | **0** |
| `microcmsio/microcms-js-sdk` | 82 | 32,043 | 51 ms | **0** |
| `sacloud/iaas-api-go` | 496 | 161,898 | 147 ms | **0** |
| **Total** | **3,630** | **609,681** | **~0.71 s** | **0** |

Additionally verified across 15 private/internal repositories (~2.0M lines, 7,442 files) during dogfooding: **0 false positives**.

---

## Covered Rules (30 built-in)

| Category | Covered Services & Identifiers |
|---|---|
| **Japanese Business SaaS (11)** | Cybozu kintone (`X-Cybozu-API-Token`, `X-Cybozu-Authorization`), Chatwork (`X-ChatWorkToken`), Nulab Backlog (URL `?apiKey=` & header/env), LINE Messaging API (Channel Access Token & Channel Secret), Sansan (`X-Sansan-Api-Key`), freee, SmartHR, MoneyForward Cloud |
| **Japanese Payments & EC (6)** | PAY.JP (`sk_live_`), PayPay OPA (API Secret & `hmac OPA:` header), Rakuten RMS (`serviceSecret`, `licenseKey`, `Authorization: ESA`), GMO Payment Gateway (`ShopPass`, `SitePass`), KOMOJU, EC-CUBE (`ECCUBE_AUTH_MAGIC`) |
| **Japanese Cloud & Dev (7)** | Sakura Cloud (`SAKURACLOUD_ACCESS_TOKEN_SECRET`), microCMS (`X-MICROCMS-API-KEY`), Qiita / Qiita Team, esa.io, DocBase (`X-DocBaseToken`), Yahoo! JAPAN (`dj00aiZp...` AppID & OAuth Client Secret) |
| **Japanese PII — Checksum-Verified (6)** | My Number / マイナンバー (Mod-11 + `--strict-pii` bare mode), Driver's License / 運転免許証番号 (51 prefecture codes + Mod-11), Basic Pension Number / 基礎年金番号, JCB Credit Card (`3528`–`3589` + Luhn), Corporate Number / 法人番号 (Mod-9, opt-in via `--include-public-id`) |

Run `jpleaks rules --lang en` or `jpleaks rules --lang ja` for the full table.

---

## Set up with your AI coding agent

Every `jpleaks` command is **non-interactive** with deterministic exit codes (`0` clean, `1` leaks found, `2` error) and `--format json` / `--format sarif` output. This repository ships an agent index ([`llms.txt`](llms.txt)) and an Agent Skill ([`skills/jpleaks/SKILL.md`](skills/jpleaks/SKILL.md)).

Paste this prompt into Claude Code, Codex, or Cursor to audit and protect your repository:

```text
Use jpleaks (https://github.com/ronskii2/jpleaks) and follow skills/jpleaks/SKILL.md to audit and protect this repository:
1. Run `jpleaks scan . --format json --lang ja --no-exit-code` and `jpleaks scan . --git-history --format json --lang ja --no-exit-code` (never pass `--no-redact` in output).
2. Summarize any real leaks with their exact revocation steps and links without printing raw secret values.
3. For intentional synthetic test fixtures only, add inline `jpleaks:allow` comments or `.jpleaksignore` entries.
4. Wire `jpleaks` into `.pre-commit-config.yaml` and `.github/workflows/jpleaks.yml` (with SARIF upload), or add `gitleaks-jp.toml` if this repo already uses Gitleaks.
```

---

## GitHub Actions & `pre-commit`

### GitHub Actions (with GitHub Code Scanning SARIF upload)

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

### `pre-commit`

```yaml
repos:
  - repo: https://github.com/ronskii2/jpleaks
    rev: v0.1.0
    hooks:
      - id: jpleaks
```

---

## Commands

| Command | Purpose |
|---|---|
| `jpleaks scan [PATH\|-]` | Scan files, directories (respecting `.gitignore` & `.jpleaksignore`), or stdin (`-`) |
| `jpleaks scan . --staged` | Scan only staged Git diff lines (`pre-commit` mode) |
| `jpleaks scan . --git-history [--max-commits N]` | Audit Git commit history diffs for previously committed leaks |
| `jpleaks rules [--lang ja\|en]` | Print all built-in rules, severities, and validator algorithms |
| `jpleaks export-gitleaks [-o FILE]` | Generate `gitleaks-jp.toml` extending Gitleaks defaults |

---

## Principles & Honest Boundaries

### Principles
- **100% offline**: Zero telemetry, zero network requests — safe for confidential Japanese corporate codebases, logs, and database dumps.
- **Redacted by default**: Secrets are masked (`cJrA****oysX`) in text, JSON, and SARIF outputs so CI logs never re-leak credentials.
- **Linear-time regexes only**: Built on Rust's `regex` engine (RE2-compatible, immune to ReDoS).

### Honest boundaries
- **No live API verification:** Because `jpleaks` is strictly offline, it cannot tell whether a leaked key is still active or already revoked. Treat every real hit as live until rotated.
- **Prefixless Japanese tokens need context:** Unlike Stripe (`sk_live_`) or GitHub (`ghp_`), services like kintone (40 alphanumeric chars), Chatwork (32 hex chars), and Backlog (64 alphanumeric chars) issue tokens without a unique vendor prefix. `jpleaks` relies on HTTP header names, variable names, or service URLs to avoid drowning teams in false positives — a bare unnamed 40-char string with no nearby `kintone`/`cybozu` context will not trigger a vendor-specific rule.
- **`gitleaks-jp.toml` is regex-only:** Gitleaks cannot execute Modulo-11 / Luhn check digits or normalize full-width Japanese digits (`０-９`). Use the native `jpleaks` binary when auditing Japanese PII, CSV/SQL dumps, or application logs.
- **Corporate Numbers (法人番号) are public by law:** Enabled only with `--include-public-id`, because Japan's National Tax Agency publishes Corporate Numbers openly.

---

## Development

```sh
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo run -- export-gitleaks -o /tmp/gitleaks-jp.toml && diff -u gitleaks-jp.toml /tmp/gitleaks-jp.toml
cargo run -- scan .
```

See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE).
