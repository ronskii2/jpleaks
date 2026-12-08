# jpleaks

[![CI](https://github.com/ronskii2/jpleaks/actions/workflows/ci.yml/badge.svg)](https://github.com/ronskii2/jpleaks/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/ronskii2/jpleaks)](https://github.com/ronskii2/jpleaks/releases/latest)
[![License](https://img.shields.io/badge/license-MIT%20%2F%20Apache--2.0-blue.svg)](LICENSE-MIT)
[![Rust](https://img.shields.io/badge/rust-1.80%2B-orange.svg)](Cargo.toml)

> **[English README is here (README.md)](./README.md)**

**jpleaks** は、日本の主要SaaSシークレット・特定個人情報（マイナンバー等）に特化した **100% オフライン・単一バイナリの Rust 製スキャナー** と、既存の Gitleaks にすぐ追加できる **[`gitleaks-jp.toml`](./gitleaks-jp.toml)** ルールセットを提供するオープンソースプロジェクトです。

```text
  Gitリポジトリ · --staged · --git-history · ログ · CSV/SQLダンプ · stdin (AIプロンプト)
                                      │
                                      ▼
  ┌─────────────────────────────────────────────────────────────────────────┐
  │                        jpleaks (単一 Rust バイナリ)                     │
  │  30ルール: 国内SaaS · 決済/EC · クラウド/開発 · 検証済 日本PII          │
  │  全角数字(０-９)正規化 · エントロピー＆ダミー除外 · 完全オフライン      │
  └───────────────────┬─────────────────────────────────┬───────────────────┘
                      │                                 │
                      ▼                                 ▼
     日本語/英語 対処法つきレポート            gitleaks-jp.toml 出力
     JSON · SARIF 2.1.0 (GitHub Security)     (既存 Gitleaks をそのまま拡張)
```

`gitleaks`・`TruffleHog`・GitHub Secret Scanning などの海外製スキャナーは AWS や GitHub、Stripe には強い一方、日本企業の開発現場で日常的に使われる国内SaaSや日本の特定個人情報はほとんどカバーされていません。

- **Gitleaks デフォルト設定**：kintone、Chatwork、Backlog、freee、SmartHR、マネーフォワード、楽天RMS、GMO-PG、PAY.JP、PayPay、さくらのクラウド、microCMS、Sansan、EC-CUBE の専用ルールは **0件**。
- **TruffleHog（917ディテクター）**：国内サービスは LINE Messaging API のみ（LINE Notify はサービス終了済）。
- **GitHub Secret Scanning パートナーパターン**：調査した主要国内20サービスのうち対応は Backlog のみ。
- **日本の個人情報（PII）**：正規表現だけのスキャナーでは **マイナンバー（モジュラス11）** や **運転免許証番号（全国51公安委員会コード＋モジュラス11）** のチェックディジット検証、および **全角数字（`１２３４－５６７８－９０１２`）** の検出ができません。

---

## インストール

**方法1 — 既存の Gitleaks に国内SaaSルールを追加する（バイナリ不要・1行）：**

```sh
curl -sLO https://raw.githubusercontent.com/ronskii2/jpleaks/main/gitleaks-jp.toml
gitleaks detect --config gitleaks-jp.toml --source .
```

**方法2 — ビルド済みバイナリ（Linux / macOS）：**

[GitHub Releases](https://github.com/ronskii2/jpleaks/releases/latest) からアーカイブと `checksums.txt` をダウンロードできます。

**方法3 — Cargo でインストール（Rust 1.80+）：**

```sh
cargo install --git https://github.com/ronskii2/jpleaks
```

**方法4 — ソースからビルド：**

```sh
git clone https://github.com/ronskii2/jpleaks.git
cd jpleaks
cargo build --release   # target/release/jpleaks（約 2.6 MB の単一バイナリ）
```

---

## クイックスタート

```sh
# カレントディレクトリをスキャン（日本語対処法・再発行手順URLつき）
jpleaks scan . --lang ja

# pre-commit 用：ステージ済み差分のみスキャン
jpleaks scan . --staged --lang ja

# Git の過去コミット履歴をスキャン（後から削除したキーも検出）
jpleaks scan . --git-history --lang ja

# ログ・CSV/SQLダンプ・AIプロンプトを標準入力からスキャン（キーワードなし12桁マイナンバー検出）
cat app.log | jpleaks scan - --strict-pii --lang ja

# GitHub Code Scanning 用 SARIF 2.1.0 出力
jpleaks scan . --format sarif --lang ja > jpleaks.sarif
```

出力例（`--lang ja`）：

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

意図的なテストデータ等を除外したい場合は行末コメントに `jpleaks:allow`（または `gitleaks:allow`）を記載するか、`.jpleaksignore` にパスを追加してください。

---

## 実測ベンチマーク

国内SaaSキー8種＋全角マイナンバー（有効）＋運転免許証番号＋全角JCBカード（計11件の漏洩サンプル）に、**誤検知トラップとして「チェックディジット不正のマイナンバー1件」**を混ぜた比較結果：

| ツール | 検出数 (11件中) | 不正マイナンバー誤検知 | 国内サービス固有 RuleID | チェックディジット・全角PII対応 |
|---|---:|---:|---|---|
| デフォルト `gitleaks` | 4 / 11 (36%) | 0 | 不可（`generic-api-key` のみ） | 非対応 |
| `gitleaks -c gitleaks-jp.toml` | 8 / 11 (73%) | 0 | 対応（国内SaaS/決済 8件すべて） | 非対応（正規表現のみ） |
| **`jpleaks`** | **11 / 11 (100%)** | **0** | **対応** | **対応** |

### 実在する日本のオープンソース 5 リポジトリでの誤検知・速度検証

| リポジトリ | ファイル数 | 行数 | 実行時間 | 誤検知 (FP) |
|---|---:|---:|---:|---:|
| `EC-CUBE/ec-cube`（隠しファイル含む） | 2,214 | 351,578 | 423 ms | **0** |
| `kintone/js-sdk` | 335 | 34,316 | 48 ms | **0** |
| `line/line-bot-sdk-nodejs` | 503 | 29,846 | 40 ms | **0** |
| `microcmsio/microcms-js-sdk` | 82 | 32,043 | 51 ms | **0** |
| `sacloud/iaas-api-go` | 496 | 161,898 | 147 ms | **0** |
| **合計** | **3,630** | **609,681** | **約 0.71 秒** | **0** |

社内・個人開発の15リポジトリ（約200万行・7,442ファイル）でのドッグフーディングでも **誤検知 0件** を確認済みです。

---

## 対応ルール（計30ルール）

| カテゴリ | 対応サービス・識別子 |
|---|---|
| **国内業務SaaS (11)** | Cybozu kintone（`X-Cybozu-API-Token`, `X-Cybozu-Authorization`）、Chatwork（`X-ChatWorkToken`）、Backlog（URL内 `apiKey`／ヘッダー・環境変数）、LINE Messaging API（チャネルアクセストークン・チャネルシークレット）、Sansan（`X-Sansan-Api-Key`）、freee、SmartHR、マネーフォワード クラウド |
| **国内決済・EC (6)** | PAY.JP（`sk_live_`）、PayPay OPA（APIシークレット・`hmac OPA:` ヘッダー）、楽天RMS（`serviceSecret` / `licenseKey` / `Authorization: ESA`）、GMOペイメントゲートウェイ（`ShopPass` / `SitePass`）、KOMOJU、EC-CUBE（`ECCUBE_AUTH_MAGIC`） |
| **国内クラウド・開発ツール (7)** | さくらのクラウド（`SAKURACLOUD_ACCESS_TOKEN_SECRET`）、microCMS（`X-MICROCMS-API-KEY`）、Qiita / Qiita Team、esa.io、DocBase（`X-DocBaseToken`）、Yahoo! JAPAN（Client ID `dj00aiZp...`・OAuthシークレット） |
| **日本の個人情報・検証済 (6)** | マイナンバー（Mod-11＋`--strict-pii`）、運転免許証番号（全国51公安委員会コード＋Mod-11）、基礎年金番号、JCBクレジットカード番号（BIN `3528`–`3589`＋Luhn）、法人番号（Mod-9、`--include-public-id` 指定時のみ有効） |

---

## AIコーディングエージェントでの導入

`jpleaks` の全コマンドは**非対話・決定的な終了コード**（`0`: 問題なし / `1`: 漏洩候補あり / `2`: エラー）と `--format json` / `--format sarif` に対応しています。リポジトリにはエージェント向けインデックス（[`llms.txt`](llms.txt)）と Agent Skill（[`skills/jpleaks/SKILL.md`](skills/jpleaks/SKILL.md)）を同梱しています。

Claude Code / Codex / Cursor に以下をそのまま貼り付けるだけで監査と導入が完了します：

```text
jpleaks (https://github.com/ronskii2/jpleaks) の skills/jpleaks/SKILL.md に従って、このリポジトリを監査・保護してください：
1. `jpleaks scan . --format json --lang ja --no-exit-code` と `jpleaks scan . --git-history --format json --lang ja --no-exit-code` を実行（`--no-redact` は使わないこと）。
2. 本物の漏洩候補があれば、生のシークレット値を表示せずに無効化手順と参考URLをまとめて報告。
3. 意図的なテスト用ダミーデータに限り `jpleaks:allow` または `.jpleaksignore` を設定。
4. `.pre-commit-config.yaml` と `.github/workflows/jpleaks.yml`（SARIFアップロード付き）を追加（既に Gitleaks 導入済みの場合は `gitleaks-jp.toml` を連携）。
```

---

## GitHub Actions / `pre-commit` 連携

### GitHub Actions

```yaml
- uses: ronskii2/jpleaks@v0.1.0
  with:
    lang: ja
    sarif-file: jpleaks.sarif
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

## 設計原則と正直な限界（Honest Boundaries）

- **100% オフライン動作**：外部通信・テレメトリは一切行わないため、社外秘リポジトリやログ、DBダンプにも安全に実行できます。その代わり、検出したキーが現在も有効かどうかのオンライン検証（live check）は行いません。
- **デフォルトでマスク出力**：CIログからの二次漏洩を防ぐため、検出値は `cJrA****oysX` のように中央を伏せて出力します。
- **プレフィックスなしトークンの制約**：kintone（40文字英数字）や Chatwork（32文字hex）などは固有プレフィックスを持たないため、誤検知を防ぐ目的で HTTP ヘッダー名や変数名・URL の文脈と組み合わせて検出します。
- **`gitleaks-jp.toml` は正規表現のみ**：マイナンバーの Mod-11 検証や全角数字（`０-９`）の正規化には `jpleaks` バイナリ本体を使用してください。
- **法人番号は公開情報**：国税庁により法定公開されているため、デフォルトでは通知せず `--include-public-id` 指定時のみ検出します。

## ライセンス

[MIT](LICENSE-MIT) / [Apache-2.0](LICENSE-APACHE) デュアルライセンス。
