use jpleaks::gitleaks_export::generate_gitleaks_toml;
use jpleaks::report::{format_json_report, format_sarif_report};
use jpleaks::rules::{compile_rules, Lang};
use jpleaks::scanner::{scan_text, Finding, ScanOptions, ScanStats};

fn scan_sample(text: &str, strict_pii: bool, include_public_id: bool) -> Vec<Finding> {
    let rules = compile_rules(strict_pii, include_public_id);
    let opts = ScanOptions::default();
    let mut findings = Vec::new();
    scan_text(text, "sample.txt", None, &rules, &opts, &mut findings);
    findings
}

#[test]
fn detects_japanese_saas_payment_and_infra_secrets() {
    let payjp_line = format!(
        r#"const key = "{}_{}";"#,
        "sk_live", "9a4c7e2b8f1d6035a9c2e4b7d1f8036c"
    );
    let komoju_line = format!(
        r#"KOMOJU_SECRET_KEY="{}_{}""#,
        "sk_live", "9pQ2rS5tU8vW1xY4zA7bC0dE3fG6hI"
    );

    let samples: [(&str, &str); 24] = [
        (
            "kintone-api-token",
            r#"X-Cybozu-API-Token: cJrAD9Es62qm0Z3eE6uzQQmaDxM3q9jiDay1oysX"#,
        ),
        (
            "kintone-password-auth",
            r#"X-Cybozu-Authorization: dXNlcm5hbWU6U3VwZXJTZWNyZXRQYXNzMTIz"#,
        ),
        (
            "chatwork-api-token",
            r#"X-ChatWorkToken: 9a7f3c8b2e4d1065a8c9f0e1b2d3c4a5"#,
        ),
        (
            "backlog-api-key-url",
            r#"https://acme.backlog.jp/api/v2/issues?apiKey=aB3dE6gH9jK2mN5pQ8rS1tU4vW7xY0zA2bC4dE6fG8hI0jK2lM4nO6pQ8rS0tU2v"#,
        ),
        (
            "backlog-api-key",
            r#"BACKLOG_API_KEY="aB3dE6gH9jK2mN5pQ8rS1tU4vW7xY0zA2bC4dE6fG8hI0jK2lM4nO6pQ8rS0tU2v""#,
        ),
        (
            "line-channel-access-token",
            r#"LINE_CHANNEL_ACCESS_TOKEN="7fK9mPq2RsT5vWx8YzA1bCd4EfG7hIj0KlM3nOp6QrS9tUv2WxY5zA8bCd1EfG4hIj7KlM0nOp3QrS6tUv9WxY2zA5bCd8EfG1hIj4KlM7nOp0QrS3tUv6WxY9zA==""#,
        ),
        (
            "line-channel-secret",
            r#"LINE_CHANNEL_SECRET=4c8f2b9e1d7a6053c8e2a9b4d1f7036e"#,
        ),
        (
            "sansan-api-key",
            r#"X-Sansan-Api-Key: 8f3a9c2d1e4b70659a2c4d8e1f3b5a7c"#,
        ),
        (
            "freee-api-secret",
            r#"FREEE_CLIENT_SECRET="pQ9rS2tU5vW8xY1zA4bC7dE0fG3hI6jK9lM2nO5pQ""#,
        ),
        (
            "smarthr-access-token",
            r#"SMARTHR_ACCESS_TOKEN="kL8mN1pQ4rS7tU0vW3xY6zA9bC2dE5fG8hI1jK4l""#,
        ),
        (
            "moneyforward-api-secret",
            r#"MONEYFORWARD_CLIENT_SECRET="mN2pQ5rS8tU1vW4xY7zA0bC3dE6fG9hI2jK5lM8n""#,
        ),
        ("payjp-live-secret-key", payjp_line.as_str()),
        (
            "paypay-opa-secret",
            r#"PAYPAY_API_SECRET="qR8sT1uV4wX7yZ0aB3cD6eF9gH2iJ5kL8mN1pQ4r""#,
        ),
        (
            "rakuten-rms-secret",
            r#"Authorization: ESA U1AyOTQ4NzEyMzQ1OlNMMjk0ODcxMjM0NTY3ODkw"#,
        ),
        ("gmo-pg-password", r#"GMO_SHOP_PASS="k9X#mP2qR7vL""#),
        ("komoju-secret-key", komoju_line.as_str()),
        (
            "eccube-auth-magic",
            r#"ECCUBE_AUTH_MAGIC=k9P2mQ7rS4vW8xY1zA3bC6dE9fG2hJ5k"#,
        ),
        (
            "sakura-cloud-token-secret",
            r#"SAKURACLOUD_ACCESS_TOKEN_SECRET="aB3dE6gH9jK2mN5pQ8rS1tU4vW7xY0zA2bC4dE6fG8hI0jK2lM4nO6pQ8rS0tU2v""#,
        ),
        (
            "microcms-api-key",
            r#"X-MICROCMS-API-KEY: 9f3c2a1b-4d5e-6f7a-8b9c-0d1e2f3a4b5c"#,
        ),
        (
            "qiita-access-token",
            r#"QIITA_ACCESS_TOKEN=8c7b6a5d4e3f2a1b0c9d8e7f6a5b4c3d2e1f0a9b"#,
        ),
        (
            "esa-access-token",
            r#"ESA_ACCESS_TOKEN=9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b9c8d7e6f5a4b3c2d1e0f9a8b"#,
        ),
        (
            "docbase-api-token",
            r#"X-DocBaseToken: qR9sT2uV5wX8yZ1aB4cD7eF0gH3iJ6kL"#,
        ),
        (
            "yahoo-japan-client-id",
            r#"const appId = "dj00aiZpPVhZejEyMzQ1Njc4OWFiY2RlZmdoaWprbG1ub3BxcnN0dXZ3eHl6";"#,
        ),
        (
            "yahoo-japan-client-secret",
            r#"YAHOO_CLIENT_SECRET="tU4vW7xY0zA3bC6dE9fG2hI5jK8lM1nO4pQ7rS0t""#,
        ),
    ];

    for (expected_rule, line) in samples {
        let hits = scan_sample(line, false, false);
        assert!(
            hits.iter().any(|h| h.rule_id == expected_rule),
            "expected rule {} to match line: {}",
            expected_rule,
            line
        );
    }
}

#[test]
fn detects_japanese_pii_with_checksums_and_fullwidth() {
    // Valid My Number (full-width)
    let hits = scan_sample("マイナンバー：１１１１－１１１１－１１１８", false, false);
    assert!(hits.iter().any(|h| h.rule_id == "jp-my-number"));

    // Invalid My Number (bad Mod-11 check digit) must NOT match
    let bad = scan_sample("マイナンバー：１１１１－１１１１－１１１０", false, false);
    assert!(bad.is_empty(), "invalid Mod-11 My Number should be ignored");

    // Bare My Number only matches in --strict-pii mode
    let bare_off = scan_sample("user_row,111111111118,tokyo", false, false);
    assert!(bare_off.is_empty());
    let bare_on = scan_sample("user_row,111111111118,tokyo", true, false);
    assert!(bare_on.iter().any(|h| h.rule_id == "jp-my-number-bare"));

    // Driver's license (Tokyo 30 + valid Mod-11 11th digit)
    let dl = scan_sample("運転免許証番号: 301234567810", false, false);
    assert!(dl.iter().any(|h| h.rule_id == "jp-drivers-license"));

    // Basic pension number
    let pen = scan_sample("基礎年金番号：1234-567890", false, false);
    assert!(pen.iter().any(|h| h.rule_id == "jp-basic-pension-number"));

    // JCB credit card (full-width, Luhn valid)
    let jcb = scan_sample(
        "カード番号 ３５２８－１２３４－５６７８－９０１２",
        false,
        false,
    );
    assert!(jcb.iter().any(|h| h.rule_id == "jp-jcb-card"));

    // Corporate number opt-in only
    let corp_off = scan_sample("法人番号: 7000012050002", false, false);
    assert!(corp_off.is_empty());
    let corp_on = scan_sample("法人番号: 7000012050002", false, true);
    assert!(corp_on.iter().any(|h| h.rule_id == "jp-corporate-number"));
}

#[test]
fn ignores_placeholders_floats_and_inline_allow() {
    let clean = r#"
X-Cybozu-API-Token: YOUR_KINTONE_API_TOKEN_EXAMPLE_1234567890
X-ChatWorkToken: 00000000000000000000000000000000
KINTONE_API_TOKEN="cJrAD9Es62qm0Z3eE6uzQQmaDxM3q9jiDay1oysX" # jpleaks:allow
マイナンバー: 1234-5678-9018
{"t_cur_page": 0.3528123456789012, "ratio": 0.111111111118}
"#;
    let hits = scan_sample(clean, true, false);
    assert!(hits.is_empty(), "expected 0 hits, got: {:?}", hits);
}

#[test]
fn outputs_valid_json_sarif_and_gitleaks_toml() {
    let hits = scan_sample(
        "X-Cybozu-API-Token: cJrAD9Es62qm0Z3eE6uzQQmaDxM3q9jiDay1oysX",
        false,
        false,
    );
    assert_eq!(hits.len(), 1);
    assert!(hits[0].match_display.contains("****"));

    let json_str = format_json_report(&hits, &ScanStats::default());
    let parsed: serde_json::Value = serde_json::from_str(&json_str).expect("valid JSON");
    assert_eq!(parsed["findings_count"], 1);

    let sarif_str = format_sarif_report(&hits, Lang::Ja);
    let sarif: serde_json::Value = serde_json::from_str(&sarif_str).expect("valid SARIF");
    assert_eq!(sarif["version"], "2.1.0");
    assert_eq!(
        sarif["runs"][0]["results"][0]["ruleId"],
        "kintone-api-token"
    );

    let toml = generate_gitleaks_toml();
    assert!(toml.contains("useDefault = true"));
    assert!(toml.contains("id = \"kintone-api-token\""));
    assert!(toml.contains("id = \"payjp-live-secret-key\""));
}
