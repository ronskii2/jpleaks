use std::collections::HashMap;

/// Normalize Japanese full-width ASCII digits/letters/punctuation and common dashes
/// to half-width ASCII so PII and tokens in Japanese CSVs, logs, and docs are matched cleanly.
pub fn normalize_fullwidth(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        let mapped = match ch {
            '\u{FF10}'..='\u{FF19}' => char::from_u32(ch as u32 - 0xFF10 + '0' as u32).unwrap(),
            '\u{FF21}'..='\u{FF3A}' => char::from_u32(ch as u32 - 0xFF21 + 'A' as u32).unwrap(),
            '\u{FF41}'..='\u{FF5A}' => char::from_u32(ch as u32 - 0xFF41 + 'a' as u32).unwrap(),
            '\u{3000}' => ' ',
            '\u{FF0D}' | '\u{2010}' | '\u{2011}' | '\u{2012}' | '\u{2013}' | '\u{2014}'
            | '\u{2015}' | '\u{2212}' => '-',
            '\u{FF1A}' => ':',
            '\u{FF1D}' => '=',
            '\u{FF02}' => '"',
            '\u{FF07}' => '\'',
            _ => ch,
        };
        out.push(mapped);
    }
    out
}

/// Extract only ASCII digits after normalizing full-width digits.
pub fn digits_only(input: &str) -> String {
    normalize_fullwidth(input)
        .chars()
        .filter(|c| c.is_ascii_digit())
        .collect()
}

/// Compute Shannon entropy (bits per character).
pub fn shannon_entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let mut counts: HashMap<char, usize> = HashMap::new();
    let mut total = 0usize;
    for ch in s.chars() {
        *counts.entry(ch).or_insert(0) += 1;
        total += 1;
    }
    let len = total as f64;
    counts.values().fold(0.0, |acc, &c| {
        let p = (c as f64) / len;
        acc - p * p.log2()
    })
}

/// Heuristic filter for obvious dummy/placeholder values in docs and tests.
pub fn is_placeholder(secret: &str) -> bool {
    let lower = secret.to_ascii_lowercase();
    if lower.is_empty() {
        return true;
    }

    // All identical characters (e.g., "0000000000000000", "xxxxxxxxxxxxxxxx")
    let first = lower.chars().next().unwrap();
    if lower.chars().all(|c| c == first) {
        return true;
    }

    // Very small distinct character set for long strings (e.g., "abababab...", "01010101...")
    let mut uniq: Vec<char> = lower.chars().collect();
    uniq.sort_unstable();
    uniq.dedup();
    if lower.len() >= 16 && uniq.len() <= 3 {
        return true;
    }

    const PLACEHOLDER_SUBSTRINGS: &[&str] = &[
        "example",
        "sample",
        "dummy",
        "placeholder",
        "your_token",
        "your-token",
        "your_api",
        "your-api",
        "your_secret",
        "your-secret",
        "your_key",
        "your-key",
        "changeme",
        "change_me",
        "change_this",
        "replace_me",
        "replace-me",
        "insert_here",
        "xxxxxxxx",
        "00000000",
        "12345678",
        "abcdefgh",
        "deadbeef",
        "cafebabe",
        "test_token",
        "test-token",
        "fake_token",
        "fake-token",
        "mock_token",
        "mock-token",
        "hogehoge",
        "fugafuga",
        "piyopiyo",
    ];

    for marker in PLACEHOLDER_SUBSTRINGS {
        if lower.contains(marker) {
            return true;
        }
    }

    // Common sequential patterns like "0123456789" or "1234567890"
    if lower.contains("0123456789") || lower.contains("1234567890") {
        return true;
    }

    // Code / environment-variable / template references rather than hardcoded secret literals
    if looks_like_code_reference(secret) {
        return true;
    }

    false
}

/// Detect code expressions, environment variable references, and plain identifier names
/// that frequently appear on the right-hand side of `key = ...` assignments in real source code.
pub fn looks_like_code_reference(secret: &str) -> bool {
    let trimmed = secret.trim();
    if trimmed.is_empty() {
        return true;
    }
    // Shell/template variable expansion: $VAR, ${VAR}, %VAR%, {{var}}, <VAR>
    if trimmed.starts_with('$')
        || trimmed.starts_with('%')
        || trimmed.starts_with('<')
        || trimmed.starts_with('{')
    {
        return true;
    }

    let lower = trimmed.to_ascii_lowercase();
    const CODE_PREFIXES: &[&str] = &[
        "process.env.",
        "env.",
        "os.env",
        "os.getenv",
        "std::env",
        "config.",
        "settings.",
        "secrets.",
        "vault.",
        "params.",
        "req.",
        "ctx.",
        "this.",
        "self.",
    ];
    if CODE_PREFIXES.iter().any(|p| lower.starts_with(p)) {
        return true;
    }

    // Plain snake_case or SCREAMING_SNAKE_CASE identifier with no digits (e.g., `get_shop_pass`, `FREEE_CLIENT_SECRET_PROD`)
    // Real random tokens/secrets do not consist purely of English-style underscore-separated letters without digits.
    let has_digit = trimmed.chars().any(|c| c.is_ascii_digit());
    let has_underscore = trimmed.contains('_');
    if !has_digit && has_underscore {
        let all_lower_id = trimmed.chars().all(|c| c.is_ascii_lowercase() || c == '_');
        let all_upper_id = trimmed.chars().all(|c| c.is_ascii_uppercase() || c == '_');
        if all_lower_id || all_upper_id {
            return true;
        }
    }

    // Dotted property chain with no digits (e.g. `app.config.shop_pass`)
    !has_digit
        && trimmed.contains('.')
        && trimmed
            .chars()
            .all(|c| c.is_ascii_alphabetic() || c == '.' || c == '_')
}

/// Official Japanese My Number (個人番号 / マイナンバー) 12-digit Modulo-11 check digit.
/// Spec: MIC Notification (総務省告示) — weights from left to right for digits 1..11:
/// [6, 5, 4, 3, 2, 7, 6, 5, 4, 3, 2].
/// Remainder r = sum % 11; check digit = if r <= 1 { 0 } else { 11 - r }.
pub fn is_valid_my_number(raw: &str) -> bool {
    let d = digits_only(raw);
    if d.len() != 12 {
        return false;
    }
    // Reject all-same or trivial sequential numbers (e.g. 000000000000, 123456789012)
    let bytes = d.as_bytes();
    if bytes.iter().all(|&b| b == bytes[0]) {
        return false;
    }
    if d == "123456789018" {
        // Widely used documentation sample My Number
        return false;
    }

    const WEIGHTS: [u32; 11] = [6, 5, 4, 3, 2, 7, 6, 5, 4, 3, 2];
    let sum: u32 = bytes[..11]
        .iter()
        .zip(WEIGHTS.iter())
        .map(|(&b, &w)| ((b - b'0') as u32) * w)
        .sum();
    let rem = sum % 11;
    let expected = if rem <= 1 { 0 } else { 11 - rem };
    let actual = (bytes[11] - b'0') as u32;
    actual == expected
}

/// Official 51 Japanese Prefectural Public Safety Commission codes (公安委員会コード)
/// for the first 2 digits of a Japanese Driver's License number.
const VALID_PREF_CODES: &[u32] = &[
    10, 11, 12, 13, 14, // Hokkaido
    20, 21, 22, 23, 24, 25, // Tohoku
    30, // Tokyo
    40, 41, 42, 43, 44, 45, 46, 47, 48, 49, // Kanto / Koshinetsu / Shizuoka
    50, 51, 52, 53, 54, 55, // Hokuriku / Chubu
    60, 61, 62, 63, 64, 65, // Kansai
    70, 71, 72, 73, 74, // Chugoku
    80, 81, 82, 83, // Shikoku
    90, 91, 92, 93, 94, 95, 96, 97, // Kyushu / Okinawa
];

/// Official Japanese Driver's License Number (運転免許証番号) validator:
/// - 12 digits
/// - Digits 1-2: valid prefectural Public Safety Commission code (10..97)
/// - Digit 11: Modulo-11 check digit over digits 1..10 with weights [5,4,3,2,7,6,5,4,3,2]
///   check = (11 - (sum % 11)) % 10
pub fn is_valid_drivers_license(raw: &str) -> bool {
    let d = digits_only(raw);
    if d.len() != 12 {
        return false;
    }
    let bytes = d.as_bytes();
    if bytes.iter().all(|&b| b == bytes[0]) {
        return false;
    }
    let pref = ((bytes[0] - b'0') as u32) * 10 + ((bytes[1] - b'0') as u32);
    if !VALID_PREF_CODES.contains(&pref) {
        return false;
    }

    const WEIGHTS: [u32; 10] = [5, 4, 3, 2, 7, 6, 5, 4, 3, 2];
    let sum: u32 = bytes[..10]
        .iter()
        .zip(WEIGHTS.iter())
        .map(|(&b, &w)| ((b - b'0') as u32) * w)
        .sum();
    let rem = sum % 11;
    let expected = if rem <= 1 { 0 } else { 11 - rem };
    let actual = (bytes[10] - b'0') as u32;
    actual == expected
}

/// Official Japanese Corporate Number (法人番号) 13-digit Modulo-9 validator.
/// Leading digit (digit 1) is the check digit: 9 - (sum % 9), where digits 2..13
/// from RIGHT to LEFT have alternating weights 1, 2, 1, 2...
/// (Equivalently left-to-right on bytes[1..13]: weights [2,1,2,1,2,1,2,1,2,1,2,1]).
pub fn is_valid_corporate_number(raw: &str) -> bool {
    let d = digits_only(raw);
    if d.len() != 13 {
        return false;
    }
    let bytes = d.as_bytes();
    if bytes.iter().all(|&b| b == bytes[0]) {
        return false;
    }
    let check_digit = (bytes[0] - b'0') as u32;
    if check_digit == 0 {
        return false;
    }
    let sum: u32 = bytes[1..13]
        .iter()
        .enumerate()
        .map(|(i, &b)| {
            let weight = if i % 2 == 0 { 2 } else { 1 };
            ((b - b'0') as u32) * weight
        })
        .sum();
    let expected = 9 - (sum % 9);
    check_digit == expected
}

/// JCB Credit Card validator (16 digits, BIN range 3528-3589, Luhn check).
pub fn is_valid_jcb_card(raw: &str) -> bool {
    let d = digits_only(raw);
    if d.len() != 16 {
        return false;
    }
    let prefix: u32 = match d[..4].parse() {
        Ok(v) => v,
        Err(_) => return false,
    };
    if !(3528..=3589).contains(&prefix) {
        return false;
    }
    // Common documented test cards
    const TEST_CARDS: &[&str] = &["3528000000000007", "3530111333300000", "3566002020360505"];
    if TEST_CARDS.contains(&d.as_str()) {
        return false;
    }
    // Reject obvious synthetic patterns like 352800000000000x
    if d[4..14].chars().all(|c| c == '0') {
        return false;
    }
    luhn_check(&d)
}

pub fn luhn_check(digits: &str) -> bool {
    let mut sum = 0u32;
    let mut double = false;
    for ch in digits.chars().rev() {
        let mut v = match ch.to_digit(10) {
            Some(x) => x,
            None => return false,
        };
        if double {
            v *= 2;
            if v > 9 {
                v -= 9;
            }
        }
        sum += v;
        double = !double;
    }
    sum.is_multiple_of(10)
}

/// Redact the middle of a secret/PII match so logs and CI output never re-leak it.
pub fn redact_secret(secret: &str) -> String {
    let chars: Vec<char> = secret.chars().collect();
    let len = chars.len();
    if len <= 6 {
        return "*".repeat(len);
    }
    let keep = if len >= 20 { 4 } else { 3 };
    let head: String = chars[..keep].iter().collect();
    let tail: String = chars[len - keep..].iter().collect();
    format!("{}****{}", head, tail)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_my_number_valid_and_invalid() {
        // 11111111111 -> sum of weights [6,5,4,3,2,7,6,5,4,3,2] = 47 -> 47 % 11 = 3 -> check = 11 - 3 = 8
        assert!(is_valid_my_number("111111111118")); // jpleaks:allow
        assert!(is_valid_my_number("1111-1111-1118")); // jpleaks:allow
        assert!(is_valid_my_number("１１１１－１１１１－１１１８")); // jpleaks:allow
        assert!(!is_valid_my_number("111111111111")); // wrong check digit & all same
        assert!(!is_valid_my_number("111111111110")); // wrong check digit
        assert!(!is_valid_my_number("123456789018")); // official sample excluded
    }

    #[test]
    fn test_drivers_license_valid_and_invalid() {
        // Pref 30 (Tokyo), digits 1..10 = "3012345678"
        // sum = 3*5 + 0*4 + 1*3 + 2*2 + 3*7 + 4*6 + 5*5 + 6*4 + 7*3 + 8*2
        //     = 15 + 0 + 3 + 4 + 21 + 24 + 25 + 24 + 21 + 16 = 153
        // 153 % 11 = 10 -> check = 11 - 10 = 1 -> "301234567810"
        assert!(is_valid_drivers_license("301234567810")); // jpleaks:allow
        assert!(is_valid_drivers_license("３０１２３４５６７８１０")); // jpleaks:allow
        assert!(!is_valid_drivers_license("301234567820")); // wrong check digit
        assert!(!is_valid_drivers_license("991234567810")); // invalid prefecture code 99
    }

    #[test]
    fn test_corporate_number_valid_and_invalid() {
        // National Tax Agency Japan Corporate Number: 7000012050002
        assert!(is_valid_corporate_number("7000012050002"));
        assert!(is_valid_corporate_number("７００００１２０５０００２"));
        assert!(!is_valid_corporate_number("8000012050002"));
    }

    #[test]
    fn test_jcb_card() {
        // Valid non-test JCB card (Luhn verified)
        // 3528 1234 5678 901? -> check digit calculation:
        // digits from right (excluding check): 1(d=2), 0(0), 9(d=9), 8(8), 7(d=5), 6(6), 5(d=1), 4(4), 3(d=6), 2(2), 1(d=2), 8(8), 2(d=4), 5(5), 3(d=6)
        // sum = 2+0+9+8+5+6+1+4+6+2+2+8+4+5+6 = 68 -> check = 2
        assert!(is_valid_jcb_card("3528-1234-5678-9012")); // jpleaks:allow
        assert!(is_valid_jcb_card("３５２８－１２３４－５６７８－９０１２")); // jpleaks:allow
        assert!(!is_valid_jcb_card("3528-1234-5678-9013")); // invalid Luhn
        assert!(!is_valid_jcb_card("3528-0000-0000-0007")); // known test card
    }

    #[test]
    fn test_entropy_and_placeholder() {
        assert!(shannon_entropy("cJrAD9Es62qm0Z3eE6uzQQmaDxM3q9jiDay1oysX") > 4.2);
        assert!(shannon_entropy("aaaaaaaaaaaaaaaaaaaa") == 0.0);
        assert!(is_placeholder("YOUR_KINTONE_API_TOKEN_EXAMPLE_1234567890"));
        assert!(is_placeholder("00000000000000000000000000000000"));
        assert!(!is_placeholder("cJrAD9Es62qm0Z3eE6uzQQmaDxM3q9jiDay1oysX"));
    }
}
