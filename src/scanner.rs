use std::borrow::Cow;
use std::fs;
use std::io::{self, Read};
use std::path::Path;

use encoding_rs::{EUC_JP, SHIFT_JIS};
use ignore::WalkBuilder;
use serde::Serialize;

use crate::rules::{Category, CompiledRule, Severity, Validator};
use crate::validators::{
    is_placeholder, is_valid_corporate_number, is_valid_drivers_license, is_valid_jcb_card,
    is_valid_my_number, normalize_fullwidth, redact_secret, shannon_entropy,
};

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub rule_id: String,
    pub category: Category,
    pub severity: Severity,
    pub title_en: String,
    pub title_ja: String,
    pub file: String,
    pub line: usize,
    pub column: usize,
    pub match_display: String,
    pub commit: Option<String>,
    pub remediation_en: String,
    pub remediation_ja: String,
    pub docs_url: String,
}

#[derive(Debug, Clone)]
pub struct ScanOptions {
    pub redact: bool,
    pub max_file_bytes: u64,
    pub include_hidden: bool,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            redact: true,
            max_file_bytes: 5 * 1024 * 1024, // 5 MiB
            include_hidden: false,
        }
    }
}

#[derive(Debug, Default, Serialize)]
pub struct ScanStats {
    pub files_scanned: usize,
    pub bytes_scanned: u64,
    pub lines_scanned: usize,
}

/// Check if a byte slice looks like a binary file (null byte in the first 8 KiB).
fn is_binary(buf: &[u8]) -> bool {
    let probe = &buf[..buf.len().min(8192)];
    probe.contains(&0)
}

/// Check if a line explicitly opts out via inline comment.
fn has_inline_allow(line: &str) -> bool {
    line.contains("jpleaks:allow") || line.contains("gitleaks:allow")
}

/// Decode file bytes supporting UTF-8 (fast path) and legacy Japanese encodings
/// (Shift-JIS / CP932 and EUC-JP) commonly found in Windows CSV exports and older Japanese apps.
pub fn decode_japanese_aware(bytes: &[u8]) -> Cow<'_, str> {
    if let Ok(s) = std::str::from_utf8(bytes) {
        return Cow::Borrowed(s);
    }
    let (sjis, _, sjis_had_errors) = SHIFT_JIS.decode(bytes);
    if !sjis_had_errors {
        return sjis;
    }
    let (euc, _, euc_had_errors) = EUC_JP.decode(bytes);
    if !euc_had_errors {
        return euc;
    }
    sjis
}

/// Scan an in-memory text buffer line by line.
pub fn scan_text(
    text: &str,
    file_label: &str,
    commit: Option<&str>,
    rules: &[CompiledRule],
    opts: &ScanOptions,
    findings: &mut Vec<Finding>,
) -> usize {
    let mut line_count = 0usize;

    for (idx, raw_line) in text.lines().enumerate() {
        line_count += 1;
        if raw_line.is_empty() || raw_line.len() > 524_288 || has_inline_allow(raw_line) {
            continue;
        }

        let normalized = normalize_fullwidth(raw_line);
        let lower = normalized.to_lowercase();

        for rule in rules {
            // Fast keyword prefilter
            if !rule.keywords_lower.is_empty()
                && !rule.keywords_lower.iter().any(|kw| lower.contains(kw))
            {
                continue;
            }

            for caps in rule.regex.captures_iter(&normalized) {
                let secret_match = caps
                    .name("secret")
                    .or_else(|| caps.name("secret2"))
                    .or_else(|| caps.get(0));
                let m = match secret_match {
                    Some(m) => m,
                    None => continue,
                };
                let secret = m.as_str();

                // Filter placeholders & low-entropy tokens for secret rules
                if rule.spec.validator == Validator::None {
                    if is_placeholder(secret) {
                        continue;
                    }
                    if rule.spec.min_entropy > 0.0
                        && shannon_entropy(secret) < rule.spec.min_entropy
                    {
                        continue;
                    }
                } else {
                    // Algorithmic validation for Japanese PII
                    let valid = match rule.spec.validator {
                        Validator::MyNumber => is_valid_my_number(secret),
                        Validator::DriversLicense => is_valid_drivers_license(secret),
                        Validator::CorporateNumber => is_valid_corporate_number(secret),
                        Validator::JcbCard => is_valid_jcb_card(secret),
                        Validator::None => true,
                    };
                    if !valid {
                        continue;
                    }
                }

                let col = normalized[..m.start()].chars().count() + 1;
                let display = if opts.redact {
                    redact_secret(secret)
                } else {
                    secret.to_string()
                };

                findings.push(Finding {
                    rule_id: rule.spec.id.to_string(),
                    category: rule.spec.category,
                    severity: rule.spec.severity,
                    title_en: rule.spec.title_en.to_string(),
                    title_ja: rule.spec.title_ja.to_string(),
                    file: file_label.to_string(),
                    line: idx + 1,
                    column: col,
                    match_display: display,
                    commit: commit.map(|c| c.to_string()),
                    remediation_en: rule.spec.remediation_en.to_string(),
                    remediation_ja: rule.spec.remediation_ja.to_string(),
                    docs_url: rule.spec.docs_url.to_string(),
                });
            }
        }
    }

    line_count
}

pub fn scan_path(
    target: &Path,
    rules: &[CompiledRule],
    opts: &ScanOptions,
) -> io::Result<(Vec<Finding>, ScanStats)> {
    let mut findings = Vec::new();
    let mut stats = ScanStats::default();

    if target.is_file() {
        scan_single_file(target, rules, opts, &mut findings, &mut stats)?;
        return Ok((findings, stats));
    }

    let mut builder = WalkBuilder::new(target);
    builder
        .hidden(!opts.include_hidden)
        .git_ignore(true)
        .git_global(true)
        .git_exclude(true)
        .add_custom_ignore_filename(".jpleaksignore");

    for entry in builder.build().flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        // Always skip .git internals and common lockfiles/minified bundles
        if should_skip_path(path) {
            continue;
        }
        let _ = scan_single_file(path, rules, opts, &mut findings, &mut stats);
    }

    Ok((findings, stats))
}

fn should_skip_path(path: &Path) -> bool {
    for comp in path.components() {
        if let Some(s) = comp.as_os_str().to_str() {
            if matches!(s, ".git" | "node_modules" | "target" | "vendor" | ".venv") {
                return true;
            }
        }
    }
    if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
        if matches!(
            name,
            "Cargo.lock" | "package-lock.json" | "yarn.lock" | "pnpm-lock.yaml" | "composer.lock"
        ) {
            return true;
        }
        if name.ends_with(".min.js") || name.ends_with(".min.css") {
            return true;
        }
    }
    false
}

fn scan_single_file(
    path: &Path,
    rules: &[CompiledRule],
    opts: &ScanOptions,
    findings: &mut Vec<Finding>,
    stats: &mut ScanStats,
) -> io::Result<()> {
    let meta = fs::metadata(path)?;
    if meta.len() == 0 || meta.len() > opts.max_file_bytes {
        return Ok(());
    }
    let bytes = fs::read(path)?;
    if is_binary(&bytes) {
        return Ok(());
    }
    let text = decode_japanese_aware(&bytes);
    let label = path.to_string_lossy().to_string();
    let lines = scan_text(&text, &label, None, rules, opts, findings);
    stats.files_scanned += 1;
    stats.bytes_scanned += bytes.len() as u64;
    stats.lines_scanned += lines;
    Ok(())
}

pub fn scan_stdin(
    rules: &[CompiledRule],
    opts: &ScanOptions,
) -> io::Result<(Vec<Finding>, ScanStats)> {
    let mut buf = Vec::new();
    io::stdin().read_to_end(&mut buf)?;
    let text = decode_japanese_aware(&buf);
    let mut findings = Vec::new();
    let lines = scan_text(&text, "<stdin>", None, rules, opts, &mut findings);
    let stats = ScanStats {
        files_scanned: 1,
        bytes_scanned: buf.len() as u64,
        lines_scanned: lines,
    };
    Ok((findings, stats))
}
