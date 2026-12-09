use std::io;
use std::path::Path;
use std::process::Command;

use ignore::gitignore::{Gitignore, GitignoreBuilder};

use crate::rules::CompiledRule;
use crate::scanner::{decode_japanese_aware, scan_text, Finding, ScanOptions, ScanStats};

fn load_jpleaksignore(repo: &Path) -> Option<Gitignore> {
    let ignore_file = repo.join(".jpleaksignore");
    if !ignore_file.is_file() {
        return None;
    }
    let mut builder = GitignoreBuilder::new(repo);
    let _ = builder.add(ignore_file);
    builder.build().ok()
}

/// Scan staged git changes (`git diff --cached -U0`) for pre-commit protection.
pub fn scan_staged(
    repo: &Path,
    rules: &[CompiledRule],
    opts: &ScanOptions,
) -> io::Result<(Vec<Finding>, ScanStats)> {
    let output = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(["diff", "--cached", "--no-color", "-U0"])
        .output()?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(io::Error::other(format!(
            "git diff --cached failed: {}",
            stderr.trim()
        )));
    }

    let diff = decode_japanese_aware(&output.stdout);
    let ign = load_jpleaksignore(repo);
    Ok(parse_and_scan_diff(&diff, None, ign.as_ref(), rules, opts))
}

/// Scan git commit history (`git log -p -U0`) for leaked secrets & Japanese PII.
pub fn scan_git_history(
    repo: &Path,
    max_commits: Option<usize>,
    rules: &[CompiledRule],
    opts: &ScanOptions,
) -> io::Result<(Vec<Finding>, ScanStats)> {
    let mut cmd = Command::new("git");
    cmd.arg("-C").arg(repo).args([
        "log",
        "--no-color",
        "--pretty=format:JPLEAKS_COMMIT:%H",
        "-p",
        "-U0",
    ]);
    if let Some(n) = max_commits {
        cmd.arg(format!("-n{}", n));
    }

    let output = cmd.output()?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(io::Error::other(format!(
            "git log failed: {}",
            stderr.trim()
        )));
    }

    let log = decode_japanese_aware(&output.stdout);
    let ign = load_jpleaksignore(repo);
    Ok(parse_and_scan_diff(&log, None, ign.as_ref(), rules, opts))
}

fn parse_and_scan_diff(
    diff: &str,
    default_commit: Option<&str>,
    ign: Option<&Gitignore>,
    rules: &[CompiledRule],
    opts: &ScanOptions,
) -> (Vec<Finding>, ScanStats) {
    let mut findings = Vec::new();
    let mut stats = ScanStats::default();
    let mut current_commit: Option<String> = default_commit.map(|s| s.to_string());
    let mut current_file = String::from("<diff>");
    let mut current_ignored = false;
    let mut current_line: usize = 0;
    let mut seen_files = std::collections::HashSet::new();

    for raw in diff.lines() {
        if let Some(sha) = raw.strip_prefix("JPLEAKS_COMMIT:") {
            current_commit = Some(sha.trim().chars().take(12).collect());
            continue;
        }
        if let Some(path) = raw.strip_prefix("+++ b/") {
            current_file = path.to_string();
            current_ignored = ign
                .map(|g| g.matched(&current_file, false).is_ignore())
                .unwrap_or(false);
            if !current_ignored {
                seen_files.insert(current_file.clone());
            }
            continue;
        }
        if raw.starts_with("@@ ") {
            if let Some(plus_part) = raw.split('+').nth(1) {
                let num_str: String = plus_part
                    .chars()
                    .take_while(|c| c.is_ascii_digit())
                    .collect();
                if let Ok(n) = num_str.parse::<usize>() {
                    current_line = n;
                }
            }
            continue;
        }
        if let Some(added) = raw.strip_prefix('+') {
            if raw.starts_with("+++") {
                continue;
            }
            if !current_ignored {
                let before = findings.len();
                scan_text(
                    added,
                    &current_file,
                    current_commit.as_deref(),
                    rules,
                    opts,
                    &mut findings,
                );
                for f in &mut findings[before..] {
                    f.line = current_line.max(1);
                }
                stats.lines_scanned += 1;
                stats.bytes_scanned += added.len() as u64;
            }
            current_line += 1;
        }
    }

    stats.files_scanned = seen_files.len();
    (findings, stats)
}
