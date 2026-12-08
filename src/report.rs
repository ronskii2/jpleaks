use colored::Colorize;
use serde::Serialize;
use serde_json::json;

use crate::rules::{Lang, Severity, RULE_SPECS};
use crate::scanner::{Finding, ScanStats};

#[derive(Serialize)]
struct JsonReport<'a> {
    tool: &'static str,
    version: &'static str,
    stats: &'a ScanStats,
    findings_count: usize,
    findings: &'a [Finding],
}

pub fn print_text_report(findings: &[Finding], stats: &ScanStats, lang: Lang, elapsed_ms: u128) {
    if findings.is_empty() {
        match lang {
            Lang::Ja => println!(
                "{} 検出なし ({} ファイル, {} 行, {} ms)",
                "✓".green().bold(),
                stats.files_scanned,
                stats.lines_scanned,
                elapsed_ms
            ),
            Lang::En => println!(
                "{} No leaks found ({} files, {} lines, {} ms)",
                "✓".green().bold(),
                stats.files_scanned,
                stats.lines_scanned,
                elapsed_ms
            ),
        }
        return;
    }

    for (i, f) in findings.iter().enumerate() {
        let sev_badge = match f.severity {
            Severity::Critical => f.severity.as_str().red().bold(),
            Severity::High => f.severity.as_str().yellow().bold(),
            Severity::Medium => f.severity.as_str().cyan().bold(),
        };
        let title = match lang {
            Lang::Ja => &f.title_ja,
            Lang::En => &f.title_en,
        };
        let rem = match lang {
            Lang::Ja => &f.remediation_ja,
            Lang::En => &f.remediation_en,
        };

        let loc = match &f.commit {
            Some(sha) => format!("{} ({}:{}:{})", sha, f.file, f.line, f.column),
            None => format!("{}:{}:{}", f.file, f.line, f.column),
        };

        println!("[{}] {} {} — {}", i + 1, sev_badge, f.rule_id.bold(), title);
        match lang {
            Lang::Ja => {
                println!("    場所:   {}", loc);
                println!("    検出値: {}", f.match_display.magenta());
                println!("    対処法: {}", rem);
                println!("    参考:   {}", f.docs_url.dimmed());
            }
            Lang::En => {
                println!("    Location: {}", loc);
                println!("    Secret:   {}", f.match_display.magenta());
                println!("    Action:   {}", rem);
                println!("    Docs:     {}", f.docs_url.dimmed());
            }
        }
        println!();
    }

    match lang {
        Lang::Ja => println!(
            "{} {} 件の漏洩候補を検出しました ({} ファイル, {} 行, {} ms)",
            "!".red().bold(),
            findings.len(),
            stats.files_scanned,
            stats.lines_scanned,
            elapsed_ms
        ),
        Lang::En => println!(
            "{} Found {} potential leak(s) ({} files, {} lines, {} ms)",
            "!".red().bold(),
            findings.len(),
            stats.files_scanned,
            stats.lines_scanned,
            elapsed_ms
        ),
    }
}

pub fn format_json_report(findings: &[Finding], stats: &ScanStats) -> String {
    let report = JsonReport {
        tool: "jpleaks",
        version: env!("CARGO_PKG_VERSION"),
        stats,
        findings_count: findings.len(),
        findings,
    };
    serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".to_string())
}

pub fn format_sarif_report(findings: &[Finding], lang: Lang) -> String {
    let rules_json: Vec<_> = RULE_SPECS
        .iter()
        .map(|r| {
            let title = match lang {
                Lang::Ja => r.title_ja,
                Lang::En => r.title_en,
            };
            let help = match lang {
                Lang::Ja => r.remediation_ja,
                Lang::En => r.remediation_en,
            };
            json!({
                "id": r.id,
                "shortDescription": { "text": title },
                "help": { "text": help },
                "helpUri": r.docs_url,
                "defaultConfiguration": {
                    "level": r.severity.sarif_level()
                }
            })
        })
        .collect();

    let results_json: Vec<_> = findings
        .iter()
        .map(|f| {
            let msg = match lang {
                Lang::Ja => format!(
                    "{} を検出: {} ({})",
                    f.title_ja, f.match_display, f.remediation_ja
                ),
                Lang::En => format!(
                    "Detected {}: {} ({})",
                    f.title_en, f.match_display, f.remediation_en
                ),
            };
            json!({
                "ruleId": f.rule_id,
                "level": f.severity.sarif_level(),
                "message": { "text": msg },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": f.file },
                        "region": {
                            "startLine": f.line,
                            "startColumn": f.column
                        }
                    }
                }]
            })
        })
        .collect();

    let sarif = json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "jpleaks",
                    "version": env!("CARGO_PKG_VERSION"),
                    "informationUri": "https://github.com/ronskii2/jpleaks",
                    "rules": rules_json
                }
            },
            "results": results_json
        }]
    });

    serde_json::to_string_pretty(&sarif).unwrap_or_else(|_| "{}".to_string())
}
