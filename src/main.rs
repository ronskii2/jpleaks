use std::env;
use std::fs;
use std::path::PathBuf;
use std::process;
use std::time::Instant;

use clap::{Parser, Subcommand, ValueEnum};

use jpleaks::git::{scan_git_history, scan_staged};
use jpleaks::gitleaks_export::generate_gitleaks_toml;
use jpleaks::report::{format_json_report, format_sarif_report, print_text_report};
use jpleaks::rules::{compile_rules, Lang, Validator, RULE_SPECS};
use jpleaks::scanner::{scan_path, scan_stdin, ScanOptions};

#[derive(Parser)]
#[command(
    name = "jpleaks",
    version,
    about = "Fast offline secret & Japanese PII scanner (kintone, Chatwork, LINE, Backlog, freee, SmartHR, PAY.JP, My Number)"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Clone, Copy, ValueEnum)]
enum OutputFormat {
    Text,
    Json,
    Sarif,
}

#[derive(Clone, Copy, ValueEnum)]
enum LangArg {
    Auto,
    Ja,
    En,
}

impl LangArg {
    fn resolve(self) -> Lang {
        match self {
            LangArg::Ja => Lang::Ja,
            LangArg::En => Lang::En,
            LangArg::Auto => {
                for key in ["LC_ALL", "LC_MESSAGES", "LANG"] {
                    if let Ok(v) = env::var(key) {
                        if v.to_lowercase().starts_with("ja") {
                            return Lang::Ja;
                        }
                    }
                }
                Lang::En
            }
        }
    }
}

#[derive(Subcommand)]
enum Commands {
    /// Scan files, directories, git staged changes, git history, or stdin ("-")
    Scan {
        /// Target path to scan (file, directory, or "-" for stdin)
        #[arg(default_value = ".")]
        path: String,

        /// Scan staged git changes (`git diff --cached`) — ideal for pre-commit hooks
        #[arg(long)]
        staged: bool,

        /// Scan git commit history (`git log -p`)
        #[arg(long)]
        git_history: bool,

        /// Limit number of commits when using --git-history
        #[arg(long)]
        max_commits: Option<usize>,

        /// Output format
        #[arg(short, long, value_enum, default_value_t = OutputFormat::Text)]
        format: OutputFormat,

        /// Output language (auto detects LANG=ja*)
        #[arg(short, long, value_enum, default_value_t = LangArg::Auto)]
        lang: LangArg,

        /// Also scan bare 12-digit My Number candidates (Mod-11 verified) without keywords (for CSV/SQL dumps & logs)
        #[arg(long)]
        strict_pii: bool,

        /// Also flag Japanese Corporate Numbers (法人番号, Mod-9 verified; public by law)
        #[arg(long)]
        include_public_id: bool,

        /// Show full unredacted secret matches (default masks middle characters)
        #[arg(long)]
        no_redact: bool,

        /// Scan hidden files (e.g. .env)
        #[arg(long)]
        include_hidden: bool,

        /// Maximum file size in bytes (default 5 MiB)
        #[arg(long, default_value_t = 5 * 1024 * 1024)]
        max_file_bytes: u64,

        /// Exit with code 0 even when findings are detected
        #[arg(long)]
        no_exit_code: bool,
    },

    /// List all built-in Japanese SaaS & PII detection rules
    Rules {
        #[arg(short, long, value_enum, default_value_t = LangArg::Auto)]
        lang: LangArg,
    },

    /// Export a Gitleaks-compatible TOML ruleset (extends default Gitleaks rules)
    ExportGitleaks {
        /// Output file path (prints to stdout if omitted)
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
}

fn main() {
    let cli = Cli::parse();

    match cli.command {
        Commands::Scan {
            path,
            staged,
            git_history,
            max_commits,
            format,
            lang,
            strict_pii,
            include_public_id,
            no_redact,
            include_hidden,
            max_file_bytes,
            no_exit_code,
        } => {
            let lang = lang.resolve();
            let rules = compile_rules(strict_pii, include_public_id);
            let opts = ScanOptions {
                redact: !no_redact,
                max_file_bytes,
                include_hidden,
            };

            let start = Instant::now();
            let result = if path == "-" {
                scan_stdin(&rules, &opts)
            } else if staged {
                scan_staged(&PathBuf::from(&path), &rules, &opts)
            } else if git_history {
                scan_git_history(&PathBuf::from(&path), max_commits, &rules, &opts)
            } else {
                scan_path(&PathBuf::from(&path), &rules, &opts)
            };

            let (findings, stats) = match result {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("jpleaks error: {}", e);
                    process::exit(2);
                }
            };
            let elapsed_ms = start.elapsed().as_millis();

            match format {
                OutputFormat::Text => print_text_report(&findings, &stats, lang, elapsed_ms),
                OutputFormat::Json => println!("{}", format_json_report(&findings, &stats)),
                OutputFormat::Sarif => println!("{}", format_sarif_report(&findings, lang)),
            }

            if !findings.is_empty() && !no_exit_code {
                process::exit(1);
            }
        }

        Commands::Rules { lang } => {
            let lang = lang.resolve();
            println!(
                "{:<28} {:<10} {:<16} DESCRIPTION",
                "RULE ID", "SEVERITY", "VALIDATOR"
            );
            println!("{}", "-".repeat(92));
            for r in RULE_SPECS {
                let val = match r.validator {
                    Validator::None => "regex+entropy",
                    Validator::MyNumber => "Mod-11",
                    Validator::DriversLicense => "Pref+Mod-11",
                    Validator::CorporateNumber => "Mod-9 (opt-in)",
                    Validator::JcbCard => "BIN+Luhn",
                };
                let title = match lang {
                    Lang::Ja => r.title_ja,
                    Lang::En => r.title_en,
                };
                let flags = if r.strict_pii_only {
                    " [--strict-pii]"
                } else if r.public_id_only {
                    " [--include-public-id]"
                } else {
                    ""
                };
                println!(
                    "{:<28} {:<10} {:<16} {}{}",
                    r.id,
                    r.severity.as_str(),
                    val,
                    title,
                    flags
                );
            }
            println!("\nTotal rules: {}", RULE_SPECS.len());
        }

        Commands::ExportGitleaks { output } => {
            let toml = generate_gitleaks_toml();
            match output {
                Some(path) => {
                    if let Err(e) = fs::write(&path, &toml) {
                        eprintln!("Failed to write {}: {}", path.display(), e);
                        process::exit(2);
                    }
                    eprintln!("Wrote Gitleaks Japanese ruleset to {}", path.display());
                }
                None => print!("{}", toml),
            }
        }
    }
}
