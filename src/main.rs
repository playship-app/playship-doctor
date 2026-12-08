use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};

use playship_doctor::config::{load_config, render_init_template, DEFAULT_CONFIG_FILENAME};
use playship_doctor::i18n::Lang;
use playship_doctor::inspect::inspect_artifact;
use playship_doctor::render::{render_check_report, render_diff_report, OutputFormat};
use playship_doctor::rules::{evaluate_check, evaluate_diff};

#[derive(Debug, Parser)]
#[command(
    name = "playship-doctor",
    version,
    about = "Zero-dependency, 100% offline Google Play pre-release doctor for .aab and .apk artifacts.",
    after_help = "Part of PlayShip — Native Google Play Release Workbench."
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Run all Google Play pre-release checks on a single .aab or .apk artifact
    Check {
        /// Path to the .aab or .apk file
        artifact: PathBuf,

        /// Path to .playship-doctor.toml (auto-discovered in cwd if omitted)
        #[arg(short, long)]
        config: Option<PathBuf>,

        /// Output format: pretty, json, or github
        #[arg(short, long, value_enum, default_value_t = OutputFormat::Pretty)]
        format: OutputFormat,

        /// Output language: en or zh (auto-detected from LANG/LC_ALL if omitted)
        #[arg(short, long, value_enum)]
        lang: Option<Lang>,

        /// Treat warnings as failure (exit code 2)
        #[arg(long)]
        strict: bool,
    },

    /// Compare two .aab or .apk artifacts (size delta, new permissions, upload key)
    Diff {
        /// Path to the previous release artifact (.aab or .apk)
        before: PathBuf,

        /// Path to the new candidate artifact (.aab or .apk)
        after: PathBuf,

        /// Path to .playship-doctor.toml (auto-discovered in cwd if omitted)
        #[arg(short, long)]
        config: Option<PathBuf>,

        /// Output format: pretty, json, or github
        #[arg(short, long, value_enum, default_value_t = OutputFormat::Pretty)]
        format: OutputFormat,

        /// Output language: en or zh (auto-detected from LANG/LC_ALL if omitted)
        #[arg(short, long, value_enum)]
        lang: Option<Lang>,

        /// Treat warnings as failure (exit code 2)
        #[arg(long)]
        strict: bool,
    },

    /// Generate a .playship-doctor.toml template in the current directory
    Init {
        /// Optional existing .aab or .apk to pre-fill package name and upload key SHA-256
        #[arg(long)]
        from: Option<PathBuf>,

        /// Output config file path
        #[arg(short, long, default_value = DEFAULT_CONFIG_FILENAME)]
        output: PathBuf,

        /// Overwrite existing config file
        #[arg(long)]
        force: bool,

        /// Output language: en or zh
        #[arg(short, long, value_enum)]
        lang: Option<Lang>,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();

    let code = match cli.command {
        Commands::Check {
            artifact,
            config,
            format,
            lang,
            strict,
        } => {
            let lang = lang.unwrap_or_else(Lang::detect_from_env);
            let (cfg, _) = match load_config(config.as_deref()) {
                Ok(v) => v,
                Err(err) => {
                    eprintln!("Error: {err}");
                    return ExitCode::from(3);
                }
            };
            let inspection = match inspect_artifact(&artifact) {
                Ok(i) => i,
                Err(err) => {
                    eprintln!("Error: {err}");
                    return ExitCode::from(3);
                }
            };
            let report = evaluate_check(&inspection, &cfg, lang);
            let rendered = render_check_report(&report, format, lang);
            print!("{rendered}");
            report.summary.exit_code(strict)
        }

        Commands::Diff {
            before,
            after,
            config,
            format,
            lang,
            strict,
        } => {
            let lang = lang.unwrap_or_else(Lang::detect_from_env);
            let (cfg, _) = match load_config(config.as_deref()) {
                Ok(v) => v,
                Err(err) => {
                    eprintln!("Error: {err}");
                    return ExitCode::from(3);
                }
            };
            let before_insp = match inspect_artifact(&before) {
                Ok(i) => i,
                Err(err) => {
                    eprintln!("Error: {err}");
                    return ExitCode::from(3);
                }
            };
            let after_insp = match inspect_artifact(&after) {
                Ok(i) => i,
                Err(err) => {
                    eprintln!("Error: {err}");
                    return ExitCode::from(3);
                }
            };
            let report = evaluate_diff(&before_insp, &after_insp, &cfg, lang);
            let rendered = render_diff_report(&report, format, lang);
            print!("{rendered}");
            report.summary.exit_code(strict)
        }

        Commands::Init {
            from,
            output,
            force,
            lang,
        } => {
            let lang = lang.unwrap_or_else(Lang::detect_from_env);
            if output.exists() && !force {
                eprintln!(
                    "{}",
                    match lang {
                        Lang::En => format!(
                            "Refusing to overwrite existing '{}'. Pass --force to overwrite.",
                            output.display()
                        ),
                        Lang::Zh => format!(
                            "文件 '{}' 已存在，未覆盖。如需覆盖请添加 --force 参数。",
                            output.display()
                        ),
                    }
                );
                return ExitCode::from(3);
            }

            let inspection = match from {
                Some(path) => match inspect_artifact(&path) {
                    Ok(i) => Some(i),
                    Err(err) => {
                        eprintln!("Error: {err}");
                        return ExitCode::from(3);
                    }
                },
                None => None,
            };

            let content = render_init_template(inspection.as_ref());
            if let Err(err) = fs::write(&output, content) {
                eprintln!("Error writing '{}': {err}", output.display());
                return ExitCode::from(3);
            }
            println!(
                "{}",
                match lang {
                    Lang::En => format!("Created {}", output.display()),
                    Lang::Zh => format!("已生成配置文件：{}", output.display()),
                }
            );
            0
        }
    };

    ExitCode::from(code as u8)
}
