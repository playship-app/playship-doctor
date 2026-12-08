pub mod github;
pub mod json;
pub mod pretty;

use clap::ValueEnum;

use crate::i18n::Lang;
use crate::rules::{CheckReport, DiffReport};

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum OutputFormat {
    Pretty,
    Json,
    Github,
}

pub fn render_check_report(report: &CheckReport, format: OutputFormat, lang: Lang) -> String {
    match format {
        OutputFormat::Pretty => pretty::render_check(report, lang),
        OutputFormat::Json => json::render_check(report),
        OutputFormat::Github => github::render_check(report, lang),
    }
}

pub fn render_diff_report(report: &DiffReport, format: OutputFormat, lang: Lang) -> String {
    match format {
        OutputFormat::Pretty => pretty::render_diff(report, lang),
        OutputFormat::Json => json::render_diff(report),
        OutputFormat::Github => github::render_diff(report, lang),
    }
}
