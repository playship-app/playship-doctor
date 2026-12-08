use std::fmt::Write as _;

use crate::i18n::Lang;
use crate::rules::{
    format_bytes, format_signed_bytes, CheckFinding, CheckReport, DiffReport, ReportSummary,
    Severity,
};

struct Palette {
    bold: &'static str,
    dim: &'static str,
    red: &'static str,
    yellow: &'static str,
    green: &'static str,
    cyan: &'static str,
    reset: &'static str,
}

impl Palette {
    fn detect() -> Self {
        let no_color = std::env::var_os("NO_COLOR").is_some()
            || std::env::var("TERM").is_ok_and(|t| t == "dumb");
        if no_color {
            Self {
                bold: "",
                dim: "",
                red: "",
                yellow: "",
                green: "",
                cyan: "",
                reset: "",
            }
        } else {
            Self {
                bold: "\x1b[1m",
                dim: "\x1b[2m",
                red: "\x1b[31m",
                yellow: "\x1b[33m",
                green: "\x1b[32m",
                cyan: "\x1b[36m",
                reset: "\x1b[0m",
            }
        }
    }
}

fn render_findings(out: &mut String, findings: &[CheckFinding], p: &Palette) {
    for f in findings {
        let (badge, color) = match f.severity {
            Severity::Pass => ("PASS", p.green),
            Severity::Info => ("INFO", p.cyan),
            Severity::Warning => ("WARN", p.yellow),
            Severity::Error => ("FAIL", p.red),
        };
        let _ = writeln!(
            out,
            "  {color}{bold}[{badge}]{reset} {bold}{title}{reset} {dim}({id}){reset}",
            bold = p.bold,
            dim = p.dim,
            reset = p.reset,
            title = f.title,
            id = f.id
        );
        let _ = writeln!(out, "         {}", f.message);
        for item in &f.details {
            let _ = writeln!(out, "         {}• {item}{}", p.dim, p.reset);
        }
        if let Some(hint) = &f.hint {
            for (idx, line) in hint.lines().enumerate() {
                if idx == 0 {
                    let _ = writeln!(out, "         {}↳ {line}{}", p.cyan, p.reset);
                } else {
                    let _ = writeln!(out, "           {}{line}{}", p.dim, p.reset);
                }
            }
        }
    }
}

fn render_summary_footer(out: &mut String, summary: &ReportSummary, lang: Lang, p: &Palette) {
    let _ = writeln!(out);
    let status_color = if summary.errors > 0 {
        p.red
    } else if summary.warnings > 0 {
        p.yellow
    } else {
        p.green
    };

    let line = match lang {
        Lang::En => format!(
            "Summary: {} error(s), {} warning(s), {} info, {} passed",
            summary.errors, summary.warnings, summary.infos, summary.passed
        ),
        Lang::Zh => format!(
            "检查汇总：{} 项错误，{} 项警告，{} 项提示，{} 项通过",
            summary.errors, summary.warnings, summary.infos, summary.passed
        ),
    };
    let _ = writeln!(out, "{status_color}{}{line}{}", p.bold, p.reset);
}

pub fn render_check(report: &CheckReport, lang: Lang) -> String {
    let p = Palette::detect();
    let mut out = String::new();

    let header = match lang {
        Lang::En => format!("playship-doctor v{} — Artifact Check", report.tool_version),
        Lang::Zh => format!("playship-doctor v{} — 上架体检报告", report.tool_version),
    };
    let _ = writeln!(out, "{}{header}{}", p.bold, p.reset);

    let a = &report.artifact;
    let pkg = a
        .manifest
        .as_ref()
        .and_then(|m| m.package_name.as_deref())
        .unwrap_or("-");
    let ver = a
        .manifest
        .as_ref()
        .map(|m| {
            format!(
                "{} ({})",
                m.version_name.as_deref().unwrap_or("-"),
                m.version_code
                    .map(|c| c.to_string())
                    .unwrap_or_else(|| "-".to_string())
            )
        })
        .unwrap_or_else(|| "-".to_string());

    let _ = writeln!(
        out,
        "{}  {} {} · {} · {} · {}{}",
        p.dim,
        a.kind,
        a.path,
        format_bytes(a.size_bytes),
        pkg,
        ver,
        p.reset
    );
    let _ = writeln!(out);

    render_findings(&mut out, &report.findings, &p);
    render_summary_footer(&mut out, &report.summary, lang, &p);
    out
}

pub fn render_diff(report: &DiffReport, lang: Lang) -> String {
    let p = Palette::detect();
    let mut out = String::new();

    let header = match lang {
        Lang::En => format!("playship-doctor v{} — Artifact Diff", report.tool_version),
        Lang::Zh => format!("playship-doctor v{} — 版本对比报告", report.tool_version),
    };
    let _ = writeln!(out, "{}{header}{}", p.bold, p.reset);
    let _ = writeln!(
        out,
        "{}  {} -> {} ({} / {:+.1}%){}",
        p.dim,
        report.before.path,
        report.after.path,
        format_signed_bytes(report.metrics.size_delta_bytes),
        report.metrics.size_delta_percent,
        p.reset
    );
    let _ = writeln!(out);

    render_findings(&mut out, &report.findings, &p);
    render_summary_footer(&mut out, &report.summary, lang, &p);
    out
}
