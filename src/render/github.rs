use std::fmt::Write as _;
use std::fs::OpenOptions;
use std::io::Write as _;

use crate::i18n::Lang;
use crate::rules::{
    format_bytes, format_signed_bytes, CheckFinding, CheckReport, DiffReport, Severity,
};

fn escape_annotation(input: &str) -> String {
    input
        .replace('%', "%25")
        .replace('\r', "%0D")
        .replace('\n', "%0A")
}

fn emit_annotations(out: &mut String, findings: &[CheckFinding]) {
    for f in findings {
        let level = match f.severity {
            Severity::Error => "error",
            Severity::Warning => "warning",
            Severity::Info | Severity::Pass => continue,
        };
        let mut msg = f.message.clone();
        if !f.details.is_empty() {
            msg.push_str(" [");
            msg.push_str(&f.details.join(", "));
            msg.push(']');
        }
        let _ = writeln!(
            out,
            "::{level} title={} ({})::{}",
            escape_annotation(&f.title),
            escape_annotation(&f.id),
            escape_annotation(&msg)
        );
    }
}

fn build_markdown_table(findings: &[CheckFinding], lang: Lang) -> String {
    let mut md = String::new();
    let (h_status, h_check, h_detail) = match lang {
        Lang::En => ("Status", "Check", "Details"),
        Lang::Zh => ("状态", "检查项", "详情"),
    };
    let _ = writeln!(md, "| {h_status} | {h_check} | {h_detail} |");
    let _ = writeln!(md, "| :---: | :--- | :--- |");

    for f in findings {
        let icon = match f.severity {
            Severity::Pass => "✅ PASS",
            Severity::Info => "ℹ️ INFO",
            Severity::Warning => "⚠️ WARN",
            Severity::Error => "❌ FAIL",
        };
        let mut cell = f.message.replace('|', "\\|");
        if !f.details.is_empty() {
            cell.push_str("<br>`");
            cell.push_str(&f.details.join("`, `").replace('|', "\\|"));
            cell.push('`');
        }
        let _ = writeln!(md, "| {icon} | **{}** (`{}`) | {cell} |", f.title, f.id);
    }
    md
}

fn append_step_summary(markdown: &str) {
    if let Ok(summary_path) = std::env::var("GITHUB_STEP_SUMMARY") {
        if !summary_path.trim().is_empty() {
            if let Ok(mut file) = OpenOptions::new()
                .create(true)
                .append(true)
                .open(summary_path)
            {
                let _ = file.write_all(markdown.as_bytes());
            }
        }
    }
}

pub fn render_check(report: &CheckReport, lang: Lang) -> String {
    let mut out = String::new();
    emit_annotations(&mut out, &report.findings);

    let heading = match lang {
        Lang::En => format!(
            "## playship-doctor Check (`{}` · {})\n\n",
            report.artifact.path,
            format_bytes(report.artifact.size_bytes)
        ),
        Lang::Zh => format!(
            "## playship-doctor 上架体检（`{}` · {}）\n\n",
            report.artifact.path,
            format_bytes(report.artifact.size_bytes)
        ),
    };
    let mut md = heading;
    md.push_str(&build_markdown_table(&report.findings, lang));
    md.push('\n');

    append_step_summary(&md);
    out.push_str(&md);
    out
}

pub fn render_diff(report: &DiffReport, lang: Lang) -> String {
    let mut out = String::new();
    emit_annotations(&mut out, &report.findings);

    let heading = match lang {
        Lang::En => format!(
            "## playship-doctor Diff (`{}` → `{}` · {} / {:+.1}%)\n\n",
            report.before.path,
            report.after.path,
            format_signed_bytes(report.metrics.size_delta_bytes),
            report.metrics.size_delta_percent
        ),
        Lang::Zh => format!(
            "## playship-doctor 版本对比（`{}` → `{}` · {} / {:+.1}%）\n\n",
            report.before.path,
            report.after.path,
            format_signed_bytes(report.metrics.size_delta_bytes),
            report.metrics.size_delta_percent
        ),
    };
    let mut md = heading;
    md.push_str(&build_markdown_table(&report.findings, lang));
    md.push('\n');

    append_step_summary(&md);
    out.push_str(&md);
    out
}
