use crate::rules::{CheckReport, DiffReport};

pub fn render_check(report: &CheckReport) -> String {
    serde_json::to_string_pretty(report)
        .unwrap_or_else(|e| format!("{{\"error\":\"serialization_failed\",\"detail\":\"{e}\"}}"))
}

pub fn render_diff(report: &DiffReport) -> String {
    serde_json::to_string_pretty(report)
        .unwrap_or_else(|e| format!("{{\"error\":\"serialization_failed\",\"detail\":\"{e}\"}}"))
}
