// SPDX-License-Identifier: Apache-2.0

//! Markdown and deterministic zero-dependency JSON renderers for the capability board.

use std::fmt::Write as _;

use crate::evaluator::CapabilityBoard;
use crate::model::{
    CopyExpectation, MatrixRowResult, RowStatus, STANDING_DISCLOSURE_ITEMS, STANDING_DISCLOSURES,
};

/// Output format for the `--board` CLI subcommand.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BoardFormat {
    /// Human-readable GitHub-flavored Markdown table.
    Markdown,
    /// Deterministic RFC 8259 JSON payload.
    Json,
}

impl CapabilityBoard {
    /// Renders the capability board in Markdown or JSON.
    #[must_use]
    pub fn render(&self, format: BoardFormat) -> String {
        match format {
            BoardFormat::Markdown => self.render_markdown(),
            BoardFormat::Json => self.render_json(),
        }
    }

    /// Renders a Markdown capability board including all five standing disclosures verbatim.
    #[must_use]
    pub fn render_markdown(&self) -> String {
        let summary = self.summary();
        let mut out = String::new();
        let _ = writeln!(out, "> {STANDING_DISCLOSURES}");
        let _ = writeln!(out);
        let _ = writeln!(out, "# up-tck 2x2x2 + Streamer Capability Board");
        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "Summary: **{}/{} PASS** ({} FAIL, {} NOT_RUN)",
            summary.pass, summary.total, summary.fail, summary.not_run
        );
        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "| Row | Path | Wire + Safety Mode | Copy Assertion | Planted-Fault Break-Test | Tools | Status | Detail |"
        );
        let _ = writeln!(out, "|---|---|---|---|---|---|---|---|");

        for row in &self.rows {
            let tools: Vec<&str> = row
                .spec
                .verification_tools
                .iter()
                .map(|t| t.as_str())
                .collect();
            let detail = status_detail(&row.status);
            let _ = writeln!(
                out,
                "| {} | {} | {} | {} | {} | {} | {} | {} |",
                row.spec.id,
                escape_md_cell(row.spec.path),
                escape_md_cell(row.spec.wire_and_safety_mode),
                escape_md_cell(row.spec.copy_assertion_summary),
                escape_md_cell(row.spec.planted_fault_summary),
                escape_md_cell(&tools.join(", ")),
                row.status.label(),
                escape_md_cell(&detail),
            );
        }
        out
    }

    /// Renders a deterministic JSON capability board with zero external dependencies.
    #[must_use]
    pub fn render_json(&self) -> String {
        let summary = self.summary();
        let mut out = String::new();
        out.push_str("{\n");
        out.push_str("  \"standing_disclosures\": [");
        for (idx, item) in STANDING_DISCLOSURE_ITEMS.iter().enumerate() {
            if idx > 0 {
                out.push_str(", ");
            }
            push_json_str(&mut out, item);
        }
        out.push_str("],\n");
        let _ = writeln!(
            out,
            "  \"summary\": {{\"pass\": {}, \"fail\": {}, \"not_run\": {}, \"total\": {}}},",
            summary.pass, summary.fail, summary.not_run, summary.total
        );
        out.push_str("  \"rows\": [\n");
        for (idx, row) in self.rows.iter().enumerate() {
            write_row_json(&mut out, row);
            if idx + 1 < self.rows.len() {
                out.push(',');
            }
            out.push('\n');
        }
        out.push_str("  ]\n}\n");
        out
    }
}

fn status_detail(status: &RowStatus) -> String {
    match status {
        RowStatus::Pass {
            observed_copies,
            verified_fault_hooks,
        } => format!(
            "positive + {verified_fault_hooks} fault break-test(s) passed; observed_copies={observed_copies}"
        ),
        RowStatus::Fail { reason } => reason.to_string(),
        RowStatus::NotRun { reason } => reason.clone(),
    }
}

fn escape_md_cell(raw: &str) -> String {
    raw.replace('|', "\\|").replace('\n', " ")
}

fn write_row_json(out: &mut String, row: &MatrixRowResult) {
    out.push_str("    {");
    out.push_str("\"id\": ");
    push_json_str(out, row.spec.id);
    out.push_str(", \"category\": ");
    push_json_str(out, row.spec.category.as_str());
    out.push_str(", \"path\": ");
    push_json_str(out, row.spec.path);
    out.push_str(", \"wire_and_safety_mode\": ");
    push_json_str(out, row.spec.wire_and_safety_mode);
    out.push_str(", \"copy_rule\": ");
    push_json_str(out, row.spec.copy_expectation.rule_kind());
    if let CopyExpectation::MaxCopies { max_copies } = row.spec.copy_expectation {
        let _ = write!(out, ", \"max_copies\": {max_copies}");
    } else if matches!(
        row.spec.copy_expectation,
        CopyExpectation::ZeroCopy | CopyExpectation::ZeroEgressBytes
    ) {
        out.push_str(", \"max_copies\": 0");
    }
    out.push_str(", \"copy_assertion\": ");
    push_json_str(out, row.spec.copy_assertion_summary);
    out.push_str(", \"required_faults\": [");
    for (idx, fault) in row.spec.required_faults.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        push_json_str(out, fault.as_str());
    }
    out.push_str("], \"planted_fault_expectation\": ");
    push_json_str(out, row.spec.planted_fault_summary);
    out.push_str(", \"verification_tools\": [");
    for (idx, tool) in row.spec.verification_tools.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        push_json_str(out, tool.as_str());
    }
    out.push_str("], \"status\": ");
    push_json_str(out, row.status.label());
    out.push_str(", \"detail\": ");
    push_json_str(out, &status_detail(&row.status));
    out.push('}');
}

fn push_json_str(out: &mut String, raw: &str) {
    out.push('"');
    for ch in raw.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evaluator::DayOneUnwiredAdapter;

    #[test]
    fn day_one_markdown_and_json_boards_report_0_of_16_and_disclosures() {
        let board = CapabilityBoard::evaluate(&DayOneUnwiredAdapter);
        let md = board.render_markdown();
        assert!(md.contains(STANDING_DISCLOSURES));
        assert!(md.contains("**0/16 PASS** (0 FAIL, 16 NOT_RUN)"));
        assert!(md.contains("| M01 |"));
        assert!(md.contains("| M16 |"));
        assert!(
            !md.contains('!'),
            "board prose must contain zero exclamation marks"
        );

        let json = board.render_json();
        assert!(json.contains("\"pass\": 0, \"fail\": 0, \"not_run\": 16, \"total\": 16"));
        for item in STANDING_DISCLOSURE_ITEMS {
            assert!(json.contains(item));
        }
        assert!(
            !json.contains('!'),
            "JSON board output must contain zero exclamation marks"
        );
    }
}
