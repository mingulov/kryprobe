// SPDX-License-Identifier: GPL-3.0-or-later
//! Nine-dimension coverage table (see [`super::render_summary`]).

use super::Summary;

/// Coverage dimensions: the frozen schema `coverage_gap` dimension enum
/// in schema order (`schemas/event-v0.schema.json`). Shared vocabulary —
/// every schema-valid gap renders as its own row (see
/// `tests/coverage_dims.rs`); only non-schema spellings footnote.
///
/// 1B-M3: this is deliberately NOT the core `CoverageDimension` enum —
/// the schema gap enum versions the event-v0 wire contract while the
/// core enum versions session coverage; each is pinned to its own
/// authority instead of merged.
pub(super) const SCHEMA_DIMS: [&str; 9] = [
    "target_enumeration",
    "executable_discovery",
    "attachment",
    "semantic_resolution",
    "attribution",
    "aggregate_counts",
    "event_transport",
    "correlation",
    "observation_continuity",
];

/// Coverage rows: one per schema dimension plus a non-schema footnote.
pub(super) fn coverage_table(summary: &Summary, interval: &str) -> Vec<String> {
    let mut lines = vec!["coverage:".to_owned()];
    for (dim, stat) in SCHEMA_DIMS.iter().zip(summary.gaps.iter()) {
        if stat.count == 0 {
            lines.push(format!(
                "  {dim}: {}; no gaps recorded during {interval}",
                summary.gapless_status()
            ));
            continue;
        }
        let span = match (stat.gmin, stat.gmax) {
            (None, _) => "with an unknown interval".to_owned(),
            (Some(begin), Some(end)) if !stat.open => format!("during {begin}..{end}ns"),
            (Some(begin), _) => format!("from {begin}ns, no recorded end"),
        };
        let plural = if stat.count == 1 { "" } else { "s" };
        lines.push(format!(
            "  {dim}: {}; {} gap{plural} {span}",
            stat.worst.as_deref().unwrap_or("partial"),
            stat.count
        ));
    }
    if !summary.others.is_empty() {
        lines.push(format!(
            "  plus gaps in other dimensions: {}",
            summary
                .others
                .iter()
                .cloned()
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    lines
}
