//! Result-rendering stages: the `--dry-run` and `--only-discovery` early-exit
//! reports, and the end-of-scan output path (dedupe → `--only-poc` filter →
//! `--limit` → per-target summary → format-specific render → file/stdout).
//! Lifted verbatim out of `run_scan`; shared handles arrive via [`ScanState`].
use super::ScanOutcome;
use super::ScanState;
use super::args::ScanArgs;
use super::logging::log_warn;
use super::poc::render_finding_block;
use super::postprocess::dedupe_ast_results;
use crate::scanning::result::{FindingType, Result};
use crate::target_parser::Target;
pub(crate) async fn render_dry_run(
    args: &ScanArgs,
    host_groups: &std::collections::HashMap<String, Vec<Target>>,
    state: &ScanState,
) -> ScanOutcome {
    panic!("STUB: not implemented");
}
pub(crate) fn render_only_discovery(
    args: &ScanArgs,
    host_groups: &std::collections::HashMap<String, Vec<Target>>,
) -> ScanOutcome {
    panic!("STUB: not implemented");
}
pub(crate) async fn render_results(
    args: &ScanArgs,
    state: &ScanState,
    all_target_urls: &[String],
    scan_elapsed: std::time::Duration,
    total_requests: u64,
    stream_findings_enabled: bool,
) -> Vec<Result> {
    panic!("STUB: not implemented");
}
