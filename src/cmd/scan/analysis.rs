//! Preflight + parameter-analysis stage. For every target (bounded by
//! `--max-concurrent-targets`) this runs the content-type/CSP/WAF preflight,
//! parameter discovery + mining, and initial-response AST DOM analysis,
//! replacing each host group with the targets that survived preflight. Lifted
//! verbatim out of `run_scan`; the shared handles arrive via [`ScanState`].
use super::ScanState;
use super::args::ScanArgs;
use super::logging::{log_dbg, start_spinner};
use super::preflight::{
    PreflightOutcome, is_allowed_content_type, preflight_content_type,
};
use crate::parameter_analysis::analyze_parameters;
use crate::target_parser::Target;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use tokio::task::LocalSet;
pub(crate) async fn run_preflight_and_analysis(
    args: &ScanArgs,
    host_groups: &mut std::collections::HashMap<String, Vec<Target>>,
    state: &ScanState,
) {
    panic!("STUB: not implemented");
}
