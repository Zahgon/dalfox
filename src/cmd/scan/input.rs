//! Target input resolution. Turns `--input-type` plus positional args / stdin
//! / target-list files / raw-HTTP into a parsed, deduplicated, scope- and
//! out-of-scope-filtered `Vec<Target>`, with `--cookie-from-raw` applied.
//! Returns `Err(ScanOutcome::Error)` — after emitting the structured error —
//! on any unrecoverable input problem.
use super::args::{DEFAULT_METHOD, ScanArgs};
use super::logging::{log_info, log_warn};
use super::validation::{
    domain_matches_pattern, looks_like_target_list_filename, looks_like_url_input,
};
use super::{ScanOutcome, emit_error};
use crate::target_parser::*;
pub(crate) async fn resolve_targets(
    args: &ScanArgs,
) -> std::result::Result<Vec<Target>, ScanOutcome> {
    panic!("STUB: not implemented");
}
