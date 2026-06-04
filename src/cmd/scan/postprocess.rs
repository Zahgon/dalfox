//! Result post-processing: context extraction, priority scoring, and
//! AST-finding deduplication. Split out of the monolithic `scan.rs` so the
//! scan orchestrator only orchestrates.
use crate::scanning::result::{FindingType, Result};
use std::collections::HashMap;
pub(crate) fn extract_context(response: &str, payload: &str) -> Option<(usize, String)> {
    panic!("STUB: not implemented");
}
fn result_priority(result: &Result) -> u8 {
    panic!("STUB: not implemented");
}
pub(crate) fn dedupe_ast_results(results: Vec<Result>) -> Vec<Result> {
    panic!("STUB: not implemented");
}
