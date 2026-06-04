use super::*;
use tokio::time::{Duration, sleep};
/// Build GetResultsDalfoxParams with default pagination.
fn get_params(scan_id: &str) -> GetResultsDalfoxParams {
    panic!("STUB: not implemented");
}
/// Build a synthetic Job for tests with the given status and optional results.
fn test_job(status: JobStatus, results: Option<Vec<SanitizedResult>>) -> Job {
    panic!("STUB: not implemented");
}
fn default_scan_params(target: &str) -> ScanWithDalfoxParams {
    panic!("STUB: not implemented");
}
fn default_scan_args(target: &str) -> ScanArgs {
    panic!("STUB: not implemented");
}
fn parse_result_json(result: &CallToolResult) -> serde_json::Value {
    panic!("STUB: not implemented");
}
#[test]
fn test_make_scan_id_shape() {
    let a = crate::utils::make_scan_id("https://example.com");
    assert_eq!(a.len(), 64);
    assert!(a.chars().all(| c | c.is_ascii_hexdigit()));
}
#[tokio::test]
async fn test_default_constructor_initializes_empty_jobs() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_scan_with_dalfox_rejects_empty_target() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_scan_with_dalfox_rejects_non_http_target() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_get_results_rejects_empty_scan_id() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_get_results_rejects_unknown_scan_id() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_run_job_sets_error_on_parse_failure() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_run_job_sets_error_on_unreachable_target() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_run_job_dispatches_blind_xss_when_callback_set() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_scan_with_dalfox_queues_and_can_be_queried() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_scan_with_dalfox_rejects_out_of_range_timeout() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_scan_with_dalfox_rejects_zero_timeout() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_scan_with_dalfox_rejects_out_of_range_delay() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_scan_with_dalfox_ignores_cookie_from_raw_field() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_list_scans_returns_all_jobs() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_list_scans_filters_by_status() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_cancel_scan_removes_job() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_cancel_scan_rejects_unknown_id() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_preflight_rejects_empty_target() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_preflight_rejects_non_http_target() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_preflight_unreachable_target_returns_reachable_false() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_get_results_progress_includes_polling_hints() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_get_results_done_shows_100_pct_and_zero_poll_interval() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_get_results_includes_timestamps() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_list_scans_includes_timestamps() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_delete_scan_removes_terminal_job() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_delete_scan_rejects_running_job() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_delete_scan_rejects_unknown_id() {
    panic!("STUB: not implemented");
}
fn dummy_finding(id: u32) -> SanitizedResult {
    panic!("STUB: not implemented");
}
#[test]
fn test_paginate_results_first_page() {
    let findings: Vec<SanitizedResult> = (0..5).map(dummy_finding).collect();
    let (slice, pagination) = paginate_results(Some(&findings), 0, 2);
    let slice = slice.expect("slice");
    assert_eq!(slice.len(), 2);
    assert_eq!(slice[0].message_id, 0);
    assert_eq!(pagination["total"], 5);
    assert_eq!(pagination["returned"], 2);
    assert_eq!(pagination["has_more"], true);
}
#[test]
fn test_paginate_results_last_page() {
    let findings: Vec<SanitizedResult> = (0..5).map(dummy_finding).collect();
    let (slice, pagination) = paginate_results(Some(&findings), 4, 2);
    let slice = slice.expect("slice");
    assert_eq!(slice.len(), 1);
    assert_eq!(slice[0].message_id, 4);
    assert_eq!(pagination["returned"], 1);
    assert_eq!(pagination["has_more"], false);
}
#[test]
fn test_paginate_results_offset_past_end_is_empty() {
    let findings: Vec<SanitizedResult> = (0..3).map(dummy_finding).collect();
    let (slice, pagination) = paginate_results(Some(&findings), 99, 10);
    assert!(slice.expect("slice").is_empty());
    assert_eq!(pagination["returned"], 0);
    assert_eq!(pagination["has_more"], false);
}
#[test]
fn test_paginate_results_zero_limit_means_all_from_offset() {
    let findings: Vec<SanitizedResult> = (0..5).map(dummy_finding).collect();
    let (slice, pagination) = paginate_results(Some(&findings), 2, 0);
    assert_eq!(slice.expect("slice").len(), 3);
    assert_eq!(pagination["has_more"], false);
}
#[test]
fn test_paginate_results_none_results_preserves_null() {
    let (slice, pagination) = paginate_results(None, 0, 10);
    assert!(slice.is_none());
    assert_eq!(pagination["total"], 0);
    assert_eq!(pagination["has_more"], false);
}
#[tokio::test]
async fn test_get_results_pagination_end_to_end() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_list_scans_rejects_invalid_status_filter() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_tick_request_count_is_scoped_per_job() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_tick_waf_block_is_scoped_per_job() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_scan_with_dalfox_rejects_zero_workers() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_scan_with_dalfox_rejects_workers_over_max() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_scan_with_dalfox_accepts_workers_at_max() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_purge_expired_jobs_removes_old_terminal_jobs() {
    panic!("STUB: not implemented");
}
