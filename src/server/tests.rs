use super::*;
use axum::{
    Router, body, extract::{Path, Query, State},
    http::{HeaderMap, HeaderValue, StatusCode},
    response::IntoResponse, routing::any,
};
use std::collections::HashMap as Map;
use std::net::Ipv4Addr;
use std::path::PathBuf;
fn make_state(
    api_key: Option<&str>,
    origins: Option<Vec<&str>>,
    allow_all: bool,
    jsonp: bool,
    cb_name: &str,
) -> AppState {
    panic!("STUB: not implemented");
}
/// Build a synthetic Job for tests. Non-terminal jobs get no finished_at;
/// terminal jobs get `now_ms()` so retention tests can bracket around them.
fn test_job(
    status: JobStatus,
    results: Option<Vec<SanitizedResult>>,
    target_url: &str,
) -> Job {
    panic!("STUB: not implemented");
}
fn temp_log_path(name: &str) -> PathBuf {
    panic!("STUB: not implemented");
}
async fn response_body_string(resp: axum::response::Response) -> String {
    panic!("STUB: not implemented");
}
async fn target_ok_handler() -> impl IntoResponse {
    panic!("STUB: not implemented");
    #[allow(unreachable_code)] loop {}
}
async fn start_target_server() -> SocketAddr {
    panic!("STUB: not implemented");
}
async fn target_slow_handler() -> impl IntoResponse {
    panic!("STUB: not implemented");
    #[allow(unreachable_code)] loop {}
}
/// Target server that adds a fixed delay per request, so callers can
/// reliably observe `progress.requests_sent` ticking up *before* the scan
/// finishes — guards against a regression that defers the counter update.
async fn start_slow_target_server() -> SocketAddr {
    panic!("STUB: not implemented");
}
/// Echoes every query-param value back into the HTML body so
/// `analyze_parameters` classifies each as a reflection param — giving a
/// scan with `params_total > 0` to exercise the live `params_tested` counter.
async fn target_reflect_handler(
    Query(q): Query<Map<String, String>>,
) -> impl IntoResponse {
    panic!("STUB: not implemented");
    #[allow(unreachable_code)] loop {}
}
async fn start_reflecting_target_server() -> SocketAddr {
    panic!("STUB: not implemented");
}
#[test]
fn test_check_api_key_variants() {
    let state_no_key = make_state(None, None, false, false, "callback");
    let headers = HeaderMap::new();
    assert!(check_api_key(& state_no_key, & headers));
    let state_with_key = make_state(Some("secret"), None, false, false, "callback");
    assert!(! check_api_key(& state_with_key, & headers));
    let mut ok_headers = HeaderMap::new();
    ok_headers.insert("X-API-KEY", HeaderValue::from_static("secret"));
    assert!(check_api_key(& state_with_key, & ok_headers));
    let mut bad_headers = HeaderMap::new();
    bad_headers.insert("X-API-KEY", HeaderValue::from_static("wrong"));
    assert!(! check_api_key(& state_with_key, & bad_headers));
}
#[test]
fn test_make_and_short_scan_id_shape() {
    let id = crate::utils::make_scan_id("https://example.com");
    assert_eq!(id.len(), 64);
    assert!(id.chars().all(| c | c.is_ascii_hexdigit()));
    assert_eq!(crate ::utils::short_scan_id(& id).len(), 7);
    assert_eq!(crate ::utils::short_scan_id("abc"), "abc");
}
#[test]
fn test_validate_jsonp_callback_accepts_and_rejects() {
    assert_eq!(validate_jsonp_callback(" cb.func_1 "), Some("cb.func_1".to_string()));
    assert_eq!(validate_jsonp_callback("$name"), Some("$name".to_string()));
    assert!(validate_jsonp_callback("").is_none());
    assert!(validate_jsonp_callback("1abc").is_none());
    assert!(validate_jsonp_callback("a-b").is_none());
    assert!(validate_jsonp_callback(& "a".repeat(65)).is_none());
}
#[test]
fn test_build_cors_headers_none_all_exact_regex_and_fallbacks() {
    let req_headers = HeaderMap::new();
    let state_none = make_state(None, None, false, false, "callback");
    let none_headers = build_cors_headers(&state_none, &req_headers);
    assert!(none_headers.is_empty());
    let state_all = make_state(None, Some(vec!["*"]), true, false, "callback");
    let all_headers = build_cors_headers(&state_all, &req_headers);
    assert_eq!(
        all_headers.get("Access-Control-Allow-Origin").and_then(| v | v.to_str().ok()),
        Some("*")
    );
    let state_exact = make_state(
        None,
        Some(vec!["http://localhost:3000"]),
        false,
        false,
        "callback",
    );
    let mut exact_req_headers = HeaderMap::new();
    exact_req_headers
        .insert("Origin", HeaderValue::from_static("http://localhost:3000"));
    let exact_headers = build_cors_headers(&state_exact, &exact_req_headers);
    assert_eq!(
        exact_headers.get("Access-Control-Allow-Origin").and_then(| v | v.to_str().ok()),
        Some("http://localhost:3000")
    );
    assert_eq!(
        exact_headers.get("Vary").and_then(| v | v.to_str().ok()), Some("Origin")
    );
    let mut state_regex = make_state(
        None,
        Some(vec!["http://dummy"]),
        false,
        false,
        "callback",
    );
    state_regex.allowed_origin_regexes = vec![
        regex::Regex::new(r"^https://.*\.example\.com$").expect("valid regex")
    ];
    let mut regex_req_headers = HeaderMap::new();
    regex_req_headers
        .insert("Origin", HeaderValue::from_static("https://api.example.com"));
    let regex_headers = build_cors_headers(&state_regex, &regex_req_headers);
    assert_eq!(
        regex_headers.get("Access-Control-Allow-Origin").and_then(| v | v.to_str().ok()),
        Some("https://api.example.com")
    );
    let mut state_fallback = make_state(
        None,
        Some(vec!["http://x"]),
        false,
        false,
        "callback",
    );
    state_fallback.allow_methods = "\n".to_string();
    state_fallback.allow_headers = "\n".to_string();
    let fallback_headers = build_cors_headers(&state_fallback, &HeaderMap::new());
    assert!(
        fallback_headers.get("Access-Control-Allow-Methods").and_then(| v | v.to_str()
        .ok()).map(| v | v.contains("GET")).unwrap_or(false)
    );
    assert!(
        fallback_headers.get("Access-Control-Allow-Headers").and_then(| v | v.to_str()
        .ok()).map(| v | v.contains("Content-Type")).unwrap_or(false)
    );
}
#[test]
fn test_log_writes_to_file_and_supports_unknown_level() {
    let mut state = make_state(None, None, false, false, "callback");
    let path = temp_log_path("log-test");
    let _ = std::fs::remove_file(&path);
    state.log_file = Some(path.to_string_lossy().to_string());
    log(&state, "CUSTOM", "hello-log");
    let content = std::fs::read_to_string(&path).expect("log file should be readable");
    assert!(content.contains("[CUSTOM] hello-log"));
    let _ = std::fs::remove_file(path);
}
#[tokio::test]
async fn test_run_scan_job_invalid_target_sets_error() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_get_scan_handler_unauthorized_and_bad_request_jsonp() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_get_result_handler_not_found_jsonp() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_options_scan_handler_returns_no_content() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_cors_headers_on_result_exact_origin() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_jsonp_unauthorized_with_callback() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_auth_success_and_failure() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_options_preflight_headers() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_scan_alternate_path_uses_same_handler_semantics() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_start_scan_handler_unauthorized_and_bad_request_jsonp() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_start_scan_handler_success_creates_queued_job() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_start_scan_handler_success_jsonp_response() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_get_result_handler_plain_json_branches() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_get_result_handler_running_message_branch() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_get_scan_handler_success_parses_query_options_and_jsonp() {
    panic!("STUB: not implemented");
}
#[test]
fn test_split_cookie_pairs_handles_http_style_header() {
    let pairs = split_cookie_pairs("a=b; c=d");
    assert_eq!(
        pairs, vec![("a".to_string(), "b".to_string()), ("c".to_string(), "d"
        .to_string()),]
    );
    let with_equals = split_cookie_pairs(" sid=abc=def; theme=dark ");
    assert_eq!(
        with_equals, vec![("sid".to_string(), "abc=def".to_string()), ("theme"
        .to_string(), "dark".to_string()),]
    );
    let with_junk = split_cookie_pairs("a=b; ; not-a-pair; c=d");
    assert_eq!(
        with_junk, vec![("a".to_string(), "b".to_string()), ("c".to_string(), "d"
        .to_string()),]
    );
    assert!(split_cookie_pairs("").is_empty());
    assert!(split_cookie_pairs("nosemi").is_empty());
    let leading_eq = split_cookie_pairs("=v; k=w");
    assert_eq!(
        leading_eq, vec![("".to_string(), "v".to_string()), ("k".to_string(), "w"
        .to_string()),]
    );
    let empty_val = split_cookie_pairs("k=; j=1");
    assert_eq!(
        empty_val, vec![("k".to_string(), "".to_string()), ("j".to_string(), "1"
        .to_string()),]
    );
}
#[tokio::test]
async fn test_run_scan_job_exposes_requests_sent_before_completion() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_run_scan_job_populates_live_request_counter() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_run_scan_job_wires_live_params_tested_counter() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_run_scan_job_success_marks_done() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_run_scan_job_webhook_reports_cancelled_status() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_run_scan_job_webhook_reports_done_status() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_get_result_handler_jsonp_done_branch() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_get_scan_handler_success_plain_json_defaults() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_run_server_returns_on_invalid_bind_address() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_run_server_returns_on_bind_failure_after_state_build() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_cancel_scan_handler_cancels_queued_job() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_cancel_scan_handler_returns_404_for_unknown_id() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_cancel_scan_handler_requires_auth() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_list_scans_handler_returns_all_jobs() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_list_scans_handler_filters_by_status() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_list_scans_handler_requires_auth() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_preflight_handler_rejects_invalid_url() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_preflight_handler_requires_auth() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_preflight_handler_unreachable_target() {
    panic!("STUB: not implemented");
}
#[test]
fn test_validate_scan_options_accepts_defaults() {
    assert!(validate_scan_options(& ScanOptions::default()).is_ok());
}
#[test]
fn test_validate_scan_options_rejects_out_of_range() {
    let bad_timeout = ScanOptions {
        timeout: Some(0),
        ..ScanOptions::default()
    };
    assert!(validate_scan_options(& bad_timeout).is_err());
    let bad_timeout_hi = ScanOptions {
        timeout: Some(9999),
        ..ScanOptions::default()
    };
    assert!(validate_scan_options(& bad_timeout_hi).is_err());
    let bad_delay = ScanOptions {
        delay: Some(999_999),
        ..ScanOptions::default()
    };
    assert!(validate_scan_options(& bad_delay).is_err());
    let bad_worker = ScanOptions {
        worker: Some(0),
        ..ScanOptions::default()
    };
    assert!(validate_scan_options(& bad_worker).is_err());
    let bad_worker_hi = ScanOptions {
        worker: Some(999_999),
        ..ScanOptions::default()
    };
    assert!(validate_scan_options(& bad_worker_hi).is_err());
}
#[tokio::test]
async fn test_start_scan_handler_rejects_out_of_range_timeout() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_get_scan_handler_rejects_out_of_range_delay() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_start_scan_handler_rejects_non_http_url() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_get_scan_handler_rejects_non_http_url() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_get_scan_handler_rejects_unparseable_numeric_query() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_run_scan_job_unreachable_target_sets_error() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_get_result_handler_emits_timestamps() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_list_scans_handler_emits_timestamps() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_purge_expired_jobs_removes_old_terminal_jobs() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_cancel_scan_handler_purge_requires_terminal() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_list_scans_handler_rejects_invalid_status_filter() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_list_scans_handler_pagination_slices_and_reports_has_more() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_list_scans_handler_zero_limit_returns_all() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_run_scan_job_webhook_fires_on_pre_start_cancellation() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_run_scan_job_pre_cancel_webhook_falls_back_when_url_unparseable() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_send_terminal_webhook_skips_non_http_url() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_mark_job_error_transitions_non_terminal() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_mark_job_error_does_not_clobber_terminal_state() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_mark_job_error_fires_webhook_with_error_status() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_mark_job_error_does_not_double_fire_webhook_on_terminal_job() {
    panic!("STUB: not implemented");
}
#[test]
fn test_constant_time_eq_matches_and_differs() {
    assert!(constant_time_eq(b"", b""));
    assert!(constant_time_eq(b"secret-key-123", b"secret-key-123"));
    assert!(! constant_time_eq(b"secret-key-123", b"secret-key-124"));
    assert!(! constant_time_eq(b"short", b"longer"));
    assert!(! constant_time_eq(b"a", b""));
    assert!(! constant_time_eq(b"", b"a"));
}
#[tokio::test]
async fn test_cancel_scan_handler_purge_deletes_terminal_job() {
    panic!("STUB: not implemented");
}
