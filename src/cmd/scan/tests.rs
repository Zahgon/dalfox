use super::logging::{log_dbg, log_info, log_warn, start_spinner};
use super::output::{render_dry_run, render_only_discovery, render_results};
use super::poc::{build_ast_dom_message, generate_poc, render_finding_block};
use super::postprocess::{dedupe_ast_results, extract_context};
use super::preflight::{
    PreflightOutcome, is_allowed_content_type, preflight_content_type,
};
use super::{
    CLI_MAX_DELAY_MS, CLI_MAX_TIMEOUT_SECS, CLI_MAX_WORKERS, DEFAULT_DELAY_MS,
    DEFAULT_ENCODERS, DEFAULT_MAX_CONCURRENT_TARGETS, DEFAULT_MAX_TARGETS_PER_HOST,
    DEFAULT_METHOD, DEFAULT_TIMEOUT_SECS, DEFAULT_WORKERS, ScanArgs, ScanOutcome,
    ScanState, validate_numeric_args,
};
use crate::parameter_analysis::{InjectionContext, Location, Param};
use crate::scanning::result::{FindingType, Result as ScanResult};
use crate::target_parser::{Target, parse_target};
use crate::waf::bypass::{MutationStats, MutationType};
use axum::Router;
use axum::http::{HeaderMap, HeaderName, HeaderValue};
use axum::routing::get;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;
use tokio::net::TcpListener;
use tokio::sync::Mutex;
fn default_scan_args() -> ScanArgs {
    panic!("STUB: not implemented");
}
async fn spawn_preflight_server(
    csp_header: Option<(&'static str, &'static str)>,
    body: &'static str,
) -> (String, tokio::task::JoinHandle<()>) {
    panic!("STUB: not implemented");
}
#[test]
fn validate_numeric_args_accepts_defaults() {
    let args = default_scan_args();
    assert!(validate_numeric_args(& args).is_ok());
}
#[test]
fn validate_numeric_args_rejects_zero_workers() {
    let mut args = default_scan_args();
    args.workers = 0;
    let err = validate_numeric_args(&args).unwrap_err();
    assert!(err.1.contains("workers"));
}
#[test]
fn validate_numeric_args_rejects_workers_over_cap() {
    let mut args = default_scan_args();
    args.workers = CLI_MAX_WORKERS + 1;
    assert!(validate_numeric_args(& args).is_err());
}
#[test]
fn validate_numeric_args_rejects_zero_timeout() {
    let mut args = default_scan_args();
    args.timeout = 0;
    let err = validate_numeric_args(&args).unwrap_err();
    assert!(err.1.contains("timeout"));
}
#[test]
fn validate_numeric_args_rejects_timeout_over_cap() {
    let mut args = default_scan_args();
    args.timeout = CLI_MAX_TIMEOUT_SECS + 1;
    assert!(validate_numeric_args(& args).is_err());
}
#[test]
fn validate_numeric_args_rejects_delay_over_cap() {
    let mut args = default_scan_args();
    args.delay = CLI_MAX_DELAY_MS + 1;
    assert!(validate_numeric_args(& args).is_err());
}
#[test]
fn validate_numeric_args_rejects_zero_concurrent_targets() {
    let mut args = default_scan_args();
    args.max_concurrent_targets = 0;
    assert!(validate_numeric_args(& args).is_err());
}
#[test]
fn validate_numeric_args_rejects_zero_targets_per_host() {
    let mut args = default_scan_args();
    args.max_targets_per_host = 0;
    let err = validate_numeric_args(&args).unwrap_err();
    assert!(err.1.contains("max-targets-per-host"));
}
#[test]
fn validate_numeric_args_accepts_waf_min_confidence_bounds() {
    for v in [0.0_f32, 0.5, 1.0] {
        let mut args = default_scan_args();
        args.waf_min_confidence = v;
        assert!(validate_numeric_args(& args).is_ok(), "{} should validate", v);
    }
}
#[test]
fn validate_numeric_args_rejects_waf_min_confidence_out_of_range() {
    let mut args = default_scan_args();
    args.waf_min_confidence = -0.1;
    assert!(validate_numeric_args(& args).is_err());
    args.waf_min_confidence = 1.5;
    assert!(validate_numeric_args(& args).is_err());
    args.waf_min_confidence = f32::NAN;
    assert!(validate_numeric_args(& args).is_err());
}
#[test]
fn test_allowed_content_types() {
    assert!(is_allowed_content_type("text/html"));
    assert!(is_allowed_content_type("text/html; charset=utf-8"));
    assert!(is_allowed_content_type("application/xml"));
    assert!(is_allowed_content_type("application/json"));
    assert!(is_allowed_content_type("application/javascript"));
    assert!(is_allowed_content_type("image/svg+xml"));
}
#[test]
fn test_denied_content_types() {
    assert!(! is_allowed_content_type("image/png"));
    assert!(! is_allowed_content_type("application/octet-stream"));
}
#[test]
fn test_edge_cases() {
    assert!(! is_allowed_content_type(""));
    assert!(! is_allowed_content_type("invalid"));
    assert!(is_allowed_content_type("application/json; charset=utf-8"));
}
#[test]
fn test_extract_context_basic() {
    let resp = "first line\nzzzPAYzzz\nlast line";
    let (line, ctx) = extract_context(resp, "PAY").expect("should find payload");
    assert_eq!(line, 2);
    assert_eq!(ctx, "zzzPAYzzz");
}
#[test]
fn test_extract_context_trims_long_line() {
    let prefix = "a".repeat(30);
    let suffix = "b".repeat(30);
    let line = format!("{}X{}", prefix, suffix);
    let (ln, ctx) = extract_context(&line, "X").expect("should find payload");
    assert_eq!(ln, 1);
    assert!(ctx.starts_with(& "a".repeat(20)));
    assert!(ctx.contains('X'));
    assert!(ctx.ends_with(& "b".repeat(20)));
}
#[test]
fn test_extract_context_none() {
    assert!(extract_context("no match here", "PAY").is_none());
}
#[test]
fn test_dedupe_ast_results_prefers_verified_variant() {
    let mut ast_a = ScanResult::builder(FindingType::AstDetected)
        .inject_type("DOM-XSS")
        .method("GET")
        .data("https://example.com")
        .param("q")
        .payload("<img src=x onerror=alert(1)>")
        .evidence(
            "https://example.com:1:1 - desc (Source: location.search, Sink: innerHTML)",
        )
        .cwe("CWE-79")
        .severity("Medium")
        .message_id(0)
        .message_str("desc (needs runtime confirmation) [light check: unverified]")
        .build();
    ast_a.request = Some("GET /?q=... HTTP/1.1".to_string());
    let mut ast_v = ast_a.clone();
    ast_v.result_type = FindingType::Verified;
    ast_v.severity = "High".to_string();
    ast_v.message_str = "desc (needs runtime confirmation) [light check: verified]"
        .to_string();
    let deduped = dedupe_ast_results(vec![ast_a, ast_v]);
    assert_eq!(deduped.len(), 1);
    assert_eq!(deduped[0].result_type, FindingType::Verified);
    assert_eq!(deduped[0].severity, "High");
}
#[test]
fn test_dedupe_ast_results_collapses_cross_stage_duplicates() {
    let evidence = "https://example.com:3:9 - DOM-based XSS via location.search to innerHTML (Source: location.search, Sink: innerHTML)"
        .to_string();
    let ast_preflight = ScanResult::builder(FindingType::AstDetected)
        .inject_type("DOM-XSS")
        .method("GET")
        .data("https://example.com")
        .param("-")
        .payload("<img src=x onerror=alert(1) class=dlxaaa111>")
        .evidence(evidence.clone())
        .cwe("CWE-79")
        .severity("Medium")
        .message_id(0)
        .message_str("preflight")
        .build();
    let mut ast_param_verified = ScanResult::builder(FindingType::Verified)
        .inject_type("DOM-XSS")
        .method("GET")
        .data("https://example.com/?q=%3Cimg...%3E")
        .param("q")
        .payload("<img src=x onerror=alert(1) class=dlxaaa111>")
        .evidence(evidence)
        .cwe("CWE-79")
        .severity("High")
        .message_id(0)
        .message_str("verified")
        .build();
    ast_param_verified.request = Some("GET /?q=... HTTP/1.1".to_string());
    let deduped = dedupe_ast_results(vec![ast_preflight, ast_param_verified.clone()]);
    assert_eq!(deduped.len(), 1);
    assert_eq!(deduped[0].result_type, FindingType::Verified);
    assert_eq!(deduped[0].message_str, ast_param_verified.message_str);
}
#[test]
fn test_dedupe_ast_results_keeps_non_ast_entries() {
    let r1 = ScanResult::builder(FindingType::Reflected)
        .inject_type("inHTML")
        .method("GET")
        .data("https://example.com")
        .param("q")
        .payload("PAY")
        .evidence("e1")
        .cwe("CWE-79")
        .severity("Info")
        .message_id(606)
        .message_str("m1")
        .build();
    let r2 = r1.clone();
    let deduped = dedupe_ast_results(vec![r1, r2]);
    assert_eq!(deduped.len(), 2);
}
#[test]
fn test_generate_poc_plain_query() {
    let r = ScanResult::builder(FindingType::Reflected)
        .inject_type("inHTML")
        .method("GET")
        .data("https://example.com")
        .param("q")
        .payload("<x>")
        .evidence("evidence")
        .cwe("CWE-79")
        .severity("Info")
        .message_id(0)
        .message_str("msg")
        .build();
    let out = generate_poc(&r, "plain");
    assert!(out.contains("[POC][R][GET][inHTML]"));
    assert!(out.contains("?q=%3Cx%3E"));
}
#[test]
fn test_generate_poc_curl() {
    let r = ScanResult::builder(FindingType::Reflected)
        .inject_type("inHTML")
        .method("GET")
        .data("https://example.com")
        .param("q")
        .payload("<x>")
        .evidence("evidence")
        .cwe("CWE-79")
        .severity("Info")
        .message_id(0)
        .message_str("msg")
        .build();
    let out = generate_poc(&r, "curl");
    assert!(out.starts_with("curl -X GET "));
    assert!(out.contains("?q=%3Cx%3E"));
}
#[test]
fn test_generate_poc_http_request_prefers_request_block() {
    let mut r = ScanResult::builder(FindingType::Reflected)
        .inject_type("inHTML")
        .method("GET")
        .data("https://example.com")
        .param("q")
        .payload("<x>")
        .evidence("evidence")
        .cwe("CWE-79")
        .severity("Info")
        .message_id(0)
        .message_str("msg")
        .build();
    r.request = Some("GET / HTTP/1.1\nHost: example.com".to_string());
    let out = generate_poc(&r, "http-request");
    assert!(out.contains("GET / HTTP/1.1"));
}
#[test]
fn test_generate_poc_plain_header_does_not_synthesize_query() {
    let mut r = ScanResult::builder(FindingType::Reflected)
        .inject_type("inHTML")
        .method("GET")
        .data("http://example.com/")
        .param("X-Custom-Header")
        .payload("<svg/onload=alert(1)>")
        .evidence("evidence")
        .cwe("CWE-79")
        .severity("Info")
        .message_id(0)
        .message_str("msg")
        .build();
    r.location = "Header".to_string();
    let out = generate_poc(&r, "plain");
    assert!(
        ! out.contains("?X-Custom-Header"),
        "header POC must not synthesize ?X-Custom-Header=… in URL; got: {}", out
    );
    assert!(out.contains("[hdr]"), "plain header POC missing [hdr] tag: {}", out);
    assert!(out.contains("http://example.com/"));
}
#[test]
fn test_generate_poc_curl_header_uses_dash_h_flag() {
    let mut r = ScanResult::builder(FindingType::Reflected)
        .inject_type("inHTML")
        .method("GET")
        .data("http://example.com/")
        .param("X-Custom-Header")
        .payload("<svg/onload=alert(1)>")
        .evidence("evidence")
        .cwe("CWE-79")
        .severity("Info")
        .message_id(0)
        .message_str("msg")
        .build();
    r.location = "Header".to_string();
    let out = generate_poc(&r, "curl");
    assert!(
        out.contains("-H \"X-Custom-Header: <svg/onload=alert(1)>\""),
        "curl POC missing -H: {}", out
    );
    assert!(! out.contains("?X-Custom-Header"));
}
#[test]
fn test_generate_poc_cookie_uses_cookie_tag_and_dash_b() {
    let mut r = ScanResult::builder(FindingType::Reflected)
        .inject_type("inHTML")
        .method("GET")
        .data("http://example.com/")
        .param("Cookie")
        .payload("<svg/onload=alert(1)>")
        .evidence("evidence")
        .cwe("CWE-79")
        .severity("Info")
        .message_id(0)
        .message_str("msg")
        .build();
    r.location = "Header".to_string();
    let plain = generate_poc(&r, "plain");
    assert!(
        plain.contains("[cookie]"), "plain cookie POC missing [cookie] tag: {}", plain
    );
    let curl = generate_poc(&r, "curl");
    assert!(
        curl.contains("-b \"Cookie=<svg/onload=alert(1)>\""), "curl POC missing -b: {}",
        curl
    );
}
#[test]
fn test_generate_poc_body_emits_data_flag() {
    let mut r = ScanResult::builder(FindingType::Reflected)
        .inject_type("inHTML")
        .method("POST")
        .data("http://example.com/login")
        .param("username")
        .payload("<svg/onload=alert(1)>")
        .evidence("evidence")
        .cwe("CWE-79")
        .severity("Info")
        .message_id(0)
        .message_str("msg")
        .build();
    r.location = "Body".to_string();
    let plain = generate_poc(&r, "plain");
    assert!(plain.contains("[body]"), "plain body POC missing [body] tag: {}", plain);
    assert!(
        ! plain.contains("?username="),
        "body POC must not synthesize ?username=… in URL: {}", plain
    );
    let curl = generate_poc(&r, "curl");
    assert!(
        curl.contains("--data \"username=<svg/onload=alert(1)>\""),
        "curl POC missing --data: {}", curl
    );
}
#[test]
fn test_generate_poc_query_unchanged_when_location_empty() {
    let r = ScanResult::builder(FindingType::Reflected)
        .inject_type("inHTML")
        .method("GET")
        .data("https://example.com")
        .param("q")
        .payload("<x>")
        .evidence("evidence")
        .cwe("CWE-79")
        .severity("Info")
        .message_id(0)
        .message_str("msg")
        .build();
    let out = generate_poc(&r, "plain");
    assert!(out.contains("[POC][R][GET][inHTML]"), "format drift: {}", out);
    assert!(out.contains("?q=%3Cx%3E"));
}
#[test]
fn test_generate_poc_path_segment_append() {
    let r = ScanResult::builder(FindingType::Reflected)
        .inject_type("inHTML")
        .method("GET")
        .data("https://ex.com/foo/bar")
        .param("path_segment_1")
        .payload("PAY")
        .evidence("evidence")
        .cwe("CWE-79")
        .severity("Info")
        .message_id(0)
        .message_str("msg")
        .build();
    let out = generate_poc(&r, "plain");
    assert!(out.contains("https://ex.com/foo/bar/PAY"));
}
#[test]
fn test_generate_poc_http_request_without_request_falls_back_to_url() {
    let r = ScanResult::builder(FindingType::Reflected)
        .inject_type("inHTML")
        .method("GET")
        .data("https://example.com")
        .param("q")
        .payload("<x>")
        .evidence("evidence")
        .cwe("CWE-79")
        .severity("Info")
        .message_id(0)
        .message_str("msg")
        .build();
    let out = generate_poc(&r, "http-request");
    assert!(out.contains("https://example.com?q=%3Cx%3E"));
}
#[test]
fn test_generate_poc_unknown_type_defaults_to_plain_format() {
    let r = ScanResult::builder(FindingType::Reflected)
        .inject_type("inHTML")
        .method("GET")
        .data("https://example.com")
        .param("q")
        .payload("PAY")
        .evidence("evidence")
        .cwe("CWE-79")
        .severity("Info")
        .message_id(0)
        .message_str("msg")
        .build();
    let out = generate_poc(&r, "custom");
    assert!(out.starts_with("[POC][R][GET][inHTML]"));
}
#[test]
fn test_generate_poc_path_segment_selective_encoding_for_special_chars() {
    let payload = "A B#?%".to_string();
    let r = ScanResult::builder(FindingType::Reflected)
        .inject_type("inHTML")
        .method("GET")
        .data(format!("https://ex.com/base/{}", payload))
        .param("path_segment_2")
        .payload(payload)
        .evidence("evidence")
        .cwe("CWE-79")
        .severity("Info")
        .message_id(0)
        .message_str("msg")
        .build();
    let out = generate_poc(&r, "plain");
    assert!(out.contains("A%20B%23%3F%25"));
}
#[test]
fn test_build_ast_dom_message_keeps_url_source_wording() {
    let message = build_ast_dom_message(
        "DOM-based XSS via location.hash to innerHTML",
        "location.hash",
        "https://example.com/dom/level2/",
        "<img src=x onerror=alert(1)>",
    );
    assert_eq!(
        message,
        "DOM-based XSS via location.hash to innerHTML (needs runtime confirmation) [light check: no parameter]"
    );
}
#[test]
fn test_build_ast_dom_message_adds_postmessage_manual_hint() {
    let message = build_ast_dom_message(
        "DOM-based XSS via e.data to innerHTML",
        "e.data",
        "https://example.com/dom/level23/",
        "<img src=x onerror=alert(1)>",
    );
    assert!(message.contains("[manual POC:"));
    assert!(message.contains("window.open"));
    assert!(message.contains("postMessage"));
}
#[test]
fn test_build_ast_dom_message_adds_referrer_manual_hint() {
    let message = build_ast_dom_message(
        "DOM-based XSS via document.referrer to document.write",
        "document.referrer",
        "https://example.com/dom/level14/",
        "<img src=x onerror=alert(1)>",
    );
    assert!(message.contains("[manual POC:"));
    assert!(message.contains("document.referrer"));
    assert!(message.contains("attacker-controlled page"));
}
#[test]
fn test_build_ast_dom_message_adds_cookie_manual_hint() {
    let message = build_ast_dom_message(
        "DOM-based XSS via document.cookie to document.write",
        "document.cookie",
        "https://example.com/dom/level12/",
        "<img src=x onerror=alert(1)>",
    );
    assert!(message.contains("[manual POC:"));
    assert!(message.contains("same-origin cookie"));
    assert!(message.contains("cookie-safe variant may be needed"));
}
#[test]
fn test_build_ast_dom_message_keeps_pathname_wording() {
    let message = build_ast_dom_message(
        "DOM-based XSS via location.pathname to document.write",
        "location.pathname",
        "https://example.com/dom/level28/",
        "<img src=x onerror=alert(1)>",
    );
    assert_eq!(
        message,
        "DOM-based XSS via location.pathname to document.write (needs runtime confirmation) [light check: no parameter]"
    );
}
#[tokio::test]
async fn test_preflight_content_type_reads_http_csp_header() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_preflight_content_type_extracts_meta_csp_when_header_missing() {
    panic!("STUB: not implemented");
}
/// Minimal `Param` with sensible defaults; only `name`/`location` vary per test.
fn make_param(name: &str, location: Location) -> Param {
    panic!("STUB: not implemented");
}
/// A `Target` carrying the given discovered reflection params.
fn target_with_params(url: &str, params: Vec<Param>) -> Target {
    panic!("STUB: not implemented");
}
/// Wrap targets into the `host_groups` shape the output renderers consume.
fn host_group(targets: Vec<Target>) -> HashMap<String, Vec<Target>> {
    panic!("STUB: not implemented");
}
/// A `Reflected` finding with the common boilerplate filled in.
fn reflected_result(url: &str, param: &str, payload: &str) -> ScanResult {
    panic!("STUB: not implemented");
}
/// A `ScanState` with empty shared handles and the supplied results preloaded.
fn make_scan_state(results: Vec<ScanResult>) -> ScanState {
    panic!("STUB: not implemented");
}
/// Per-test temp file path (test names are unique, so paths never collide).
fn temp_out_path(tag: &str) -> String {
    panic!("STUB: not implemented");
}
#[test]
fn test_generate_poc_httpie_query() {
    let r = reflected_result("https://example.com", "q", "<x>");
    let out = generate_poc(&r, "httpie");
    assert!(out.starts_with("http get "), "got: {}", out);
    assert!(out.contains("?q=%3Cx%3E"), "got: {}", out);
}
#[test]
fn test_generate_poc_httpie_header_uses_header_arg() {
    let mut r = reflected_result(
        "http://example.com/",
        "X-Custom-Header",
        "<svg/onload=alert(1)>",
    );
    r.location = "Header".to_string();
    let out = generate_poc(&r, "httpie");
    assert!(
        out.contains("\"X-Custom-Header:<svg/onload=alert(1)>\""),
        "httpie header POC missing header arg: {}", out
    );
    assert!(! out.contains("?X-Custom-Header"), "got: {}", out);
}
#[test]
fn test_generate_poc_httpie_cookie_uses_cookie_arg() {
    let mut r = reflected_result(
        "http://example.com/",
        "Cookie",
        "<svg/onload=alert(1)>",
    );
    r.location = "Header".to_string();
    let out = generate_poc(&r, "httpie");
    assert!(
        out.contains("\"Cookie:Cookie=<svg/onload=alert(1)>\""),
        "httpie cookie POC missing cookie arg: {}", out
    );
}
#[test]
fn test_generate_poc_httpie_body_uses_form_flag() {
    let mut r = reflected_result(
        "http://example.com/login",
        "username",
        "<svg/onload=alert(1)>",
    );
    r.method = "POST".to_string();
    r.location = "Body".to_string();
    let out = generate_poc(&r, "httpie");
    assert!(out.starts_with("http -f post "), "got: {}", out);
    assert!(
        out.contains("\"username=<svg/onload=alert(1)>\""),
        "httpie body POC missing form field: {}", out
    );
}
#[test]
fn test_generate_poc_httpie_jsonbody() {
    let mut r = reflected_result("http://example.com/api", "field", "<x>");
    r.method = "POST".to_string();
    r.location = "JsonBody".to_string();
    let out = generate_poc(&r, "httpie");
    assert!(out.starts_with("http post "), "got: {}", out);
    assert!(out.contains("\"field=<x>\""), "got: {}", out);
}
#[test]
fn test_generate_poc_curl_jsonbody_emits_json_content_type() {
    let mut r = reflected_result("http://example.com/api", "field", "<x>");
    r.method = "POST".to_string();
    r.location = "JsonBody".to_string();
    let out = generate_poc(&r, "curl");
    assert!(
        out.contains("-H \"Content-Type: application/json\""),
        "curl json POC missing content-type: {}", out
    );
    assert!(
        out.contains("--data \"{\\\"field\\\":\\\"<x>\\\"}\""),
        "curl json POC missing json body: {}", out
    );
}
#[test]
fn test_generate_poc_curl_multipart_uses_data_flag() {
    let mut r = reflected_result("http://example.com/upload", "file", "<x>");
    r.method = "POST".to_string();
    r.location = "MultipartBody".to_string();
    let out = generate_poc(&r, "curl");
    assert!(
        out.contains("--data \"file=<x>\""), "curl multipart POC missing --data: {}", out
    );
}
#[test]
fn test_generate_poc_curl_escapes_quotes_and_backslashes() {
    let mut r = reflected_result("http://example.com/", "X-H", "a\"b\\c");
    r.location = "Header".to_string();
    let out = generate_poc(&r, "curl");
    assert!(
        out.contains("-H \"X-H: a\\\"b\\\\c\""),
        "curl POC did not escape quotes/backslashes: {}", out
    );
}
#[test]
fn test_render_finding_block_reflected_plain() {
    let r = reflected_result("https://example.com", "q", "<x>");
    let block = render_finding_block(&r, "plain", false, false);
    assert!(block.contains("\x1b[33m"), "missing reflected color: {}", block);
    assert!(block.contains("Issue:"), "missing Issue section: {}", block);
    assert!(block.contains("XSS payload reflected"), "got: {}", block);
    assert!(block.contains("Payload:"), "missing Payload section: {}", block);
    assert!(block.contains("<x>"), "missing payload text: {}", block);
    assert!(block.contains("└──"), "missing closing bullet: {}", block);
}
#[test]
fn test_render_finding_block_verified_with_context_and_response() {
    let mut r = reflected_result("https://example.com", "q", "PAYZ");
    r.result_type = FindingType::Verified;
    r.response = Some("line one\nzzzPAYZzz\nline three".to_string());
    let block = render_finding_block(&r, "plain", false, true);
    assert!(block.contains("\x1b[31m"), "missing verified color: {}", block);
    assert!(block.contains("XSS payload DOM object identified"), "got: {}", block);
    assert!(block.contains("L2:"), "missing context line: {}", block);
    assert!(block.contains("Response:"), "missing Response section: {}", block);
    assert!(block.contains("line three"), "missing response body: {}", block);
}
#[test]
fn test_render_finding_block_ast_with_request() {
    let mut r = reflected_result("https://example.com", "q", "<x>");
    r.result_type = FindingType::AstDetected;
    r.request = Some("GET /?q=<x> HTTP/1.1\nHost: example.com".to_string());
    let block = render_finding_block(&r, "plain", true, false);
    assert!(block.contains("\x1b[35m"), "missing ast color: {}", block);
    assert!(block.contains("Request:"), "missing Request section: {}", block);
    assert!(block.contains("Host: example.com"), "missing request body: {}", block);
}
#[test]
fn test_render_finding_block_curl_poc_type_has_no_ansi_on_poc_line() {
    let r = reflected_result("https://example.com", "q", "<x>");
    let block = render_finding_block(&r, "curl", false, false);
    let first_line = block.lines().next().unwrap_or("");
    assert!(first_line.starts_with("curl -X GET "), "got: {}", first_line);
    assert!(
        ! first_line.contains("\x1b["), "curl POC line should be plain: {}", first_line
    );
}
#[test]
fn test_render_only_discovery_plain() {
    let target = target_with_params(
        "https://example.com",
        vec![make_param("q", Location::Query), make_param("id", Location::Path),],
    );
    let mut args = default_scan_args();
    args.format = "plain".to_string();
    let outcome = render_only_discovery(&args, &host_group(vec![target]));
    assert!(matches!(outcome, ScanOutcome::Clean));
}
#[test]
fn test_render_only_discovery_json() {
    let target = target_with_params(
        "https://example.com",
        vec![make_param("q", Location::Query)],
    );
    let mut args = default_scan_args();
    args.format = "json".to_string();
    let outcome = render_only_discovery(&args, &host_group(vec![target]));
    assert!(matches!(outcome, ScanOutcome::Clean));
}
#[test]
fn test_render_only_discovery_jsonl() {
    let target = target_with_params(
        "https://example.com",
        vec![make_param("q", Location::Query)],
    );
    let mut args = default_scan_args();
    args.format = "jsonl".to_string();
    let outcome = render_only_discovery(&args, &host_group(vec![target]));
    assert!(matches!(outcome, ScanOutcome::Clean));
}
#[tokio::test]
async fn test_render_dry_run_plain() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_render_dry_run_json_with_encoders() {
    panic!("STUB: not implemented");
}
async fn render_results_to_file(
    mut args: ScanArgs,
    results: Vec<ScanResult>,
    urls: Vec<String>,
    tag: &str,
) -> String {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_render_results_json_writes_envelope() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_render_results_jsonl_meta_then_findings() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_render_results_markdown() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_render_results_sarif() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_render_results_toml() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_render_results_plain_summary() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_render_results_default_format_branch() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_render_results_only_poc_filter_drops_non_matching() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_render_results_limit_truncates() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_render_results_includes_waf_summary() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_render_results_stdout_path_returns_results() {
    panic!("STUB: not implemented");
}
#[test]
fn test_log_helpers_emit_in_plain_mode() {
    let mut args = default_scan_args();
    args.format = "plain".to_string();
    args.silence = false;
    log_info(&args, "info line");
    log_warn(&args, "warn line");
    log_dbg("debug line");
}
#[test]
fn test_log_helpers_suppressed_when_silenced() {
    let args = default_scan_args();
    log_info(&args, "should be suppressed");
    log_warn(&args, "should be suppressed");
}
#[test]
fn test_start_spinner_returns_none_when_disabled() {
    assert!(start_spinner(true, false, "label".to_string()).is_none());
    assert!(start_spinner(false, true, "label".to_string()).is_none());
}
#[tokio::test]
async fn test_start_spinner_runs_and_stops() {
    panic!("STUB: not implemented");
}
use super::input::resolve_targets;
/// Write `content` to a per-test temp file and return its path.
fn write_temp_file(tag: &str, content: &str) -> String {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_resolve_targets_url_basic() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_resolve_targets_url_applies_cli_overrides() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_resolve_targets_dedupes_identical() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_resolve_targets_file_skips_blanks_and_comments() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_resolve_targets_file_without_path_errors() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_resolve_targets_file_missing_errors() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_resolve_targets_invalid_input_type_errors() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_resolve_targets_raw_http_literal() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_resolve_targets_raw_http_invalid_errors() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_resolve_targets_include_url_filter() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_resolve_targets_exclude_url_filter() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_resolve_targets_scope_filter_emptying_all_errors() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_resolve_targets_out_of_scope_domain_filter() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_resolve_targets_out_of_scope_file() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_resolve_targets_cookie_from_raw_file() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_resolve_targets_parse_error_errors() {
    panic!("STUB: not implemented");
}
#[test]
fn test_emit_error_renders_all_format_branches() {
    super::emit_error("json", crate::cmd::error_codes::NO_TARGETS, "no targets");
    super::emit_error("jsonl", crate::cmd::error_codes::PARSE_ERROR, "bad parse");
    super::emit_error("plain", crate::cmd::error_codes::FILE_READ_ERROR, "io fail");
}
