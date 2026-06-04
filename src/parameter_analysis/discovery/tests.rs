use super::*;
use crate::parameter_analysis::{Location, Param};
use crate::target_parser::parse_target;
use axum::Router;
use axum::extract::Query;
use axum::http::{HeaderMap, Uri};
use axum::routing::any;
use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
fn default_scan_args() -> crate::cmd::scan::ScanArgs {
    panic!("STUB: not implemented");
}
async fn discovery_reflect_handler(
    Query(params): Query<HashMap<String, String>>,
    headers: HeaderMap,
    uri: Uri,
) -> String {
    panic!("STUB: not implemented");
}
async fn start_discovery_mock_server() -> SocketAddr {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_check_query_discovery_discovers_reflection_and_extends_batch() {
    panic!("STUB: not implemented");
}
/// Mock that mirrors xss-quiz.int21h.jp / phpinfo: every incoming
/// request header value is echoed into the response body. Used to
/// verify the blanket-echo differential filter.
async fn start_printenv_style_mock_server() -> SocketAddr {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_check_header_discovery_blanket_echo_skips_default_probes() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_check_header_discovery_blanket_echo_keeps_user_supplied_headers() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_check_header_discovery_discovers_reflected_header() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_check_cookie_discovery_single_cookie_branch() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_check_cookie_discovery_multiple_cookies_branch() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_check_header_discovery_explicit_param_survives_skip_flag() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_check_header_discovery_skip_flag_without_explicit_is_noop() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_check_cookie_discovery_explicit_param_survives_skip_flag() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_check_path_discovery_discovers_reflected_segments() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_check_discovery_skip_discovery_true_keeps_empty() {
    panic!("STUB: not implemented");
}
/// Mock that mimics Firing Range / App Engine 404 pages: any path that
/// doesn't match the known route returns 404 with the requested URI
/// echoed in an HTML `<td>...</td>` — exploitable text-content context.
async fn start_404_td_echo_mock_server() -> SocketAddr {
    panic!("STUB: not implemented");
}
/// Mock that mimics the xssmaze 404 template: path echoed inside a
/// `<span>` text-content element with `<` / `>` HTML-entity-escaped.
/// The URL-attr-only filter keeps this candidate (text content, not a
/// URL attribute), so it's the bracket-survival probe that has to
/// reject it — without that gate, every 4xx error page like this
/// would burn the full payload set on guaranteed-negative requests.
async fn start_404_escaped_text_echo_mock_server() -> SocketAddr {
    panic!("STUB: not implemented");
}
/// Mock that mimics a generic 404 page echoing the path only inside an
/// `<a href>` breadcrumb — URL-attribute echo with no script-execution
/// surface, the noise pattern that should still be suppressed.
async fn start_404_anchor_echo_mock_server() -> SocketAddr {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_check_path_discovery_keeps_exploitable_404_td_echo() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_check_path_discovery_drops_escaped_text_echo_404() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_check_path_discovery_drops_url_attr_only_404_echo() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_check_path_discovery_skips_existing_segment() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_check_path_discovery_respects_semaphore_single_permit() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_check_discovery_skips_path_when_flag_set() {
    panic!("STUB: not implemented");
}
#[test]
fn test_dedupe_collapses_same_name_location_pair() {
    let mut params = vec![
        Param { name : "query".to_string(), value : "v".to_string(), location :
        Location::Query, injection_context : None, valid_specials : Some(vec!['<', '>']),
        invalid_specials : Some(vec!['"', '\'']), pre_encoding : None,
        pre_encoding_pipeline : None, wire_name : None, form_action_url : None,
        form_origin_url : None, framework_sink : None, escaped_specials : None,
        js_breakout : None, }, Param { name : "query".to_string(), value : String::new(),
        location : Location::Query, injection_context : Some(crate
        ::parameter_analysis::InjectionContext::Html(None)), valid_specials :
        Some(vec!['<', '/']), invalid_specials : Some(vec!['"']), pre_encoding : None,
        pre_encoding_pipeline : None, wire_name : None, form_action_url :
        Some("https://x/y".to_string()), form_origin_url : None, framework_sink : None,
        escaped_specials : None, js_breakout : None, },
    ];
    dedupe_reflection_params(&mut params);
    assert_eq!(params.len(), 1, "duplicates must collapse");
    assert!(params[0].injection_context.is_some());
    assert_eq!(params[0].form_action_url.as_deref(), Some("https://x/y"));
    let v = params[0].valid_specials.as_ref().unwrap();
    assert!(v.contains(&'<'));
    assert!(v.contains(&'>'));
    assert!(v.contains(&'/'));
    let i = params[0].invalid_specials.as_ref().unwrap();
    assert!(i.contains(&'"'));
    assert!(! i.contains(&'\''));
}
#[test]
fn test_dedupe_keeps_different_locations_distinct() {
    let mut params = vec![
        Param { name : "q".to_string(), value : String::new(), location :
        Location::Query, injection_context : None, valid_specials : None,
        invalid_specials : None, pre_encoding : None, pre_encoding_pipeline : None,
        wire_name : None, form_action_url : None, form_origin_url : None, framework_sink
        : None, escaped_specials : None, js_breakout : None, }, Param { name : "q"
        .to_string(), value : String::new(), location : Location::Body, injection_context
        : None, valid_specials : None, invalid_specials : None, pre_encoding : None,
        pre_encoding_pipeline : None, wire_name : None, form_action_url : None,
        form_origin_url : None, framework_sink : None, escaped_specials : None,
        js_breakout : None, },
    ];
    dedupe_reflection_params(&mut params);
    assert_eq!(params.len(), 2);
}
#[test]
fn test_dedupe_is_noop_for_unique_entries() {
    let mut params = vec![
        Param { name : "a".to_string(), value : String::new(), location :
        Location::Query, injection_context : None, valid_specials : None,
        invalid_specials : None, pre_encoding : None, pre_encoding_pipeline : None,
        wire_name : None, form_action_url : None, form_origin_url : None, framework_sink
        : None, escaped_specials : None, js_breakout : None, }, Param { name : "b"
        .to_string(), value : String::new(), location : Location::Query,
        injection_context : None, valid_specials : None, invalid_specials : None,
        pre_encoding : None, pre_encoding_pipeline : None, wire_name : None,
        form_action_url : None, form_origin_url : None, framework_sink : None,
        escaped_specials : None, js_breakout : None, },
    ];
    let before = params.clone();
    dedupe_reflection_params(&mut params);
    assert_eq!(params.len(), 2);
    assert_eq!(params[0].name, before[0].name);
    assert_eq!(params[1].name, before[1].name);
}
