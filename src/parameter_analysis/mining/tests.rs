use super::*;
use crate::target_parser::parse_target;
use axum::{Router, extract::Query, response::Html, routing::get};
use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use tokio::time::{Duration, sleep};
fn default_scan_args() -> ScanArgs {
    panic!("STUB: not implemented");
}
#[test]
fn test_mining_sample_stats_collapses_after_sustained_reflection() {
    let mut stats = MiningSampleStats::new();
    assert!(! stats.should_collapse());
    for _ in 0..15 {
        stats.record_attempt();
        stats.record_reflection();
    }
    assert!(stats.reflections >= 5);
    assert!(stats.attempts >= 15);
    assert!(stats.ewma_ratio >= COLLAPSE_EWMA_THRESHOLD);
    assert!(stats.should_collapse());
}
#[test]
fn test_mining_sample_stats_non_reflection_keeps_low_ewma() {
    let mut stats = MiningSampleStats::new();
    for _ in 0..20 {
        stats.record_attempt();
        stats.record_non_reflection();
    }
    assert_eq!(stats.reflections, 0);
    assert!(! stats.should_collapse());
}
#[test]
fn test_detect_injection_context_without_marker_is_html() {
    let ctx = detect_injection_context("<html><body>plain</body></html>");
    assert_eq!(ctx, InjectionContext::Html(None));
}
#[test]
fn test_detect_injection_context_comment_delimiter() {
    let marker = crate::scanning::markers::open_marker();
    let body = format!("<!-- {} -->", marker);
    let ctx = detect_injection_context(&body);
    assert_eq!(ctx, InjectionContext::Html(Some(DelimiterType::Comment)));
}
#[test]
fn test_detect_injection_context_script_single_quote() {
    let marker = crate::scanning::markers::open_marker();
    let body = format!("<script>var x='{}';</script>", marker);
    let ctx = detect_injection_context(&body);
    assert_eq!(ctx, InjectionContext::Javascript(Some(DelimiterType::SingleQuote)));
}
#[test]
fn test_detect_injection_context_script_backtick_template_literal() {
    let marker = crate::scanning::markers::open_marker();
    let body = format!("<script>var content = `{}`;</script>", marker);
    let ctx = detect_injection_context(&body);
    assert_eq!(ctx, InjectionContext::Javascript(Some(DelimiterType::Backtick)));
}
#[test]
fn test_detect_injection_context_script_backtick_wins_over_earlier_quote() {
    let marker = crate::scanning::markers::open_marker();
    let body = format!("<script>var s = \"x\"; var t = `{}`;</script>", marker);
    let ctx = detect_injection_context(&body);
    assert_eq!(ctx, InjectionContext::Javascript(Some(DelimiterType::Backtick)));
}
#[test]
fn test_detect_js_breakout_bare_double_quote_string() {
    let marker = crate::scanning::markers::open_marker();
    let body = format!("<script>var x = \"{}\";</script>", marker);
    assert_eq!(detect_js_breakout(& body).as_deref(), Some("\""));
}
#[test]
fn test_detect_js_breakout_nested_call_array_object() {
    let marker = crate::scanning::markers::open_marker();
    let body = format!("<script>foo({{ bar: [ \"{}\" ] }});</script>", marker);
    assert_eq!(detect_js_breakout(& body).as_deref(), Some("\"]})"));
}
#[test]
fn test_detect_js_breakout_uses_observed_prefix_not_fixed_shell() {
    let marker = crate::scanning::markers::open_marker();
    let body = format!("<script>g([[{{k:\"{}\"}}]]);</script>", marker);
    assert_eq!(detect_js_breakout(& body).as_deref(), Some("\"}]])"));
}
#[test]
fn test_detect_js_breakout_template_literal() {
    let marker = crate::scanning::markers::open_marker();
    let body = format!("<script>tag(`hi {}`);</script>", marker);
    assert_eq!(detect_js_breakout(& body).as_deref(), Some("`)"));
}
#[test]
fn test_detect_js_breakout_none_outside_script() {
    let marker = crate::scanning::markers::open_marker();
    let body = format!("<div>{}</div>", marker);
    assert_eq!(detect_js_breakout(& body), None);
}
#[test]
fn test_detect_js_breakout_none_at_statement_position() {
    let marker = crate::scanning::markers::open_marker();
    let body = format!("<script>var x = 1; {}</script>", marker);
    assert_eq!(detect_js_breakout(& body), None);
}
#[test]
fn test_detect_js_breakout_none_after_closing_script() {
    let marker = crate::scanning::markers::open_marker();
    let body = format!("<script>var a = 1;</script><div>{}</div>", marker);
    assert_eq!(detect_js_breakout(& body), None);
}
#[test]
fn test_detect_js_breakout_with_marker_custom() {
    let body = "<script>h([\"4815162342\"]);</script>";
    assert_eq!(
        detect_js_breakout_with_marker(body, "4815162342").as_deref(), Some("\"])")
    );
}
#[test]
fn test_detect_js_breakout_picks_innermost_script_opener() {
    let marker = crate::scanning::markers::open_marker();
    let body = format!(
        "<script>var done = true;</script>\n<script>obj({{a:\"{}\"</script>", marker
    );
    assert_eq!(detect_js_breakout(& body).as_deref(), Some("\"})"));
}
#[test]
fn test_detect_injection_context_attribute_double_quote() {
    let marker = crate::scanning::markers::open_marker();
    let body = format!("<img alt=\"{}\">", marker);
    let ctx = detect_injection_context(&body);
    assert_eq!(ctx, InjectionContext::Attribute(Some(DelimiterType::DoubleQuote)));
}
#[test]
fn test_detect_injection_context_attribute_name_slot() {
    let marker = crate::scanning::markers::open_marker();
    let body = format!("<div id='x' {}>more</div>", marker);
    let ctx = detect_injection_context(&body);
    assert_eq!(ctx, InjectionContext::Attribute(None));
}
#[test]
fn test_detect_injection_context_url_attribute_double_quote() {
    let marker = crate::scanning::markers::open_marker();
    let body = format!("<iframe src=\"{}\"></iframe>", marker);
    let ctx = detect_injection_context(&body);
    assert_eq!(ctx, InjectionContext::AttributeUrl(Some(DelimiterType::DoubleQuote)));
}
#[test]
fn test_detect_injection_context_onload_attribute_is_javascript() {
    let marker = crate::scanning::markers::open_marker();
    let body = format!("<img onload=\"startTimer('{}');\">", marker);
    let ctx = detect_injection_context(&body);
    assert_eq!(ctx, InjectionContext::Javascript(Some(DelimiterType::SingleQuote)));
}
#[test]
fn test_detect_injection_context_onerror_double_quote_is_javascript() {
    let marker = crate::scanning::markers::open_marker();
    let body = format!("<img src=x onerror='alert(\"{}\")'>", marker);
    let ctx = detect_injection_context(&body);
    assert_eq!(ctx, InjectionContext::Javascript(Some(DelimiterType::DoubleQuote)));
}
#[test]
fn test_detect_injection_context_non_on_attribute_stays_attribute() {
    let marker = crate::scanning::markers::open_marker();
    let body = format!("<input value=\"{}\" name=\"ones\">", marker);
    let ctx = detect_injection_context(&body);
    assert_eq!(ctx, InjectionContext::Attribute(Some(DelimiterType::DoubleQuote)));
}
#[test]
fn test_framework_html_sink_recognises_vue_v_html() {
    let marker = crate::scanning::markers::bracketed_marker();
    let body = format!("<div v-html=\"{}\"></div>", marker);
    assert_eq!(detect_framework_html_sink(& body, marker), Some("v-html"));
}
#[test]
fn test_framework_html_sink_rejects_quoted_html_substring_in_data_bind() {
    let marker = crate::scanning::markers::bracketed_marker();
    let body = format!("<div data-bind=\"text: 'html: {} link'\"></div>", marker);
    assert_eq!(detect_framework_html_sink(& body, marker), None);
}
#[test]
fn test_framework_html_sink_recognises_data_bind_html_after_comma() {
    let marker = crate::scanning::markers::bracketed_marker();
    let body = format!("<div data-bind=\"text: name, html: '{}'\"></div>", marker);
    assert_eq!(detect_framework_html_sink(& body, marker), Some("data-bind"));
}
#[test]
fn test_framework_html_sink_recognises_knockout_html_clause() {
    let marker = crate::scanning::markers::bracketed_marker();
    let html_bind = format!("<div data-bind=\"html: '{}'\"></div>", marker);
    assert_eq!(detect_framework_html_sink(& html_bind, marker), Some("data-bind"));
    let text_bind = format!("<div data-bind=\"text: '{}'\"></div>", marker);
    assert_eq!(detect_framework_html_sink(& text_bind, marker), None);
}
#[test]
fn test_framework_html_sink_recognises_angular_ng_bind_html() {
    let marker = crate::scanning::markers::bracketed_marker();
    let body = format!("<div ng-bind-html=\"{}\"></div>", marker);
    assert_eq!(detect_framework_html_sink(& body, marker), Some("ng-bind-html"));
}
#[test]
fn test_framework_html_sink_recognises_angular_property_binding() {
    let marker = crate::scanning::markers::bracketed_marker();
    let body = format!("<div [innerHTML]=\"{}\"></div>", marker);
    assert_eq!(detect_framework_html_sink(& body, marker), Some("ng-bind-html"));
}
#[test]
fn test_framework_html_sink_ignores_plain_text_reflection() {
    let marker = crate::scanning::markers::bracketed_marker();
    let body = format!("<div>Hello {}</div>", marker);
    assert_eq!(detect_framework_html_sink(& body, marker), None);
}
#[test]
fn test_framework_html_sink_ignores_non_sink_attribute() {
    let marker = crate::scanning::markers::bracketed_marker();
    let body = format!("<input value=\"{}\">", marker);
    assert_eq!(detect_framework_html_sink(& body, marker), None);
}
#[test]
fn test_framework_html_sink_returns_none_for_missing_marker() {
    let marker = crate::scanning::markers::bracketed_marker();
    assert_eq!(
        detect_framework_html_sink("<html><body>no marker</body></html>", marker), None
    );
}
#[test]
fn test_framework_html_sink_rejects_mixed_attribute_sinks() {
    let marker = crate::scanning::markers::bracketed_marker();
    let body = format!(
        "<div v-html=\"{}\"></div><div ng-bind-html=\"{}\"></div>", marker, marker
    );
    assert_eq!(detect_framework_html_sink(& body, marker), None);
}
#[tokio::test]
async fn test_probe_dictionary_params_returns_when_wordlist_file_missing() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_probe_body_params_without_data_is_noop() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_probe_json_body_params_returns_for_invalid_or_non_object_data() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_mine_parameters_skip_mining_leaves_params_untouched() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_mine_parameters_dom_only_on_unreachable_target_does_not_panic() {
    panic!("STUB: not implemented");
}
async fn dom_mining_handler(
    Query(params): Query<HashMap<String, String>>,
) -> Html<String> {
    panic!("STUB: not implemented");
}
async fn start_dom_mining_server() -> SocketAddr {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_probe_response_id_params_discovers_reflected_input_name() {
    panic!("STUB: not implemented");
}
#[test]
fn test_detect_injection_context_css_style_block() {
    let marker = crate::scanning::markers::open_marker();
    let body = format!(
        "<html><head><style>.x{{ color: \"{}\"; }}</style></head></html>", marker
    );
    let ctx = detect_injection_context(&body);
    assert!(
        matches!(ctx, InjectionContext::Css(_)), "expected Css context, got {:?}", ctx
    );
}
#[test]
fn test_detect_injection_context_plain_html_text_node() {
    let marker = crate::scanning::markers::open_marker();
    let body = format!("<html><body><div>{}</div></body></html>", marker);
    let ctx = detect_injection_context(&body);
    assert_eq!(ctx, InjectionContext::Html(None));
}
#[test]
fn test_detect_injection_context_uses_inner_marker_branch() {
    let body = format!(
        "<html><body><p>{}</p></body></html>", crate
        ::scanning::markers::bracketed_marker()
    );
    let ctx = detect_injection_context(&body);
    assert_eq!(ctx, InjectionContext::Html(None));
}
#[test]
fn test_detect_injection_context_with_marker_returns_html_when_marker_missing() {
    let ctx = detect_injection_context_with_marker("<html></html>", "ZZ_NOT_PRESENT_ZZ");
    assert_eq!(ctx, InjectionContext::Html(None));
}
#[test]
fn test_framework_html_sink_returns_none_for_empty_marker() {
    assert_eq!(detect_framework_html_sink("<div v-html=\"x\"></div>", ""), None);
}
#[test]
fn test_make_any_query_param_fills_classification_and_context() {
    let marker = crate::scanning::markers::open_marker();
    let body = format!("<div>{} '\"<>(){{}}</div>", marker);
    let p = make_any_query_param(&body);
    assert_eq!(p.name, "any");
    assert_eq!(p.location, Location::Query);
    assert_eq!(p.value, crate ::scanning::markers::bracketed_marker());
    assert_eq!(p.injection_context, Some(InjectionContext::Html(None)));
    let valid = p.valid_specials.expect("valid specials populated");
    let invalid = p.invalid_specials.expect("invalid specials populated");
    assert!(valid.contains(&'<'));
    assert!(valid.contains(&'>'));
    assert!(invalid.contains(&'\\'));
}
#[tokio::test]
async fn test_collapse_to_any_query_param_keeps_non_query_and_replaces_query() {
    panic!("STUB: not implemented");
}
/// RAII guard that writes a wordlist to a unique temp path and removes
/// it on drop — so panicking assertions don't leak files into temp_dir.
struct TempWordlist {
    path: std::path::PathBuf,
}
impl TempWordlist {
    fn new(tag: &str, contents: &str) -> Self {
        panic!("STUB: not implemented");
    }
    fn as_str(&self) -> String {
        panic!("STUB: not implemented");
    }
}
impl Drop for TempWordlist {
    fn drop(&mut self) {
        panic!("STUB: not implemented");
    }
}
async fn reflect_all_query_handler(
    Query(params): Query<HashMap<String, String>>,
) -> Html<String> {
    panic!("STUB: not implemented");
}
async fn start_reflect_all_server() -> SocketAddr {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_probe_dictionary_params_discovers_with_custom_wordlist() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_probe_dictionary_params_sentinel_pre_probe_collapses() {
    panic!("STUB: not implemented");
}
async fn reflect_body_handler(body: axum::body::Bytes) -> Html<String> {
    panic!("STUB: not implemented");
}
async fn start_body_reflect_server() -> SocketAddr {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_probe_body_params_discovers_reflected_form_field() {
    panic!("STUB: not implemented");
}
async fn reflect_json_handler(body: axum::body::Bytes) -> Html<String> {
    panic!("STUB: not implemented");
}
async fn start_json_reflect_server() -> SocketAddr {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_probe_json_body_params_discovers_reflected_top_level_key() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_mine_parameters_runs_dom_against_reflecting_server() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_mine_parameters_seeds_explicit_body_params_under_skip_mining() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_mine_parameters_seeds_explicit_body_params_under_skip_mining_dict() {
    panic!("STUB: not implemented");
}
async fn reflect_raw_body_handler(body: axum::body::Bytes) -> Html<String> {
    panic!("STUB: not implemented");
}
async fn start_raw_body_reflect_server() -> SocketAddr {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_probe_multipart_params_seeds_explicit_field() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_probe_multipart_params_noop_without_multipart_spec() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_mine_parameters_multipart_survives_same_named_body_param() {
    panic!("STUB: not implemented");
}
