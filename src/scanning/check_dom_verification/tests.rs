use super::*;
use crate::parameter_analysis::{Location, Param};
use crate::target_parser::Target;
use crate::target_parser::parse_target;
use axum::{
    Router, extract::{Form, Json, Query, State},
    http::{HeaderMap, StatusCode},
    response::{Html, IntoResponse},
    routing::get,
};
use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use tokio::time::{Duration, sleep};
#[derive(Clone)]
struct TestState {
    stored_payload: String,
}
fn make_param() -> Param {
    panic!("STUB: not implemented");
}
fn default_scan_args() -> crate::cmd::scan::ScanArgs {
    panic!("STUB: not implemented");
}
fn make_target(addr: SocketAddr, path: &str) -> Target {
    panic!("STUB: not implemented");
}
async fn html_handler(Query(params): Query<HashMap<String, String>>) -> Html<String> {
    panic!("STUB: not implemented");
}
async fn html_uppercase_handler(
    Query(params): Query<HashMap<String, String>>,
) -> Html<String> {
    panic!("STUB: not implemented");
}
async fn xhtml_handler(
    Query(params): Query<HashMap<String, String>>,
) -> impl IntoResponse {
    panic!("STUB: not implemented");
    #[allow(unreachable_code)] loop {}
}
async fn json_handler(
    Query(params): Query<HashMap<String, String>>,
) -> impl IntoResponse {
    panic!("STUB: not implemented");
    #[allow(unreachable_code)] loop {}
}
async fn html_without_payload_handler() -> Html<&'static str> {
    panic!("STUB: not implemented");
}
async fn decoded_payload_handler(
    Query(params): Query<HashMap<String, String>>,
) -> Html<String> {
    panic!("STUB: not implemented");
}
async fn header_reflection_handler(headers: HeaderMap) -> Html<String> {
    panic!("STUB: not implemented");
}
async fn cookie_reflection_handler(headers: HeaderMap) -> Html<String> {
    panic!("STUB: not implemented");
}
async fn form_reflection_handler(
    Form(params): Form<HashMap<String, String>>,
) -> Html<String> {
    panic!("STUB: not implemented");
}
async fn json_reflection_handler(
    Json(body): Json<serde_json::Value>,
) -> impl IntoResponse {
    panic!("STUB: not implemented");
    #[allow(unreachable_code)] loop {}
}
async fn url_attribute_handler(
    Query(params): Query<HashMap<String, String>>,
) -> Html<String> {
    panic!("STUB: not implemented");
}
/// Reflects the payload into `<img src=…>`. Modern browsers do not execute
/// a `javascript:` URL in `img@src` (it's a resource fetch, not a
/// navigation), so DOM verification must not promote this to Verified
/// purely on the basis that the scheme reached the attribute value.
async fn url_attribute_img_handler(
    Query(params): Query<HashMap<String, String>>,
) -> Html<String> {
    panic!("STUB: not implemented");
}
/// Returns a 307 whose body echoes the payload verbatim. Browsers never render
/// the body of a 3xx response, so this is the canonical "DOM evidence inside a
/// redirect body" false-positive case — verification must not fire here.
async fn redirect_body_echo_handler(
    Query(params): Query<HashMap<String, String>>,
) -> impl IntoResponse {
    panic!("STUB: not implemented");
    #[allow(unreachable_code)] loop {}
}
async fn sxss_html_handler(State(state): State<TestState>) -> Html<String> {
    panic!("STUB: not implemented");
}
async fn sxss_json_handler(State(state): State<TestState>) -> impl IntoResponse {
    panic!("STUB: not implemented");
    #[allow(unreachable_code)] loop {}
}
async fn start_mock_server(stored_payload: &str) -> SocketAddr {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_check_dom_verification_early_return_when_skip() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_check_dom_verification_detects_html_reflection() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_check_dom_verification_marker_survives_case_fold() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_check_dom_verification_accepts_xhtml_content_type() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_check_dom_verification_rejects_non_html_without_marker() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_check_dom_verification_accepts_non_html_with_marker() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_check_dom_verification_returns_false_when_payload_missing() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_check_dom_verification_injects_header_params() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_check_dom_verification_injects_cookie_params() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_check_dom_verification_injects_form_body_params() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_check_dom_verification_injects_json_body_params() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_check_dom_verification_sxss_uses_secondary_url() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_check_dom_verification_sxss_rejects_non_html_secondary_content() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_check_dom_verification_sxss_without_url_returns_false() {
    panic!("STUB: not implemented");
}
#[test]
fn test_has_marker_evidence_requires_payload_marker() {
    let body = format!(
        "<html><body><div class=\"{}\">x</div></body></html>", crate
        ::scanning::markers::class_marker()
    );
    assert!(! has_marker_evidence("<img src=x onerror=alert(1)>", & body));
}
#[test]
fn test_has_marker_evidence_detects_class_marker_element() {
    let marker = crate::scanning::markers::class_marker();
    let payload = format!("<img src=x onerror=alert(1) class={}>", marker);
    let body = format!("<html><body><img class=\"{}\"></body></html>", marker);
    assert!(has_marker_evidence(& payload, & body));
}
#[test]
fn test_has_marker_evidence_detects_legacy_dalfox_class_marker_element() {
    let payload = "<img class=\"dalfox\" src=x onerror=alert(1)>";
    let body = "<html><body><img class=\"dalfox\"></body></html>";
    assert!(has_marker_evidence(payload, body));
}
#[test]
fn test_has_executable_url_attribute_evidence_detects_iframe_src_protocol() {
    let payload = "javascript:alert(1)";
    let body = "<html><body><iframe src=\"javascript:alert(1)\"></iframe></body></html>";
    assert!(has_dom_evidence(payload, body));
}
/// The server-side template often appends bytes around the reflected
/// payload (a trailing comment, a serialized `&next=…`, an HTML entity).
/// Browsers parse the entire attribute value as one URL, so when the value
/// still *starts* with an executable scheme and the payload bytes appear
/// verbatim inside it, the navigation still fires. The previous strict
/// equality check rejected these, costing real findings.
#[test]
fn test_has_executable_url_attribute_evidence_with_trailing_bytes() {
    let payload = "javascript:alert(1)";
    let body = "<html><body><a href=\"javascript:alert(1)//&next=/home\">go</a></body></html>";
    assert!(
        has_dom_evidence(payload, body),
        "trailing bytes after the reflected javascript: URL must still verify"
    );
}
#[test]
fn test_has_executable_url_attribute_evidence_not_a_substring_match() {
    let payload = "javascript:alert(1)";
    let body = "<html><body><a href=\"javascript:console.log('hi')\">x</a></body></html>";
    assert!(
        ! has_dom_evidence(payload, body),
        "an unrelated javascript: URL must not verify our payload"
    );
}
#[test]
fn test_has_dom_evidence_skips_parse_for_irrelevant_payload() {
    let payload = "plain alphanumeric";
    let body = "<html><body>irrelevant</body></html>";
    assert!(! has_dom_evidence(payload, body));
}
#[test]
fn test_has_dom_evidence_combines_marker_and_protocol_checks() {
    let class_marker = crate::scanning::markers::class_marker();
    let payload = format!("<img class=\"{}\">", class_marker);
    let body = format!("<html><body><img class=\"{}\"></body></html>", class_marker);
    assert!(has_dom_evidence(& payload, & body));
}
#[test]
fn test_has_dom_evidence_via_js_context_breakout() {
    let payload = "\"-alert(1)-\"";
    let body = format!(
        "<html><body><script>var c2 = \"{}\";</script></body></html>", payload
    );
    assert!(has_dom_evidence(payload, & body));
}
#[test]
fn test_has_dom_evidence_rejects_inert_js_string_payload() {
    let payload = "\"hello\"";
    let body = format!(
        "<html><body><script>var x = \"{}\";</script></body></html>", payload
    );
    assert!(! has_dom_evidence(payload, & body));
}
#[test]
fn test_has_dom_evidence_html_struct_svg_onload() {
    let payload = "<svg/onload=alert(1)>";
    let body = format!("<html><body>hello {}</body></html>", payload);
    assert!(has_dom_evidence(payload, & body));
}
#[test]
fn test_has_dom_evidence_html_struct_img_onerror() {
    let payload = "<img src=x onerror=prompt(1)>";
    let body = format!("<html><body>{}</body></html>", payload);
    assert!(has_dom_evidence(payload, & body));
}
#[test]
fn test_has_dom_evidence_html_struct_script_body() {
    let payload = "<script>alert(1)</script>";
    let body = format!("<html><body>{}</body></html>", payload);
    assert!(has_dom_evidence(payload, & body));
}
#[test]
fn test_has_dom_evidence_html_struct_ignores_pre_existing_handler() {
    let payload = "harmless";
    let body = "<html><body onload=\"alert(1)\">harmless</body></html>";
    assert!(! has_dom_evidence(payload, body));
}
#[test]
fn test_has_dom_evidence_html_struct_requires_sink_call() {
    let payload = "<div onmouseover=foo()>";
    let body = format!("<html><body>{}</body></html>", payload);
    assert!(! has_dom_evidence(payload, & body));
}
#[test]
fn test_has_dom_evidence_html_struct_ignores_text_only_reflection() {
    let payload = "<svg/onload=alert(1)>";
    let body = "<html><body>hello &lt;svg/onload=alert(1)&gt;</body></html>";
    assert!(! has_dom_evidence(payload, body));
}
#[test]
fn test_classify_dom_evidence_returns_marker() {
    let class_marker = crate::scanning::markers::class_marker();
    let payload = format!("<img class=\"{}\">", class_marker);
    let body = format!("<html><body><img class=\"{}\"></body></html>", class_marker);
    assert_eq!(classify_dom_evidence(& payload, & body), Some(DomEvidenceKind::Marker));
}
#[test]
fn test_classify_dom_evidence_returns_html_structural() {
    let payload = "<svg/onload=alert(1)>";
    let body = format!("<html><body>{}</body></html>", payload);
    assert_eq!(
        classify_dom_evidence(payload, & body), Some(DomEvidenceKind::HtmlStructural)
    );
}
#[test]
fn test_classify_dom_evidence_returns_js_context() {
    let payload = "\"-alert(1)-\"";
    let body = format!(
        "<html><body><script>var c2 = \"{}\";</script></body></html>", payload
    );
    assert_eq!(classify_dom_evidence(payload, & body), Some(DomEvidenceKind::JsContext));
}
#[test]
fn test_classify_dom_evidence_returns_inline_handler_breakout() {
    let payload = "'-alert(1)-'";
    let body = "<img onload=\"startTimer('&#39;-alert(1)-&#39;');\">".to_string();
    assert_eq!(
        classify_dom_evidence(payload, & body),
        Some(DomEvidenceKind::InlineHandlerBreakout)
    );
}
#[test]
fn test_inline_handler_breakout_ignores_short_payload_substring_match() {
    let payload = "');";
    let body = "<button onclick=\"alert('hi');\">Click</button>".to_string();
    assert_eq!(classify_dom_evidence(payload, & body), None);
}
#[test]
fn test_inline_handler_breakout_ignores_unrelated_alert_in_handler() {
    let payload = "'-alert(1)-'";
    let body = "<button onclick=\"alert('hi')\">Click</button>".to_string();
    assert_eq!(classify_dom_evidence(payload, & body), None);
}
#[test]
fn test_classify_dom_evidence_returns_executable_url() {
    let payload = "javascript:alert(1)";
    let body = format!("<html><body><a href=\"{}\">x</a></body></html>", payload);
    assert_eq!(
        classify_dom_evidence(payload, & body), Some(DomEvidenceKind::ExecutableUrl)
    );
}
#[test]
fn test_classify_dom_evidence_realworld_marker_in_comment_and_body() {
    let class_marker = crate::scanning::markers::class_marker();
    let payload = format!("<svg/onload=alert(1) class={}>", class_marker);
    let body = format!(
        "<!-- search: svg/onload=alert(1) class={} --><h2>Results for: {}</h2>",
        class_marker, payload
    );
    assert!(
        has_dom_evidence(& payload, & body),
        "marker carried on a <svg> inside <h2> must be detected as DOM evidence; \
         current behavior on /realworld/level1 was 'R only'"
    );
}
#[test]
fn test_classify_dom_evidence_comment_breakout() {
    let payload = "--><svg/onload=alert(1)><!--";
    let body = format!("<!-- search: {} --><h2>Results for: {}</h2>", payload, payload);
    assert_eq!(
        classify_dom_evidence(payload, & body), Some(DomEvidenceKind::HtmlStructural),
        "comment-breakout payload that introduces <svg onload=alert(1)> \
         must classify as structural HTML evidence"
    );
}
#[test]
fn test_classify_dom_evidence_returns_none_for_inert() {
    let payload = "harmless";
    let body = "<html><body>harmless</body></html>";
    assert_eq!(classify_dom_evidence(payload, body), None);
}
#[test]
fn test_has_dom_evidence_html_struct_skipped_for_json_body() {
    let payload = "<script>alert(1)</script>";
    let body = "{\"echo\":\"<script>alert(1)</script>\"}";
    assert!(
        ! has_dom_evidence(payload, body),
        "JSON-shaped body should not yield structural HTML evidence"
    );
}
#[tokio::test]
async fn test_check_dom_verification_accepts_executable_url_attribute_protocol() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_check_dom_verification_accepts_decoded_payload_variant_with_marker() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_check_dom_verification_rejects_javascript_url_in_img_src() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_check_dom_verification_skips_body_on_redirect_response() {
    panic!("STUB: not implemented");
}
#[test]
fn test_is_executable_url_attribute_pin_whitelist() {
    for (tag, attr) in [
        ("a", "href"),
        ("area", "href"),
        ("base", "href"),
        ("link", "href"),
        ("iframe", "src"),
        ("embed", "src"),
        ("frame", "src"),
        ("iframe", "srcdoc"),
        ("object", "data"),
        ("form", "action"),
        ("input", "formaction"),
        ("button", "formaction"),
        ("a", "xlink:href"),
        ("use", "xlink:href"),
        ("A", "HREF"),
        ("IFRAME", "Src"),
    ] {
        assert!(
            is_executable_url_attribute(tag, attr),
            "{tag}@{attr} must be a verified-V exec URL context"
        );
    }
    for (tag, attr) in [
        ("img", "src"),
        ("audio", "src"),
        ("video", "src"),
        ("source", "src"),
        ("script", "src"),
        ("track", "src"),
        ("img", "alt"),
        ("a", "target"),
        ("div", "data-href"),
        ("link", "rel"),
        ("meta", "content"),
        ("iframe", "name"),
    ] {
        assert!(
            ! is_executable_url_attribute(tag, attr),
            "{tag}@{attr} must NOT be treated as exec URL context"
        );
    }
}
