use super::*;
use crate::parameter_analysis::{Location, Param};
use crate::target_parser::Target;
use crate::target_parser::parse_target;
use axum::{
    Router, extract::{Query, State},
    http::StatusCode, response::{Html, IntoResponse},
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
fn html_named_encode_all(input: &str) -> String {
    panic!("STUB: not implemented");
}
async fn raw_handler(Query(params): Query<HashMap<String, String>>) -> Html<String> {
    panic!("STUB: not implemented");
}
async fn html_entity_handler(
    Query(params): Query<HashMap<String, String>>,
) -> Html<String> {
    panic!("STUB: not implemented");
}
/// Mirrors brutelogic c1: reflects the param into a JS string literal
/// after HTML-encoding `'` and `<`. Browser does not decode entities
/// inside `<script>` so the reflection is inert.
async fn js_string_apos_handler(
    Query(params): Query<HashMap<String, String>>,
) -> Html<String> {
    panic!("STUB: not implemented");
}
async fn url_encoded_handler(
    Query(params): Query<HashMap<String, String>>,
) -> Html<String> {
    panic!("STUB: not implemented");
}
async fn form_urlencoded_handler(
    Query(params): Query<HashMap<String, String>>,
) -> Html<String> {
    panic!("STUB: not implemented");
}
async fn none_handler() -> Html<&'static str> {
    panic!("STUB: not implemented");
}
async fn json_handler(
    Query(params): Query<HashMap<String, String>>,
) -> impl IntoResponse {
    panic!("STUB: not implemented");
    #[allow(unreachable_code)] loop {}
}
async fn sxss_handler(State(state): State<TestState>) -> Html<String> {
    panic!("STUB: not implemented");
}
/// Returns 302 with Location containing the decoded `q` param. Simulates a
/// server that parses the query string and rebuilds the redirect URL.
async fn redirect_decoded_handler(
    Query(params): Query<HashMap<String, String>>,
) -> impl IntoResponse {
    panic!("STUB: not implemented");
    #[allow(unreachable_code)] loop {}
}
async fn start_mock_server(stored_payload: &str) -> SocketAddr {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_check_reflection_early_return_when_skip() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_check_reflection_with_response_early_return_when_skip() {
    panic!("STUB: not implemented");
}
#[test]
fn test_decode_html_entities_basic() {
    let s = "&#x3c;script&#x3e;alert(1)&#x3c;/script&#x3e;";
    let d = decode_html_entities(s);
    assert!(d.contains("<script>"));
    assert!(d.contains("</script>"));
}
#[test]
fn test_decode_html_entities_uppercase_hex_x() {
    let s = "&#X3C;img src=x onerror=alert(1)&#X3E;";
    let d = decode_html_entities(s);
    assert!(d.contains("<img src=x onerror=alert(1)>"));
}
#[test]
fn test_decode_html_entities_named_common() {
    let s = "&lt;svg onload=alert(1)&gt; &amp; &quot; &apos;";
    let d = decode_html_entities(s);
    assert!(d.contains("<svg onload=alert(1)>"));
    assert!(d.contains("&"));
    assert!(d.contains("\""));
    assert!(d.contains("'"));
}
#[test]
fn test_decode_html_entities_decimal_and_hex_mix() {
    let s = "&#60;img src=x&#62; and &#x3C;svg&#x3E;";
    let d = decode_html_entities(s);
    assert_eq!(d, "<img src=x> and <svg>");
}
#[test]
fn test_decode_html_entities_named_case_insensitive() {
    let s = "&LT;script&GT;1&LT;/script&GT; &QuOt;ok&QuOt;";
    let d = decode_html_entities(s);
    assert!(d.contains("<script>1</script>"));
    assert!(d.contains("\"ok\""));
}
#[test]
fn test_decode_html_entities_ignores_invalid_numeric_sequences() {
    let s = "&#xZZ; &#;";
    let d = decode_html_entities(s);
    assert_eq!(d, s);
}
#[test]
fn test_decode_html_entities_zero_padded_hex() {
    let s = "&#x0000003c;script&#x0000003e;alert(1)&#x0000003c;/script&#x0000003e;";
    let d = decode_html_entities(s);
    assert_eq!(d, "<script>alert(1)</script>");
}
#[test]
fn test_decode_html_entities_eight_digit_hex_boundary() {
    assert_eq!(decode_html_entities("&#x0000003e;"), ">");
    let nine = "&#x000000003e;";
    assert_eq!(decode_html_entities(nine), nine);
}
#[test]
fn test_classify_reflection_prefers_raw_match() {
    let payload = "<script>alert(1)</script>";
    let resp = format!("raw:{} encoded:{}", payload, urlencoding::encode(payload));
    assert_eq!(classify_reflection(& resp, payload), Some(ReflectionKind::Raw));
}
#[test]
fn test_is_payload_reflected_html_encoded_in_unsafe_context() {
    let payload = "<script>alert(1)</script>";
    let resp = "<script>var x = '&#x3c;script&#x3e;alert(1)&#x3c;/script&#x3e;';</script>";
    assert_eq!(
        classify_reflection(resp, payload), Some(ReflectionKind::HtmlEntityDecoded)
    );
}
#[test]
fn test_is_payload_reflected_html_encoded_in_safe_context_demoted() {
    let payload = "<script>alert(1)</script>";
    let resp = "<div>prefix &#x3c;script&#x3e;alert(1)&#x3c;/script&#x3e; suffix</div>";
    assert_eq!(classify_reflection(resp, payload), None);
}
#[test]
fn test_is_payload_reflected_html_encoded_in_attribute_value_demoted() {
    let payload = "\">'><IMG src=x onerror=alert(1)>\"";
    let resp = concat!(
        "<meta property=\"og:url\" ",
        "content=\"https://example.com/?s=&quot;&gt;&#39;&gt;&lt;IMG src=x onerror=alert(1)&gt;&quot;\">"
    );
    assert_eq!(classify_reflection(resp, payload), None);
}
#[test]
fn test_classify_reflection_demotes_entity_encoded_payload_in_html_body() {
    let payload = "&#x003c;br&#x003e;";
    let resp = "<div>Hello &#x003c;br&#x003e; world</div>";
    assert_eq!(classify_reflection(resp, payload), None);
}
#[test]
fn test_classify_reflection_demotes_entity_encoded_named_payload_in_html_body() {
    let payload = "&lt;img src=x onerror=alert(1)&gt;";
    let resp = format!("<p>echo: {} done</p>", payload);
    assert_eq!(classify_reflection(& resp, payload), None);
}
#[test]
fn test_classify_reflection_keeps_entity_encoded_payload_in_event_handler() {
    let payload = "&#x27;-alert(1)-&#x27;";
    let resp = "<button onclick=\"x=&#x27;-alert(1)-&#x27;\">x</button>";
    assert_eq!(classify_reflection(resp, payload), Some(ReflectionKind::Raw));
}
#[test]
fn test_classify_reflection_demotes_url_encoded_payload_in_html_body() {
    let payload = "%3Cscript%3Ealert(1)%3C%2Fscript%3E";
    let resp = format!("<div>echo {} done</div>", payload);
    assert_eq!(classify_reflection(& resp, payload), None);
}
#[test]
fn test_classify_reflection_demotes_double_url_encoded_payload_in_html_body() {
    let payload = "%253Cscript%253Ealert(1)%253C%252Fscript%253E";
    let resp = format!("<p>{}</p>", payload);
    assert_eq!(classify_reflection(& resp, payload), None);
}
#[test]
fn test_classify_reflection_demotes_url_encoded_payload_in_event_handler() {
    let payload = "%3Cscript%3E";
    let resp = "<button onclick=\"x='%3Cscript%3E'\">x</button>";
    assert_eq!(classify_reflection(resp, payload), None);
}
#[test]
fn test_classify_reflection_demotes_url_encoded_payload_in_script_block() {
    let payload = "%3Cscript%3E";
    let resp = "<script>var x = '%3Cscript%3E';</script>";
    assert_eq!(classify_reflection(resp, payload), None);
}
#[test]
fn test_classify_reflection_keeps_url_encoded_javascript_scheme_in_href() {
    let payload = "javascript%3Aalert%281%29";
    let resp = format!("<a href=\"{}\">click</a>", payload);
    assert_eq!(classify_reflection(& resp, payload), Some(ReflectionKind::Raw));
}
#[test]
fn test_classify_reflection_keeps_url_encoded_data_html_in_href() {
    let payload = "data%3Atext%2Fhtml%2C%3Cscript%3Ealert(1)%3C%2Fscript%3E";
    let resp = format!("<iframe src=\"{}\"></iframe>", payload);
    assert_eq!(classify_reflection(& resp, payload), Some(ReflectionKind::Raw));
}
#[test]
fn test_classify_reflection_demotes_url_encoded_javascript_scheme_outside_url_attr() {
    let payload = "javascript%3Aalert%281%29";
    let resp = format!("<div>visit {} please</div>", payload);
    assert_eq!(classify_reflection(& resp, payload), None);
}
#[test]
fn test_classify_reflection_demotes_url_encoded_javascript_scheme_in_non_url_attr() {
    let payload = "javascript%3Aalert%281%29";
    let resp = format!("<span title=\"{}\">x</span>", payload);
    assert_eq!(classify_reflection(& resp, payload), None);
}
#[test]
fn test_classify_reflection_demotes_fullwidth_payload_in_html_body() {
    let payload = "\u{ff1c}br\u{ff1e}";
    let resp = format!("<div>echo {} done</div>", payload);
    assert_eq!(classify_reflection(& resp, payload), None);
}
#[test]
fn test_classify_reflection_demotes_fullwidth_payload_in_event_handler() {
    let payload = "\u{ff1c}script\u{ff1e}alert(1)\u{ff1c}/script\u{ff1e}";
    let resp = format!("<button onclick=\"x='{}'\">x</button>", payload);
    assert_eq!(classify_reflection(& resp, payload), None);
}
#[test]
fn test_classify_reflection_demotes_fullwidth_payload_in_script_block() {
    let payload = "\u{ff1c}svg onload=alert(1)\u{ff1e}";
    let resp = format!("<script>var x = '{}';</script>", payload);
    assert_eq!(classify_reflection(& resp, payload), None);
}
#[test]
fn test_classify_reflection_demotes_fullwidth_payload_in_href() {
    let payload = "javascript\u{ff1a}alert(1)";
    let resp = format!("<a href=\"{}\">x</a>", payload);
    assert_eq!(classify_reflection(& resp, payload), None);
}
#[test]
fn test_classify_reflection_keeps_mixed_fullwidth_and_raw_specials() {
    let payload = "\u{ff1c}br\u{ff1e}<script>alert(1)</script>";
    let resp = format!("<div>{}</div>", payload);
    assert_eq!(classify_reflection(& resp, payload), Some(ReflectionKind::Raw));
}
#[test]
fn test_payload_is_fully_fullwidth_encoded_detection() {
    assert!(payload_is_fully_fullwidth_encoded("\u{ff1c}br\u{ff1e}"));
    assert!(
        payload_is_fully_fullwidth_encoded("\u{ff1c}script\u{ff1e}alert(1)\u{ff1c}/script\u{ff1e}")
    );
    assert!(payload_is_fully_fullwidth_encoded("javascript\u{ff1a}alert(1)"));
    assert!(! payload_is_fully_fullwidth_encoded("<br>"));
    assert!(! payload_is_fully_fullwidth_encoded("plain text"));
    assert!(! payload_is_fully_fullwidth_encoded("\u{4e2d}"));
}
#[test]
fn test_payload_is_fully_url_encoded_detection() {
    assert!(payload_is_fully_url_encoded("%3Cscript%3E"));
    assert!(payload_is_fully_url_encoded("javascript%3Aalert%281%29"));
    assert!(payload_is_fully_url_encoded("%253Cscript%253E"));
    assert!(! payload_is_fully_url_encoded("<script>%3C"));
    assert!(! payload_is_fully_url_encoded("plain text"));
}
#[test]
fn test_classify_reflection_keeps_mixed_payload_with_raw_specials() {
    let payload = "&#x003c;br&#x003e;<script>alert(1)</script>";
    let resp = format!("<div>{}</div>", payload);
    assert_eq!(classify_reflection(& resp, payload), Some(ReflectionKind::Raw));
}
#[test]
fn test_classify_reflection_demotes_zero_padded_entity_payload_in_html_body() {
    let payload = "&#x0000003c;br&#x0000003e;";
    let resp = "<div>echo &#x0000003c;br&#x0000003e; done</div>";
    assert_eq!(classify_reflection(resp, payload), None);
}
#[test]
fn test_classify_reflection_keeps_zero_padded_entity_payload_in_event_handler() {
    let payload = "&#x00000027;-alert(1)-&#x00000027;";
    let resp = "<button onclick=\"x=&#x00000027;-alert(1)-&#x00000027;\">x</button>";
    assert_eq!(classify_reflection(resp, payload), Some(ReflectionKind::Raw));
}
#[test]
fn test_payload_is_fully_entity_encoded_detection() {
    assert!(payload_is_fully_entity_encoded("&#x003c;br&#x003e;"));
    assert!(payload_is_fully_entity_encoded("&lt;script&gt;alert(1)&lt;/script&gt;"));
    assert!(! payload_is_fully_entity_encoded("<br>"));
    assert!(! payload_is_fully_entity_encoded("plain text"));
    assert!(! payload_is_fully_entity_encoded("&#x41;"));
}
#[test]
fn test_is_payload_reflected_html_encoded_in_event_handler_kept() {
    let payload = "alert(1)";
    let resp = "<button onclick=\"&#x61;lert&#40;1&#41;\">x</button>";
    assert_eq!(
        classify_reflection(resp, payload), Some(ReflectionKind::HtmlEntityDecoded)
    );
}
#[test]
fn test_is_payload_reflected_url_encoded() {
    let payload = "<img src=x onerror=alert(1)>";
    let encoded = urlencoding::encode(payload).to_string();
    let resp = format!("ok {} end", encoded);
    assert_eq!(classify_reflection(& resp, payload), Some(ReflectionKind::UrlDecoded));
}
#[test]
fn test_is_payload_reflected_form_urlencoded_plus_spaces() {
    let payload = "<img src=x onerror=alert(1) class=dalfox>";
    let resp = "<img+src=x+onerror=alert(1)+class=dalfox>";
    assert_eq!(classify_reflection(resp, payload), Some(ReflectionKind::UrlDecoded));
}
#[test]
fn test_is_payload_reflected_percent_encoded_with_plus_spaces() {
    let payload = "<img src=x onerror=alert(1) class=dalfox>";
    let resp = "%3Cimg+src%3Dx+onerror%3Dalert%281%29+class%3Ddalfox%3E";
    assert_eq!(classify_reflection(resp, payload), Some(ReflectionKind::UrlDecoded));
}
#[test]
fn test_is_payload_reflected_quadruple_encoded_payload_variant() {
    let payload = crate::encoding::quadruple_url_encode(
        "<img src=x onerror=alert(1) class=dalfox>",
    );
    let resp = "<img+src=x+onerror=alert(1)+class=dalfox>";
    assert_eq!(classify_reflection(resp, & payload), Some(ReflectionKind::UrlDecoded));
}
#[test]
fn test_is_payload_reflected_double_layer_percent_entity_then_url() {
    let payload = "<script>alert(1)</script>";
    let url_once = urlencoding::encode(payload).to_string();
    let resp = url_once.replace("%", "&#37;");
    assert_eq!(
        classify_reflection(& resp, payload), Some(ReflectionKind::HtmlThenUrlDecoded)
    );
}
#[test]
fn test_is_payload_reflected_negative() {
    let payload = "<svg/onload=alert(1)>";
    let resp = "benign content without the thing";
    assert_eq!(classify_reflection(resp, payload), None);
}
#[test]
fn test_is_payload_reflected_html_named_uppercase() {
    let payload = "<svg onload=alert(1)>";
    let resp = "<style>body::before{content:'&LT;svg onload=alert(1)&GT;'}</style>";
    assert_eq!(
        classify_reflection(resp, payload), Some(ReflectionKind::HtmlEntityDecoded)
    );
}
#[tokio::test]
async fn test_check_reflection_detects_raw_response() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_check_reflection_demotes_html_entity_response_in_safe_context() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_check_reflection_suppresses_inert_js_string_apos_reflection() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_check_reflection_detects_url_encoded_response() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_check_reflection_detects_form_urlencoded_response_runtime() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_check_reflection_returns_false_when_not_reflected() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_check_reflection_with_response_demotes_safe_html_entity_reflection() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_check_reflection_with_response_not_reflected() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_check_reflection_sxss_uses_secondary_url() {
    panic!("STUB: not implemented");
}
/// Regression: in SXSS mode the retrieval loop used to return the first
/// non-empty body without verifying the payload was in it. When the highest-
/// priority candidate (form_origin_url) returns an unrelated page (login
/// redirect, empty list, etc.) the loop exited before trying form_action_url
/// or target.url — even when those URLs contained the stored payload. Each
/// candidate body must now be classified before we give up.
#[tokio::test]
async fn test_check_reflection_sxss_skips_junk_url_and_finds_later_candidate() {
    panic!("STUB: not implemented");
}
/// Inline-stored sink: the write-response body itself renders the stored
/// value (think POST /comments returning the rendered /comments page).
/// None of the retrieval URLs surface the payload, but the inject response
/// does — the SXSS path must catch this via the inject-body fallback.
#[tokio::test]
async fn test_check_reflection_sxss_falls_back_to_inject_response_body() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_check_reflection_sxss_without_url_returns_false() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_check_reflection_catches_decoded_payload_in_redirect_location() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_check_reflection_with_response_handles_json_raw_reflection() {
    panic!("STUB: not implemented");
}
#[test]
fn test_safe_context_textarea() {
    let payload = "<script>alert(1)</script>";
    let html = format!("<html><textarea>{}</textarea></html>", payload);
    assert!(is_in_safe_context(& html, payload));
}
#[test]
fn test_safe_context_noscript() {
    let payload = "<img src=x onerror=alert(1)>";
    let html = format!("<html><noscript>{}</noscript></html>", payload);
    assert!(is_in_safe_context(& html, payload));
}
#[test]
fn test_safe_context_title() {
    let payload = "<script>alert(1)</script>";
    let html = format!("<html><head><title>{}</title></head></html>", payload);
    assert!(is_in_safe_context(& html, payload));
}
#[test]
fn test_safe_context_style() {
    let payload = "expression(alert(1))";
    let html = format!("<html><style>{}</style></html>", payload);
    assert!(! is_in_safe_context(& html, payload), "style should NOT be a safe context");
}
#[test]
fn test_safe_context_mixed_safe_and_unsafe() {
    let payload = "<script>alert(1)</script>";
    let html = format!(
        "<html><textarea>{}</textarea><div>{}</div></html>", payload, payload
    );
    assert!(
        ! is_in_safe_context(& html, payload),
        "mixed context should NOT be considered safe"
    );
}
#[test]
fn test_safe_context_outside_safe_tag() {
    let payload = "<script>alert(1)</script>";
    let html = format!("<html><div>{}</div></html>", payload);
    assert!(! is_in_safe_context(& html, payload));
}
#[test]
fn test_safe_context_no_payload() {
    assert!(is_in_safe_context("<html><body>nothing</body></html>", "PAYLOAD"));
}
#[test]
fn test_safe_context_title_breakout() {
    let payload = "</title><IMG src=x onerror=alert(1) ClAss=dlxtest>";
    let html = format!(
        "<html><head><title>{}</title></head><body></body></html>", payload
    );
    assert!(
        ! is_in_safe_context(& html, payload),
        "title breakout payload should NOT be considered safe"
    );
}
#[test]
fn test_safe_context_textarea_breakout() {
    let payload = "</textarea><IMG src=x onerror=alert(1) ClAss=dlxtest>";
    let html = format!("<html><body><textarea>{}</textarea></body></html>", payload);
    assert!(
        ! is_in_safe_context(& html, payload),
        "textarea breakout payload should NOT be considered safe"
    );
}
#[test]
fn test_safe_context_fullwidth_payload_no_panic() {
    let payload = "＜ｓｖｇ／ｏｎｌｏａｄ＝ａｌｅｒｔ（１）＞";
    let html = format!("<html><body><textarea>{}</textarea></body></html>", payload);
    assert!(is_in_safe_context(& html, payload));
}
#[test]
fn test_safe_context_fullwidth_payload_outside_textarea() {
    let payload = "＜ｓｖｇ／ｏｎｌｏａｄ＝ａｌｅｒｔ（１）＞";
    let html = format!("<html><body><div>{}</div></body></html>", payload);
    assert!(! is_in_safe_context(& html, payload));
}
#[test]
fn test_safe_context_fullwidth_payload_in_title() {
    let payload = "＜ｓｖｇ／ｏｎｌｏａｄ＝ａｌｅｒｔ（１）＞";
    let html = format!(
        "<html>\n  <head><title>{}</title>\n  </head>\n  <body></body>\n</html>", payload
    );
    assert!(is_in_safe_context(& html, payload));
}
#[test]
fn test_inert_in_scripts_entity_encoded_payload_in_js_string() {
    let payload = "&#x0027;-alert(1)-&#x0027;";
    let html = format!("<script>var c5 = '{}';</script>", payload);
    assert!(
        is_payload_inert_in_scripts(& html, payload),
        "entity-encoded payload reflected only inside a JS string should be inert"
    );
    assert!(
        is_in_safe_context_decoded(& html, payload),
        "should classify as safe so the reflection is not reported"
    );
}
#[test]
fn test_inert_in_scripts_does_not_suppress_real_js_breakout() {
    let payload = "\"-alert(1)-\"";
    let html = format!("<script>var c2 = \"{}\";</script>", payload);
    assert!(
        ! is_payload_inert_in_scripts(& html, payload),
        "exploitable JS-context payload must not be classified inert"
    );
}
#[test]
fn test_inert_in_scripts_requires_all_occurrences_inside_script() {
    let payload = "&#x0027;ZZZ&#x0027;";
    let html = format!("<div>{}</div><script>var x = '{}';</script>", payload, payload);
    assert!(
        ! is_payload_inert_in_scripts(& html, payload),
        "if the payload is also reflected outside a script block it is not inert"
    );
}
#[test]
fn test_inert_in_scripts_no_script_block_in_response() {
    let payload = "&#x0027;ZZZ&#x0027;";
    let html = format!("<div>{}</div>", payload);
    assert!(
        ! is_payload_inert_in_scripts(& html, payload),
        "without any script block this heuristic should not apply"
    );
}
#[test]
fn test_inert_in_scripts_handles_entity_encoded_html_payload_in_js_string() {
    let payload = "<img src=x onerror=alert(1) class=dlxtest>";
    let html = "<script>var c6 = \"&lt;img src=x onerror=alert(1) class=dlxtest>\";</script>";
    assert!(
        is_payload_inert_in_scripts(html, payload),
        "entity-encoded HTML payload reflected only inside JS string should be inert"
    );
}
#[test]
fn test_inert_in_scripts_handles_apos_encoded_quote_in_js_string() {
    let payload = "'-alert(1)-'";
    let html = "<script>var c1 = '&apos;-alert(1)-&apos;';</script>";
    assert!(
        is_payload_inert_in_scripts(html, payload),
        "apos-encoded JS-context payload reflected inside JS string should be inert"
    );
    assert!(
        is_in_safe_context_decoded(html, payload),
        "should classify safe so the R finding is suppressed"
    );
}
#[test]
fn test_inert_in_scripts_handles_url_encoded_payload_variant() {
    let payload = "%27-alert%281%29-%27";
    let html = "<script>var c1 = '&apos;-alert(1)-&apos;';</script>";
    assert!(! html.contains(payload), "URL-encoded form should not appear");
    assert!(
        is_payload_inert_in_scripts(html, payload),
        "URL-encoded JS-context payload reflected as decoded text inside JS string should be inert"
    );
}
#[test]
fn test_inert_in_scripts_url_encoded_does_not_suppress_real_breakout() {
    let payload = "%22-alert%281%29-%22";
    let html = "<script>var c2 = \"\"-alert(1)-\"\";</script>";
    assert!(
        ! is_payload_inert_in_scripts(html, payload),
        "exploitable breakout via URL-decoded form must keep its finding"
    );
}
#[test]
fn test_inert_in_scripts_full_brutelogic_response() {
    let payload = "'-alert(1)-'";
    let html = r#"<!DOCTYPE html>
<head>
<!-- XSS in 11 URL parameters (a, b1, b2, b3, b4, b5, b6, c1, c2, c3, c4, c5 and c6) + URL itself -->
<title>XSS Test Page</title>
</head>
<body>
<form>
<input type="text" name="b1" value="">
<input type="text" name="b2" value=''>
</form>
<script>
	var c1 = '&apos;-alert(1)-&apos;';
	var c2 = "1";
	var c3 = '1';
	var c4 = "1";
	var c5 = '1';
	var c6 = "1";
</script>
</body>"#;
    assert!(! html.contains(payload), "payload should not appear raw");
    assert!(
        is_payload_inert_in_scripts(html, payload),
        "full-page response should still classify the apos-encoded reflection as inert"
    );
}
#[test]
fn test_suppress_path_reflection_on_404() {
    assert!(should_suppress_path_reflection(& Location::Path, 404));
    assert!(should_suppress_path_reflection(& Location::Path, 500));
    assert!(should_suppress_path_reflection(& Location::Path, 301));
}
#[test]
fn test_keep_path_reflection_on_2xx() {
    assert!(! should_suppress_path_reflection(& Location::Path, 200));
    assert!(! should_suppress_path_reflection(& Location::Path, 204));
}
#[test]
fn test_non_path_locations_are_unaffected() {
    assert!(! should_suppress_path_reflection(& Location::Query, 404));
    assert!(! should_suppress_path_reflection(& Location::Header, 500));
    assert!(! should_suppress_path_reflection(& Location::Body, 404));
}
#[test]
fn test_url_attr_only_classifier_recognizes_anchor_href() {
    let html = "<html><a href=\"/users/MARKER/posts\">profile</a></html>";
    assert!(marker_reflects_in_url_attr_only(html, "MARKER"));
}
#[test]
fn test_url_attr_only_classifier_recognizes_canonical_link() {
    let html = "<head><link rel=\"canonical\" href=\"/p/MARKER\"></head>";
    assert!(marker_reflects_in_url_attr_only(html, "MARKER"));
}
#[test]
fn test_url_attr_only_classifier_rejects_text_content() {
    let html = "<html><body><tr><td>/no/MARKER/route</td></tr></body></html>";
    assert!(
        ! marker_reflects_in_url_attr_only(html, "MARKER"),
        "text-content reflection must NOT be classified as url-echo"
    );
}
#[test]
fn test_url_attr_only_classifier_rejects_non_url_attr() {
    let html = "<input type=\"text\" value=\"MARKER\">";
    assert!(
        ! marker_reflects_in_url_attr_only(html, "MARKER"),
        "non-URL attribute reflection must NOT be classified as url-echo"
    );
}
#[test]
fn test_url_attr_only_classifier_mixed_occurrences_keep_finding() {
    let html = "<a href=\"/x/MARKER\">hi</a><td>/x/MARKER</td>";
    assert!(! marker_reflects_in_url_attr_only(html, "MARKER"));
}
#[test]
fn test_url_attr_only_classifier_handles_single_quoted_attr() {
    let html = "<a href='/foo/MARKER'>x</a>";
    assert!(marker_reflects_in_url_attr_only(html, "MARKER"));
}
#[test]
fn test_url_attr_only_classifier_handles_unquoted_attr() {
    let html = "<a href=/foo/MARKER>x</a>";
    assert!(marker_reflects_in_url_attr_only(html, "MARKER"));
}
#[test]
fn test_url_attr_only_returns_false_when_no_match() {
    let html = "<html>no marker here</html>";
    assert!(! marker_reflects_in_url_attr_only(html, "MARKER"));
}
#[test]
fn test_should_suppress_with_body_keeps_exploitable_404() {
    let body = "<html><body><tr><td>/no/PAY/route</td></tr></body></html>";
    assert!(
        ! should_suppress_path_reflection_with_body(& Location::Path, 404, body, "PAY",)
    );
}
#[test]
fn test_should_suppress_with_body_drops_url_echo_404() {
    let body = "<html><body><p>Not found. Did you mean <a href=\"/old/PAY\">this</a>?</p></body></html>";
    assert!(
        should_suppress_path_reflection_with_body(& Location::Path, 404, body, "PAY",)
    );
}
#[test]
fn test_should_suppress_with_body_2xx_never_suppresses() {
    let body = "<a href=\"/foo/PAY\">link</a>";
    assert!(
        ! should_suppress_path_reflection_with_body(& Location::Path, 200, body, "PAY",)
    );
}
#[test]
fn test_should_suppress_with_body_non_path_never_suppresses() {
    let body = "<a href=\"/foo/PAY\">link</a>";
    assert!(
        ! should_suppress_path_reflection_with_body(& Location::Query, 404, body, "PAY",)
    );
}
#[test]
fn test_should_suppress_with_body_drops_percent_encoded_only_echo() {
    let body = "<html><body><tr><th>URI:</th><td>/foo/%3Csvg/onload=alert(1)%3E/bar</td></tr></body></html>";
    let raw_payload = "<svg/onload=alert(1)>";
    assert!(
        ! body.contains(raw_payload),
        "test fixture must contain only the percent-encoded form"
    );
    assert!(
        should_suppress_path_reflection_with_body(& Location::Path, 404, body,
        raw_payload,)
    );
}
#[test]
fn test_should_suppress_with_body_empty_body_falls_back_to_strict() {
    assert!(
        should_suppress_path_reflection_with_body(& Location::Path, 404, "", "PAY",)
    );
}
#[tokio::test]
async fn test_path_reflection_suppressed_on_non_html_content_type() {
    panic!("STUB: not implemented");
}
