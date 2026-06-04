use super::*;
use crate::parameter_analysis::{InjectionContext, Location, Param};
use crate::target_parser::parse_target;
/// ScanArgs preset for run_scanning integration tests below. Keeps
/// `skip_xss_scanning` toggleable per-test so the empty/short-circuit
/// tests can still opt out of real HTTP traffic while the
/// `realworld_level1_shape_v_upgrade` test exercises the full pipeline.
fn integration_scan_args(skip_xss: bool) -> crate::cmd::scan::ScanArgs {
    panic!("STUB: not implemented");
}
fn make_result(ft: FindingType) -> crate::scanning::result::Result {
    panic!("STUB: not implemented");
}
#[test]
fn test_inject_type_label_for_sxss() {
    assert_eq!(super::inject_type_label_for(false), "inHTML");
    assert_eq!(super::inject_type_label_for(true), "sxss-inHTML");
}
#[test]
fn test_is_template_shaped_payload_detects_double_braces() {
    assert!(
        super::is_template_shaped_payload("{{constructor.constructor('alert(1)')()}} <span class=x>")
    );
    assert!(
        super::is_template_shaped_payload("{{this.constructor.constructor('alert(1)')()}}")
    );
}
#[test]
fn test_is_template_shaped_payload_ignores_single_brace_or_html() {
    assert!(! super::is_template_shaped_payload("<svg/onload=alert(1)>"));
    assert!(! super::is_template_shaped_payload("{not-a-template}"));
    assert!(! super::is_template_shaped_payload("{{ unclosed"));
    assert!(! super::is_template_shaped_payload("unopened }}"));
}
#[test]
fn test_inject_type_for_payload_with_sink_prefers_framework_label_over_csti() {
    let s = super::inject_type_for_payload_with_sink(
        false,
        "{{constructor.constructor('alert(1)')()}}",
        Some("v-html"),
    );
    assert_eq!(s, "inHTML-VHtml");
}
#[test]
fn test_inject_type_for_payload_with_sink_maps_known_directives() {
    assert_eq!(
        super::inject_type_for_payload_with_sink(false, "<svg/onload=alert(1)>",
        Some("v-html")), "inHTML-VHtml"
    );
    assert_eq!(
        super::inject_type_for_payload_with_sink(false, "<svg/onload=alert(1)>",
        Some("data-bind")), "inHTML-DataBind"
    );
    assert_eq!(
        super::inject_type_for_payload_with_sink(false, "<svg/onload=alert(1)>",
        Some("ng-bind-html")), "inHTML-NgBindHtml"
    );
    assert_eq!(
        super::inject_type_for_payload_with_sink(true, "<svg/onload=alert(1)>",
        Some("v-html")), "sxss-inHTML-VHtml"
    );
    assert_eq!(
        super::inject_type_for_payload_with_sink(false, "<svg/onload=alert(1)>",
        Some("unknown-future-directive")), "inHTML-FrameworkSink"
    );
}
#[test]
fn test_inject_type_for_payload_adds_csti_suffix() {
    assert_eq!(
        super::inject_type_for_payload(false,
        "{{constructor.constructor('alert(1)')()}}"), "inHTML-CSTI"
    );
    assert_eq!(
        super::inject_type_for_payload(true,
        "{{constructor.constructor('alert(1)')()}}"), "sxss-inHTML-CSTI"
    );
    assert_eq!(super::inject_type_for_payload(false, "<svg/onload=alert(1)>"), "inHTML");
    assert_eq!(
        super::inject_type_for_payload(true, "<svg/onload=alert(1)>"), "sxss-inHTML"
    );
}
#[test]
fn test_count_matching_results_all() {
    let results = vec![
        make_result(FindingType::Verified), make_result(FindingType::Reflected),
        make_result(FindingType::AstDetected),
    ];
    assert_eq!(count_matching_results(& results, "ALL"), 3);
}
#[test]
fn test_count_matching_results_filtered() {
    let results = vec![
        make_result(FindingType::Verified), make_result(FindingType::Reflected),
        make_result(FindingType::Reflected), make_result(FindingType::AstDetected),
    ];
    assert_eq!(count_matching_results(& results, "V"), 1);
    assert_eq!(count_matching_results(& results, "R"), 2);
    assert_eq!(count_matching_results(& results, "A"), 1);
}
#[test]
fn test_count_matching_results_empty() {
    let results: Vec<crate::scanning::result::Result> = vec![];
    assert_eq!(count_matching_results(& results, "ALL"), 0);
    assert_eq!(count_matching_results(& results, "V"), 0);
}
fn make_typed_param_result(
    ft: FindingType,
    param: &str,
    inject: &str,
) -> crate::scanning::result::Result {
    panic!("STUB: not implemented");
}
fn make_typed_param_result_for(
    ft: FindingType,
    param: &str,
    inject: &str,
    data: &str,
) -> crate::scanning::result::Result {
    panic!("STUB: not implemented");
}
#[test]
fn test_collapse_drops_r_when_v_exists_for_same_param_and_inject_type() {
    let results = vec![
        make_typed_param_result(FindingType::Reflected, "q", "inHTML"),
        make_typed_param_result(FindingType::Verified, "q", "inHTML"),
        make_typed_param_result(FindingType::Reflected, "q", "inHTML"),
    ];
    let after = collapse_redundant_reflected(results, "https://example.com/?x=1");
    assert_eq!(after.len(), 1);
    assert_eq!(after[0].result_type, FindingType::Verified);
}
#[test]
fn test_collapse_keeps_r_when_no_v_for_that_param() {
    let results = vec![
        make_typed_param_result(FindingType::Reflected, "q", "inHTML"),
        make_typed_param_result(FindingType::Reflected, "q", "inHTML"),
    ];
    let after = collapse_redundant_reflected(results, "https://example.com/?x=1");
    assert_eq!(after.len(), 2, "no V to cover, keep R findings");
}
#[test]
fn test_collapse_keeps_r_for_different_param_or_inject_type() {
    let results = vec![
        make_typed_param_result(FindingType::Verified, "q", "inHTML"),
        make_typed_param_result(FindingType::Reflected, "q", "inHTML-HPP"),
        make_typed_param_result(FindingType::Reflected, "other", "inHTML"),
    ];
    let after = collapse_redundant_reflected(results, "https://example.com/?x=1");
    assert_eq!(after.len(), 3, "different inject_type or param must be kept");
}
#[test]
fn test_collapse_does_not_drop_r_from_other_targets() {
    let results = vec![
        make_typed_param_result_for(FindingType::Verified, "q", "inHTML",
        "http://a.example/?q=1",), make_typed_param_result_for(FindingType::Reflected,
        "q", "inHTML", "http://b.example/?q=1",),
    ];
    let after = collapse_redundant_reflected(results, "http://a.example/?q=1");
    assert_eq!(after.len(), 2);
    assert!(
        after.iter().any(| r | r.data.starts_with("http://b.example") && r.result_type ==
        FindingType::Reflected)
    );
}
#[test]
fn test_collapse_drops_r_within_path_injection_target() {
    let target = "http://a.example/path/level1/seed";
    let results = vec![
        make_typed_param_result_for(FindingType::Verified, "p", "inHTML",
        "http://a.example/path/level1/%3Cimg%3E",),
        make_typed_param_result_for(FindingType::Reflected, "p", "inHTML",
        "http://a.example/path/level1/%3Csvg%3E",),
    ];
    let after = collapse_redundant_reflected(results, target);
    assert_eq!(after.len(), 1);
    assert_eq!(after[0].result_type, FindingType::Verified);
}
#[test]
fn test_collapse_preserves_ast_findings() {
    let results = vec![
        make_typed_param_result(FindingType::Verified, "q", "inHTML"),
        make_typed_param_result(FindingType::AstDetected, "q", "inHTML"),
        make_typed_param_result(FindingType::Reflected, "q", "inHTML"),
    ];
    let after = collapse_redundant_reflected(results, "https://example.com/?x=1");
    assert_eq!(after.len(), 2);
    assert!(after.iter().any(| r | r.result_type == FindingType::AstDetected));
}
fn mock_add_reflection_param(target: &mut Target, name: &str, location: Location) {
    panic!("STUB: not implemented");
}
fn default_scan_args() -> crate::cmd::scan::ScanArgs {
    panic!("STUB: not implemented");
}
#[test]
fn test_get_dom_payloads_javascript_context_returns_breakout_payloads() {
    let param = Param {
        name: "q".to_string(),
        value: "seed".to_string(),
        location: Location::Query,
        injection_context: Some(InjectionContext::Javascript(None)),
        valid_specials: None,
        invalid_specials: None,
        pre_encoding: None,
        pre_encoding_pipeline: None,
        wire_name: None,
        form_action_url: None,
        form_origin_url: None,
        framework_sink: None,
        escaped_specials: None,
        js_breakout: None,
    };
    let args = default_scan_args();
    let payloads = get_dom_payloads(&param, &args).expect("dom payload generation");
    assert!(
        ! payloads.is_empty(), "JS context should now produce script breakout payloads"
    );
    assert!(
        payloads.iter().any(| p | p.contains("</script>")),
        "should contain script breakout"
    );
}
#[test]
fn test_get_dom_payloads_html_context_includes_encoded_variants() {
    let param = Param {
        name: "q".to_string(),
        value: "seed".to_string(),
        location: Location::Query,
        injection_context: Some(InjectionContext::Html(None)),
        valid_specials: None,
        invalid_specials: None,
        pre_encoding: None,
        pre_encoding_pipeline: None,
        wire_name: None,
        form_action_url: None,
        form_origin_url: None,
        framework_sink: None,
        escaped_specials: None,
        js_breakout: None,
    };
    let args = default_scan_args();
    let payloads = get_dom_payloads(&param, &args).expect("dom payload generation");
    assert!(! payloads.is_empty());
    assert!(payloads.iter().any(| p | p.contains("alert(1)")));
    assert!(payloads.iter().any(| p | p.contains("%3C")));
    assert!(payloads.iter().any(| p | p.contains("&#x")));
}
#[test]
fn test_get_dom_payloads_unknown_context_falls_back_even_with_only_custom() {
    let param = Param {
        name: "q".to_string(),
        value: "seed".to_string(),
        location: Location::Query,
        injection_context: None,
        valid_specials: None,
        invalid_specials: None,
        pre_encoding: None,
        pre_encoding_pipeline: None,
        wire_name: None,
        form_action_url: None,
        form_origin_url: None,
        framework_sink: None,
        escaped_specials: None,
        js_breakout: None,
    };
    let mut args = default_scan_args();
    args.only_custom_payload = true;
    args.custom_payload = None;
    args.encoders = vec!["none".to_string()];
    let payloads = get_dom_payloads(&param, &args)
        .expect("dom fallback payload generation");
    assert!(
        ! payloads.is_empty(), "fallback should include default HTML/attribute payloads"
    );
    assert!(payloads.iter().any(| p | p.contains("onerror=alert(1)")));
}
#[test]
fn test_get_fallback_reflection_payloads_include_encoder_outputs() {
    let args = default_scan_args();
    let payloads = get_fallback_reflection_payloads(&args)
        .expect("reflection fallback payloads");
    assert!(payloads.iter().any(| p | p.contains("onerror=")));
    assert!(payloads.iter().any(| p | p.contains("<IMG")));
    assert!(payloads.len() > 100, "should have many payloads with encoder variants");
}
#[test]
fn test_format_req_per_sec_renders_fixed_width_field() {
    let s = format_req_per_sec(120, 2.0);
    assert_eq!(s, "   60.0 req/s");
    let slow = format_req_per_sec(1, 10.0);
    assert_eq!(slow, "    0.1 req/s");
    let fast = format_req_per_sec(123_456, 1.0);
    assert_eq!(fast, "123456.0 req/s");
}
#[test]
fn test_format_req_per_sec_zero_elapsed_yields_zero_rate() {
    assert_eq!(format_req_per_sec(42, 0.0), "    0.0 req/s");
    assert_eq!(format_req_per_sec(0, 0.0), "    0.0 req/s");
    assert_eq!(format_req_per_sec(42, - 1.0), "    0.0 req/s");
}
#[test]
fn test_format_req_per_sec_zero_delta_is_zero_rate() {
    assert_eq!(format_req_per_sec(0, 5.0), "    0.0 req/s");
}
#[test]
fn test_prune_blocked_raw_angles_drops_lt_and_gt_when_blocked() {
    let payloads = vec![
        "<svg onload=alert(1)>".to_string(), "\" onfocus=alert(1) \"".to_string(),
        "%3Csvg%20onload%3Dalert(1)%3E".to_string(), "&lt;svg&gt;".to_string(),
        "\"><img src=x onerror=alert(1)>".to_string(),
    ];
    let pruned = prune_blocked_raw_angles(payloads, &['<', '>']);
    assert_eq!(pruned.len(), 3, "raw < / > payloads must be dropped");
    assert!(pruned.iter().all(| p | ! p.contains('<') && ! p.contains('>')));
}
#[test]
fn test_prune_blocked_raw_angles_no_op_without_block() {
    let payloads = vec![
        "<svg onload=alert(1)>".to_string(), "\" onfocus=alert(1) \"".to_string(),
    ];
    let original = payloads.clone();
    let pruned = prune_blocked_raw_angles(payloads, &[]);
    assert_eq!(pruned, original);
}
#[test]
fn test_prune_blocked_raw_angles_partial_block_keeps_other_angle() {
    let payloads = vec!["<a>".to_string(), "<a".to_string(), "a>".to_string()];
    let pruned = prune_blocked_raw_angles(payloads, &['>']);
    assert_eq!(pruned, vec!["<a".to_string()]);
}
#[test]
fn test_payload_is_angle_free_detects_encoded_forms() {
    assert!(payload_is_angle_free("\" onfocus=alert(1) \""));
    assert!(payload_is_angle_free("javascript:alert(1)"));
    assert!(! payload_is_angle_free("<svg>"));
    assert!(! payload_is_angle_free("%3Csvg%3E"));
    assert!(! payload_is_angle_free("%3csvg%3e"));
    assert!(! payload_is_angle_free("&lt;svg&gt;"));
    assert!(! payload_is_angle_free("&#60;svg&#62;"));
    assert!(! payload_is_angle_free("&#x3c;svg&#x3e;"));
    assert!(! payload_is_angle_free("%253Csvg%253E"));
}
#[test]
fn test_hoist_angle_free_payloads_orders_clean_first() {
    let payloads = vec![
        "%3Csvg%20onload%3Dalert(1)%3E".to_string(), "\" onfocus=alert(1) \""
        .to_string(), "&lt;img&gt;".to_string(), "javascript:alert(1)".to_string(),
    ];
    let hoisted = hoist_angle_free_payloads(payloads, &['<']);
    assert_eq!(hoisted[0], "\" onfocus=alert(1) \"");
    assert_eq!(hoisted[1], "javascript:alert(1)");
    assert!(hoisted[2].contains("%3C"));
    assert!(hoisted[3].contains("&lt;"));
}
#[test]
fn test_hoist_angle_free_payloads_no_op_without_block() {
    let payloads = vec!["<svg>".to_string(), "\" onfocus=alert(1) \"".to_string()];
    let original = payloads.clone();
    let hoisted = hoist_angle_free_payloads(payloads, &['"']);
    assert_eq!(hoisted, original, "non-angle invalids must not reorder");
}
#[test]
fn test_expand_waf_payloads_keeps_axes_orthogonal_no_cross_product() {
    use crate::waf::bypass::{BypassStrategy, MutationType};
    let base = vec!["<script>alert(1)</script>".to_string()];
    let strategy = BypassStrategy {
        extra_encoders: vec!["url".to_string()],
        mutations: vec![MutationType::CaseAlternation],
        extra_delay_hint_ms: 0,
    };
    let out = expand_waf_payloads(&base, &strategy, None);
    let mutated = crate::waf::bypass::apply_mutations(
            &base,
            &[MutationType::CaseAlternation],
            1,
        )
        .into_iter()
        .find(|p| p != &base[0])
        .expect("case-alternation should produce a variant");
    assert!(out.contains(& mutated), "raw mutation must be present");
    let enc = crate::encoding::url_encode(&base[0]);
    assert!(out.contains(& enc), "encoded original must be present");
    let cross = crate::encoding::url_encode(&mutated);
    assert!(
        ! out.contains(& cross), "encode(mutation) cross product must not be emitted"
    );
}
#[test]
fn test_expand_waf_payloads_ordering_originals_then_mutations_then_encoders() {
    use crate::waf::bypass::{BypassStrategy, MutationType};
    let base = vec!["<svg onload=alert(1)>".to_string()];
    let strategy = BypassStrategy {
        extra_encoders: vec!["url".to_string()],
        mutations: vec![MutationType::SlashSeparator],
        extra_delay_hint_ms: 0,
    };
    let out = expand_waf_payloads(&base, &strategy, None);
    assert_eq!(out[0], base[0], "original must come first");
    let slash = "<svg/onload=alert(1)>".to_string();
    let enc = crate::encoding::url_encode(&base[0]);
    let i_slash = out.iter().position(|p| p == &slash).expect("raw mutation present");
    let i_enc = out.iter().position(|p| p == &enc).expect("encoder variant present");
    assert!(
        i_slash < i_enc,
        "raw mutation must precede encoder variants (got slash@{i_slash}, enc@{i_enc})"
    );
}
#[test]
fn test_expand_waf_payloads_records_mutation_telemetry() {
    use crate::waf::bypass::{BypassStrategy, MutationStats, MutationType};
    let base = vec!["<svg onload=alert(1)>".to_string()];
    let strategy = BypassStrategy {
        extra_encoders: vec![],
        mutations: vec![MutationType::SlashSeparator],
        extra_delay_hint_ms: 0,
    };
    let stats = MutationStats::default();
    let _ = expand_waf_payloads(&base, &strategy, Some(&stats));
    let snap = stats.snapshot();
    assert_eq!(
        snap.variants.get(& MutationType::SlashSeparator).copied(), Some(1),
        "the applied mutation must be recorded once"
    );
}
#[test]
fn test_expand_waf_payloads_reduces_request_count_vs_cross_product() {
    use crate::waf::bypass::{BypassStrategy, MutationType};
    let base = vec![
        "<script>alert(1)</script>".to_string(), "<svg onload=alert(1)>".to_string(),
    ];
    let strategy = BypassStrategy {
        extra_encoders: vec![
            "url".to_string(), "2url".to_string(), "unicode".to_string()
        ],
        mutations: vec![
            MutationType::HtmlCommentSplit, MutationType::CaseAlternation,
            MutationType::BacktickParens,
        ],
        extra_delay_hint_ms: 0,
    };
    let new = expand_waf_payloads(&base, &strategy, None);
    let mutated = crate::waf::bypass::apply_mutations(
        &base,
        &strategy.mutations,
        MAX_WAF_MUTATION_VARIANTS_PER_PAYLOAD,
    );
    let old = crate::encoding::apply_encoders_to_payloads(
        &mutated,
        &strategy.extra_encoders,
    );
    assert!(
        new.len() < old.len(),
        "orthogonal expansion ({}) must send fewer payloads than the cross product ({})",
        new.len(), old.len()
    );
}
#[test]
fn test_expand_waf_payloads_empty_strategy_dedups_originals() {
    use crate::waf::bypass::BypassStrategy;
    let base = vec!["<x>".to_string(), "<x>".to_string(), "<y>".to_string()];
    let strategy = BypassStrategy::default();
    let out = expand_waf_payloads(&base, &strategy, None);
    assert_eq!(out, vec!["<x>".to_string(), "<y>".to_string()]);
}
#[test]
fn test_get_fallback_reflection_payloads_none_encoder_keeps_raw_only() {
    let mut args = default_scan_args();
    args.encoders = vec!["none".to_string()];
    let payloads = get_fallback_reflection_payloads(&args)
        .expect("reflection fallback payloads");
    assert!(payloads.iter().any(| p | p.contains("onerror=")));
    let raw_count = payloads
        .iter()
        .filter(|p| p.contains("<IMG") || p.contains("<sVg"))
        .count();
    assert!(raw_count > 0, "should contain raw HTML payloads");
}
#[test]
fn test_build_request_text_query_contains_headers_and_cookies() {
    let mut target = parse_target("https://example.com/search?a=1").unwrap();
    target.method = "GET".to_string();
    target.headers = vec![("X-Test".to_string(), "1".to_string())];
    target.cookies = vec![("sid".to_string(), "abc".to_string())];
    let param = Param {
        name: "q".to_string(),
        value: "".to_string(),
        location: Location::Query,
        injection_context: None,
        valid_specials: None,
        invalid_specials: None,
        pre_encoding: None,
        pre_encoding_pipeline: None,
        wire_name: None,
        form_action_url: None,
        form_origin_url: None,
        framework_sink: None,
        escaped_specials: None,
        js_breakout: None,
    };
    let request = build_request_text(&target, &param, "PAYLOAD");
    assert!(request.contains("GET /search?a=1&q=PAYLOAD HTTP/1.1"));
    assert!(request.contains("Host: example.com"));
    assert!(request.contains("X-Test: 1"));
    assert!(request.contains("Cookie: sid=abc"));
}
#[test]
fn test_build_request_text_path_segment_injection() {
    let mut target = parse_target("https://example.com/a/b/c").unwrap();
    target.method = "GET".to_string();
    let param = Param {
        name: "path_segment_1".to_string(),
        value: "b".to_string(),
        location: Location::Path,
        injection_context: None,
        valid_specials: None,
        invalid_specials: None,
        pre_encoding: None,
        pre_encoding_pipeline: None,
        wire_name: None,
        form_action_url: None,
        form_origin_url: None,
        framework_sink: None,
        escaped_specials: None,
        js_breakout: None,
    };
    let request = build_request_text(&target, &param, "hello world");
    assert!(request.contains("GET /a/hello%20world/c HTTP/1.1"));
}
#[tokio::test]
async fn test_xss_scanning_get_query() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_xss_scanning_post_body() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_run_scanning_with_reflection_params() {
    panic!("STUB: not implemented");
}
/// End-to-end test for the static V upgrade broadened in #960. Runs
/// `run_scanning` against a mock that mimics the xssmaze `/realworld/level1`
/// shape — reflects the query twice, once with angles stripped inside an
/// HTML comment, once raw inside `<h2>`. Before the fix the static V
/// upgrade only checked `has_js_context_evidence`, so this shape produced
/// R findings only (3045 R-only on deep-scan). After the fix the
/// reflection-phase response itself carries `<svg/onload=alert(1)>` and
/// `classify_dom_evidence` returns `HtmlStructural`, so a Verified
/// finding must appear.
#[tokio::test]
async fn test_run_scanning_realworld_level1_shape_promotes_to_verified() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_run_scanning_increments_params_done_counter() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_run_scanning_empty_params() {
    panic!("STUB: not implemented");
}
