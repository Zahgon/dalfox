use super::*;
use crate::cmd::scan::ScanArgs;
use crate::target_parser::parse_target;
use std::sync::Arc;
use tokio::sync::Semaphore;
fn mock_mine_parameters(_target: &mut Target, _args: &ScanArgs) {
    panic!("STUB: not implemented");
}
#[test]
fn test_analyze_parameters_with_mock_mining() {
    let mut target = parse_target("https://example.com").unwrap();
    let args = ScanArgs {
        detect_outdated_libs: false,
        input_type: "auto".to_string(),
        format: "json".to_string(),
        targets: vec!["https://example.com".to_string()],
        param: vec![],
        data: None,
        headers: vec![],
        cookies: vec![],
        method: "GET".to_string(),
        user_agent: None,
        cookie_from_raw: None,
        include_url: vec![],
        exclude_url: vec![],
        ignore_param: vec![],
        out_of_scope: vec![],
        out_of_scope_file: None,
        mining_dict_word: None,
        skip_mining: false,
        skip_mining_dict: false,
        skip_mining_dom: false,
        only_discovery: false,
        skip_discovery: false,
        skip_reflection_header: false,
        skip_reflection_cookie: false,
        skip_reflection_path: false,
        timeout: 10,
        scan_timeout: 0,
        delay: 0,
        proxy: None,
        follow_redirects: false,
        ignore_return: vec![],
        output: None,
        include_request: false,
        include_response: false,
        include_all: false,
        no_color: false,
        silence: false,
        dry_run: false,
        stream_findings: false,
        poc_type: "plain".to_string(),
        limit: None,
        limit_result_type: "all".to_string(),
        only_poc: vec![],
        workers: 10,
        max_concurrent_targets: 10,
        max_targets_per_host: 100,
        encoders: vec!["url".to_string(), "html".to_string()],
        custom_blind_xss_payload: None,
        blind_callback_url: None,
        custom_payload: None,
        only_custom_payload: false,
        inject_marker: None,
        custom_alert_value: "1".to_string(),
        custom_alert_type: "none".to_string(),
        skip_xss_scanning: false,
        max_payloads_per_param: 0,
        deep_scan: false,
        sxss: false,
        sxss_url: None,
        sxss_method: "GET".to_string(),
        sxss_retries: 3,
        skip_ast_analysis: false,
        hpp: false,
        waf_bypass: "auto".to_string(),
        skip_waf_probe: false,
        force_waf: None,
        waf_evasion: false,
        waf_min_confidence: 0.0,
        remote_payloads: vec![],
        remote_wordlists: vec![],
    };
    mock_mine_parameters(&mut target, &args);
    assert!(! target.reflection_params.is_empty());
    assert_eq!(target.reflection_params[0].name, "test_param");
    assert_eq!(target.reflection_params[0].value, "test_value");
    assert_eq!(target.reflection_params[0].location, Location::Query);
    assert_eq!(
        target.reflection_params[0].injection_context, Some(InjectionContext::Html(None))
    );
}
#[test]
fn test_analyze_parameters_skip_mining() {
    let target = parse_target("https://example.com").unwrap();
    let _args = ScanArgs {
        detect_outdated_libs: false,
        input_type: "auto".to_string(),
        format: "json".to_string(),
        targets: vec!["https://example.com".to_string()],
        param: vec![],
        data: None,
        headers: vec![],
        cookies: vec![],
        method: "GET".to_string(),
        user_agent: None,
        cookie_from_raw: None,
        include_url: vec![],
        exclude_url: vec![],
        ignore_param: vec![],
        out_of_scope: vec![],
        out_of_scope_file: None,
        mining_dict_word: None,
        skip_mining: true,
        skip_mining_dict: false,
        skip_mining_dom: false,
        only_discovery: false,
        skip_discovery: false,
        skip_reflection_header: false,
        skip_reflection_cookie: false,
        skip_reflection_path: false,
        timeout: 10,
        scan_timeout: 0,
        delay: 0,
        proxy: None,
        follow_redirects: false,
        ignore_return: vec![],
        output: None,
        include_request: false,
        include_response: false,
        include_all: false,
        no_color: false,
        silence: false,
        dry_run: false,
        stream_findings: false,
        poc_type: "plain".to_string(),
        limit: None,
        limit_result_type: "all".to_string(),
        only_poc: vec![],
        workers: 10,
        max_concurrent_targets: 10,
        max_targets_per_host: 100,
        encoders: vec!["url".to_string(), "html".to_string()],
        custom_blind_xss_payload: None,
        blind_callback_url: None,
        custom_payload: None,
        only_custom_payload: false,
        inject_marker: None,
        custom_alert_value: "1".to_string(),
        custom_alert_type: "none".to_string(),
        skip_xss_scanning: false,
        max_payloads_per_param: 0,
        deep_scan: false,
        sxss: false,
        sxss_url: None,
        sxss_method: "GET".to_string(),
        sxss_retries: 3,
        skip_ast_analysis: false,
        hpp: false,
        waf_bypass: "auto".to_string(),
        skip_waf_probe: false,
        force_waf: None,
        waf_evasion: false,
        waf_min_confidence: 0.0,
        remote_payloads: vec![],
        remote_wordlists: vec![],
    };
    assert!(target.reflection_params.is_empty());
}
#[test]
fn test_probe_body_params_mock() {
    let mut target = parse_target("https://example.com").unwrap();
    let _args = ScanArgs {
        detect_outdated_libs: false,
        input_type: "auto".to_string(),
        format: "json".to_string(),
        targets: vec!["https://example.com".to_string()],
        param: vec![],
        data: Some("key1=value1&key2=value2".to_string()),
        headers: vec![],
        cookies: vec![],
        method: "POST".to_string(),
        user_agent: None,
        cookie_from_raw: None,
        include_url: vec![],
        exclude_url: vec![],
        ignore_param: vec![],
        out_of_scope: vec![],
        out_of_scope_file: None,
        mining_dict_word: None,
        skip_mining: false,
        skip_mining_dict: false,
        skip_mining_dom: false,
        only_discovery: false,
        skip_discovery: false,
        skip_reflection_header: false,
        skip_reflection_cookie: false,
        skip_reflection_path: false,
        timeout: 10,
        scan_timeout: 0,
        delay: 0,
        proxy: None,
        follow_redirects: false,
        ignore_return: vec![],
        output: None,
        include_request: false,
        include_response: false,
        include_all: false,
        no_color: false,
        silence: false,
        dry_run: false,
        stream_findings: false,
        poc_type: "plain".to_string(),
        limit: None,
        limit_result_type: "all".to_string(),
        only_poc: vec![],
        workers: 10,
        max_concurrent_targets: 10,
        max_targets_per_host: 100,
        encoders: vec!["url".to_string(), "html".to_string()],
        custom_blind_xss_payload: None,
        blind_callback_url: None,
        custom_payload: None,
        only_custom_payload: false,
        inject_marker: None,
        custom_alert_value: "1".to_string(),
        custom_alert_type: "none".to_string(),
        skip_xss_scanning: false,
        max_payloads_per_param: 0,
        deep_scan: false,
        sxss: false,
        sxss_url: None,
        sxss_method: "GET".to_string(),
        sxss_retries: 3,
        skip_ast_analysis: false,
        hpp: false,
        waf_bypass: "auto".to_string(),
        skip_waf_probe: false,
        force_waf: None,
        waf_evasion: false,
        waf_min_confidence: 0.0,
        remote_payloads: vec![],
        remote_wordlists: vec![],
    };
    target
        .reflection_params
        .push(Param {
            name: "key1".to_string(),
            value: "dalfox".to_string(),
            location: Location::Body,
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
        });
    assert!(! target.reflection_params.is_empty());
    assert_eq!(target.reflection_params[0].location, Location::Body);
}
#[test]
fn test_check_header_discovery_mock() {
    let mut target = parse_target("https://example.com").unwrap();
    target.headers.push(("X-Test".to_string(), "value".to_string()));
    target
        .reflection_params
        .push(Param {
            name: "X-Test".to_string(),
            value: "dalfox".to_string(),
            location: Location::Header,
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
        });
    assert!(! target.reflection_params.is_empty());
    assert_eq!(target.reflection_params[0].location, Location::Header);
}
#[test]
fn test_check_cookie_discovery_mock() {
    let mut target = parse_target("https://example.com").unwrap();
    target.cookies.push(("session".to_string(), "abc".to_string()));
    target
        .reflection_params
        .push(Param {
            name: "session".to_string(),
            value: "dalfox".to_string(),
            location: Location::Header,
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
        });
    assert!(! target.reflection_params.is_empty());
    assert_eq!(target.reflection_params[0].location, Location::Header);
}
#[test]
fn test_cookie_from_raw() {
    let mut target = parse_target("https://example.com").unwrap();
    let args = ScanArgs {
        detect_outdated_libs: false,
        input_type: "auto".to_string(),
        format: "json".to_string(),
        targets: vec!["https://example.com".to_string()],
        param: vec![],
        data: None,
        headers: vec![],
        cookies: vec![],
        method: "GET".to_string(),
        user_agent: None,
        cookie_from_raw: Some("examples/sample_request.txt".to_string()),
        include_url: vec![],
        exclude_url: vec![],
        ignore_param: vec![],
        out_of_scope: vec![],
        out_of_scope_file: None,
        mining_dict_word: None,
        skip_mining: false,
        skip_mining_dict: false,
        skip_mining_dom: false,
        only_discovery: false,
        skip_discovery: false,
        skip_reflection_header: false,
        skip_reflection_cookie: false,
        skip_reflection_path: false,
        timeout: 10,
        scan_timeout: 0,
        delay: 0,
        proxy: None,
        follow_redirects: false,
        ignore_return: vec![],
        output: None,
        include_request: false,
        include_response: false,
        include_all: false,
        no_color: false,
        silence: false,
        dry_run: false,
        stream_findings: false,
        poc_type: "plain".to_string(),
        limit: None,
        limit_result_type: "all".to_string(),
        only_poc: vec![],
        workers: 10,
        max_concurrent_targets: 10,
        max_targets_per_host: 100,
        encoders: vec!["url".to_string(), "html".to_string()],
        custom_blind_xss_payload: None,
        blind_callback_url: None,
        custom_payload: None,
        only_custom_payload: false,
        inject_marker: None,
        custom_alert_value: "1".to_string(),
        custom_alert_type: "none".to_string(),
        skip_xss_scanning: false,
        max_payloads_per_param: 0,
        deep_scan: false,
        sxss: false,
        sxss_url: None,
        sxss_method: "GET".to_string(),
        sxss_retries: 3,
        skip_ast_analysis: false,
        hpp: false,
        waf_bypass: "auto".to_string(),
        skip_waf_probe: false,
        force_waf: None,
        waf_evasion: false,
        waf_min_confidence: 0.0,
        remote_payloads: vec![],
        remote_wordlists: vec![],
    };
    if let Some(path) = &args.cookie_from_raw
        && let Ok(content) = std::fs::read_to_string(path)
    {
        for line in content.lines() {
            if let Some(cookie_line) = line.strip_prefix("Cookie: ") {
                for cookie in cookie_line.split("; ") {
                    if let Some((name, value)) = cookie.split_once('=') {
                        target
                            .cookies
                            .push((name.trim().to_string(), value.trim().to_string()));
                    }
                }
            }
        }
    }
    assert!(! target.cookies.is_empty());
    assert_eq!(target.cookies.len(), 2);
    assert_eq!(target.cookies[0], ("session".to_string(), "abc".to_string()));
    assert_eq!(target.cookies[1], ("user".to_string(), "123".to_string()));
}
#[test]
fn test_cookie_from_raw_no_file() {
    let mut target = parse_target("https://example.com").unwrap();
    let args = ScanArgs {
        detect_outdated_libs: false,
        input_type: "auto".to_string(),
        format: "json".to_string(),
        targets: vec!["https://example.com".to_string()],
        param: vec![],
        data: None,
        headers: vec![],
        cookies: vec![],
        method: "GET".to_string(),
        user_agent: None,
        cookie_from_raw: Some("nonexistent.txt".to_string()),
        include_url: vec![],
        exclude_url: vec![],
        ignore_param: vec![],
        out_of_scope: vec![],
        out_of_scope_file: None,
        mining_dict_word: None,
        skip_mining: false,
        skip_mining_dict: false,
        skip_mining_dom: false,
        only_discovery: false,
        skip_discovery: false,
        skip_reflection_header: false,
        skip_reflection_cookie: false,
        skip_reflection_path: false,
        timeout: 10,
        scan_timeout: 0,
        delay: 0,
        proxy: None,
        follow_redirects: false,
        ignore_return: vec![],
        output: None,
        include_request: false,
        include_response: false,
        include_all: false,
        no_color: false,
        silence: false,
        dry_run: false,
        stream_findings: false,
        poc_type: "plain".to_string(),
        limit: None,
        limit_result_type: "all".to_string(),
        only_poc: vec![],
        workers: 10,
        max_concurrent_targets: 10,
        max_targets_per_host: 100,
        encoders: vec!["url".to_string(), "html".to_string()],
        custom_blind_xss_payload: None,
        blind_callback_url: None,
        custom_payload: None,
        only_custom_payload: false,
        inject_marker: None,
        custom_alert_value: "1".to_string(),
        custom_alert_type: "none".to_string(),
        skip_xss_scanning: false,
        max_payloads_per_param: 0,
        deep_scan: false,
        sxss: false,
        sxss_url: None,
        sxss_method: "GET".to_string(),
        sxss_retries: 3,
        skip_ast_analysis: false,
        hpp: false,
        waf_bypass: "auto".to_string(),
        skip_waf_probe: false,
        force_waf: None,
        waf_evasion: false,
        waf_min_confidence: 0.0,
        remote_payloads: vec![],
        remote_wordlists: vec![],
    };
    if let Some(path) = &args.cookie_from_raw
        && let Ok(content) = std::fs::read_to_string(path)
    {
        for line in content.lines() {
            if let Some(cookie_line) = line.strip_prefix("Cookie: ") {
                for cookie in cookie_line.split("; ") {
                    if let Some((name, value)) = cookie.split_once('=') {
                        target
                            .cookies
                            .push((name.trim().to_string(), value.trim().to_string()));
                    }
                }
            }
        }
    }
    assert!(target.cookies.is_empty());
}
#[test]
fn test_cookie_from_raw_malformed() {
    let mut target = parse_target("https://example.com").unwrap();
    let malformed_content = "Cookie: session=abc; invalid_cookie; user=123";
    for line in malformed_content.lines() {
        if let Some(cookie_line) = line.strip_prefix("Cookie: ") {
            for cookie in cookie_line.split("; ") {
                if let Some((name, value)) = cookie.split_once('=') {
                    target
                        .cookies
                        .push((name.trim().to_string(), value.trim().to_string()));
                }
            }
        }
    }
    assert_eq!(target.cookies.len(), 2);
    assert_eq!(target.cookies[0], ("session".to_string(), "abc".to_string()));
    assert_eq!(target.cookies[1], ("user".to_string(), "123".to_string()));
}
#[test]
fn test_filter_params_by_name_and_type() {
    let mut target = parse_target("https://example.com").unwrap();
    target.cookies.push(("session".to_string(), "abc".to_string()));
    let params = vec![
        Param { name : "sort".to_string(), value : "asc".to_string(), location :
        Location::Query, injection_context : Some(InjectionContext::Html(None)),
        valid_specials : None, invalid_specials : None, pre_encoding : None,
        pre_encoding_pipeline : None, wire_name : None, form_action_url : None,
        form_origin_url : None, framework_sink : None, escaped_specials : None,
        js_breakout : None, }, Param { name : "sort".to_string(), value : "asc"
        .to_string(), location : Location::Body, injection_context :
        Some(InjectionContext::Html(None)), valid_specials : None, invalid_specials :
        None, pre_encoding : None, pre_encoding_pipeline : None, wire_name : None,
        form_action_url : None, form_origin_url : None, framework_sink : None,
        escaped_specials : None, js_breakout : None, }, Param { name : "id".to_string(),
        value : "123".to_string(), location : Location::Query, injection_context :
        Some(InjectionContext::Html(None)), valid_specials : None, invalid_specials :
        None, pre_encoding : None, pre_encoding_pipeline : None, wire_name : None,
        form_action_url : None, form_origin_url : None, framework_sink : None,
        escaped_specials : None, js_breakout : None, }, Param { name : "session"
        .to_string(), value : "abc".to_string(), location : Location::Header,
        injection_context : Some(InjectionContext::Html(None)), valid_specials : None,
        invalid_specials : None, pre_encoding : None, pre_encoding_pipeline : None,
        wire_name : None, form_action_url : None, form_origin_url : None, framework_sink
        : None, escaped_specials : None, js_breakout : None, },
    ];
    let filtered = filter_params(params.clone(), &["sort".to_string()], &target);
    assert_eq!(filtered.len(), 2);
    assert!(filtered.iter().all(| p | p.name == "sort"));
    let filtered = filter_params(params.clone(), &["sort:query".to_string()], &target);
    assert_eq!(filtered.len(), 1);
    assert_eq!(filtered[0].name, "sort");
    assert_eq!(filtered[0].location, Location::Query);
    let filtered = filter_params(
        params.clone(),
        &["session:cookie".to_string()],
        &target,
    );
    assert_eq!(filtered.len(), 1);
    assert_eq!(filtered[0].name, "session");
    assert_eq!(filtered[0].location, Location::Header);
    let filtered = filter_params(params.clone(), &["nonexistent".to_string()], &target);
    assert_eq!(filtered.len(), 0);
}
#[test]
fn test_filter_params_multiple_filters() {
    let mut target = parse_target("https://example.com").unwrap();
    target.cookies.push(("session".to_string(), "abc".to_string()));
    let params = vec![
        Param { name : "sort".to_string(), value : "asc".to_string(), location :
        Location::Query, injection_context : Some(InjectionContext::Html(None)),
        valid_specials : None, invalid_specials : None, pre_encoding : None,
        pre_encoding_pipeline : None, wire_name : None, form_action_url : None,
        form_origin_url : None, framework_sink : None, escaped_specials : None,
        js_breakout : None, }, Param { name : "id".to_string(), value : "123"
        .to_string(), location : Location::Query, injection_context :
        Some(InjectionContext::Html(None)), valid_specials : None, invalid_specials :
        None, pre_encoding : None, pre_encoding_pipeline : None, wire_name : None,
        form_action_url : None, form_origin_url : None, framework_sink : None,
        escaped_specials : None, js_breakout : None, }, Param { name : "session"
        .to_string(), value : "abc".to_string(), location : Location::Header,
        injection_context : Some(InjectionContext::Html(None)), valid_specials : None,
        invalid_specials : None, pre_encoding : None, pre_encoding_pipeline : None,
        wire_name : None, form_action_url : None, form_origin_url : None, framework_sink
        : None, escaped_specials : None, js_breakout : None, },
    ];
    let filtered = filter_params(
        params.clone(),
        &["sort".to_string(), "id".to_string()],
        &target,
    );
    assert_eq!(filtered.len(), 2);
    assert!(filtered.iter().any(| p | p.name == "sort"));
    assert!(filtered.iter().any(| p | p.name == "id"));
}
#[test]
fn test_filter_params_empty_filters() {
    let target = parse_target("https://example.com").unwrap();
    let params = vec![
        Param { name : "sort".to_string(), value : "asc".to_string(), location :
        Location::Query, injection_context : Some(InjectionContext::Html(None)),
        valid_specials : None, invalid_specials : None, pre_encoding : None,
        pre_encoding_pipeline : None, wire_name : None, form_action_url : None,
        form_origin_url : None, framework_sink : None, escaped_specials : None,
        js_breakout : None, }
    ];
    let filtered = filter_params(params.clone(), &[], &target);
    assert_eq!(filtered.len(), 1);
}
#[test]
fn test_filter_params_invalid_filter_format() {
    let target = parse_target("https://example.com").unwrap();
    let params = vec![
        Param { name : "sort".to_string(), value : "asc".to_string(), location :
        Location::Query, injection_context : Some(InjectionContext::Html(None)),
        valid_specials : None, invalid_specials : None, pre_encoding : None,
        pre_encoding_pipeline : None, wire_name : None, form_action_url : None,
        form_origin_url : None, framework_sink : None, escaped_specials : None,
        js_breakout : None, }
    ];
    let filtered = filter_params(
        params.clone(),
        &["sort:query:extra".to_string()],
        &target,
    );
    assert_eq!(filtered.len(), 1);
    assert_eq!(filtered[0].name, "sort");
}
fn bare_param(name: &str, location: Location) -> Param {
    panic!("STUB: not implemented");
}
#[test]
fn test_ensure_explicit_params_synthesizes_missing_targets() {
    let target = parse_target("https://example.com/?present=1").unwrap();
    let mut params = vec![bare_param("present", Location::Query)];
    let specs = vec![
        "present:query".to_string(), "id:query".to_string(), "X-Api-Token:header"
        .to_string(), "sid:cookie".to_string(),
    ];
    ensure_explicit_params(&mut params, &specs, &target);
    assert_eq!(
        params.iter().filter(| p | p.name == "present").count(), 1,
        "existing target must not be duplicated"
    );
    assert!(params.iter().any(| p | p.name == "id" && p.location == Location::Query));
    assert!(
        params.iter().any(| p | p.name == "X-Api-Token" && p.location ==
        Location::Header)
    );
    assert!(params.iter().any(| p | p.name == "sid" && p.location == Location::Header));
}
#[test]
fn test_ensure_explicit_params_skips_unsynthesizable_specs() {
    let target = parse_target("https://example.com").unwrap();
    let mut params: Vec<Param> = vec![];
    let specs = vec![
        "foo".to_string(), "seg:path".to_string(), "h:fragment".to_string(),
    ];
    ensure_explicit_params(&mut params, &specs, &target);
    assert!(
        params.is_empty(),
        "name-only / path / fragment specs must not be synthesized, got {:?}", params
        .iter().map(| p | & p.name).collect::< Vec < _ >> ()
    );
}
fn default_scan_args() -> ScanArgs {
    panic!("STUB: not implemented");
}
fn probe_target() -> crate::target_parser::Target {
    panic!("STUB: not implemented");
}
fn probe_param(name: &str, location: Location) -> Param {
    panic!("STUB: not implemented");
}
#[test]
fn test_classify_special_chars_and_encoded_variants() {
    let body = "/\\\\'{}<>\"()";
    let (valid, invalid) = classify_special_chars(body);
    assert!(valid.contains(&'/'));
    assert!(valid.contains(&'\\'));
    assert!(valid.contains(&'\''));
    assert!(valid.contains(&'<'));
    assert!(! invalid.is_empty());
    assert!(encoded_variants('<').contains(& "&lt;"));
    assert!(encoded_variants('"').contains(& "&quot;"));
    assert!(encoded_variants('x').is_empty());
}
#[test]
fn test_extract_reflected_segment_finds_marker_bounds() {
    let body = format!(
        "aaa{}middle{}bbb", crate ::scanning::markers::open_marker(), crate
        ::scanning::markers::close_marker()
    );
    let seg = extract_reflected_segment(&body).expect("segment should exist");
    assert_eq!(seg, "middle");
}
#[tokio::test]
async fn test_active_probe_param_query_path_failure_paths() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_active_probe_param_body_header_json_failure_paths() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_analyze_parameters_with_skip_flags_finishes_cleanly() {
    panic!("STUB: not implemented");
}
#[test]
fn test_extract_reflected_segment_none_without_markers() {
    assert_eq!(extract_reflected_segment("no markers here"), None);
}
#[test]
fn test_char_reflected_in_segment_detects_raw_encoded_and_percent() {
    assert!(char_reflected_in_segment("abc<def", '<'));
    assert!(char_reflected_in_segment("abc&lt;def", '<'));
    assert!(char_reflected_in_segment("abc%3cdef", '<'));
    assert!(! char_reflected_in_segment("abcdef", '<'));
}
/// Build the reflected segment of an escape probe: `A <dq> B <sq> C <bs> D`,
/// optionally wrapped in surrounding noise to prove the slice extraction is
/// robust. `bs` is the region for the lone backslash (`\` raw, `\\` doubled).
fn esc_segment(dq: &str, sq: &str, bs: &str, prefix: &str, suffix: &str) -> String {
    panic!("STUB: not implemented");
}
#[test]
fn classify_escaped_quotes_intact_is_empty() {
    let seg = esc_segment("\"", "'", "\\", "", "");
    assert!(classify_escaped_quotes(& seg).is_empty());
}
#[test]
fn classify_escaped_quotes_detects_both() {
    let seg = esc_segment("\\\"", "\\'", "\\", "", "");
    let r = classify_escaped_quotes(&seg);
    assert!(r.contains(&'"'), "expected \" escaped, got {r:?}");
    assert!(r.contains(&'\''), "expected ' escaped, got {r:?}");
}
#[test]
fn classify_escaped_quotes_detects_only_double() {
    let seg = esc_segment("\\\"", "'", "\\", "<div id=out>", "</div>");
    assert_eq!(classify_escaped_quotes(& seg), vec!['"']);
}
#[test]
fn classify_escaped_quotes_rejects_doubled_backslash_server() {
    let seg = esc_segment("\\\"", "\\'", "\\\\", "", "");
    assert!(
        classify_escaped_quotes(& seg).is_empty(),
        "must not flag escaped when backslash is doubled"
    );
}
#[test]
fn classify_escaped_quotes_even_backslash_run_is_a_real_quote() {
    let seg = esc_segment("\\\\\"", "'", "\\", "", "");
    assert!(! classify_escaped_quotes(& seg).contains(&'"'));
}
#[test]
fn classify_escaped_quotes_missing_sentinels_is_empty() {
    assert!(classify_escaped_quotes("nothing here").is_empty());
}
#[test]
fn escape_probe_value_has_sentinels_and_quotes() {
    let p = escape_probe_value();
    assert!(p.contains(ESC_SENT_A) && p.contains(ESC_SENT_D));
    assert!(p.contains('"') && p.contains('\'') && p.contains('\\'));
}
#[test]
fn escaped_quotes_from_response_extracts_classifies_and_filters() {
    use crate::scanning::markers::{close_marker, open_marker};
    let body = format!(
        "<html><script>var x=\"{}{}\\\"{}\\'{}\\{}{}\";</script></html>", open_marker(),
        ESC_SENT_A, ESC_SENT_B, ESC_SENT_C, ESC_SENT_D, close_marker()
    );
    let both = escaped_quotes_from_response(&body, &['"', '\'']).unwrap();
    assert!(both.contains(&'"') && both.contains(&'\''), "got {both:?}");
    assert_eq!(escaped_quotes_from_response(& body, & ['"']).unwrap(), vec!['"']);
    assert!(escaped_quotes_from_response("<html>nothing</html>", & ['"']).is_none());
}
#[test]
fn quote_is_backslash_escaped_counts_odd_run() {
    assert!(quote_is_backslash_escaped("\\\"", '"'));
    assert!(! quote_is_backslash_escaped("\"", '"'));
    assert!(! quote_is_backslash_escaped("\\\\\"", '"'));
    assert!(quote_is_backslash_escaped("\\\\\\\"", '"'));
}
#[test]
fn slice_between_extracts_region() {
    assert_eq!(slice_between("aXXbYYc", "XX", "YY"), Some("b"));
    assert_eq!(slice_between("aXXbYYc", "ZZ", "YY"), None);
    assert_eq!(slice_between("aXXb", "XX", "YY"), None);
}
