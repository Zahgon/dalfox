use super::*;
#[test]
fn test_generate_dynamic_payloads_comment() {
    let payloads = generate_dynamic_payloads(
        &InjectionContext::Html(Some(DelimiterType::Comment)),
    );
    assert!(! payloads.is_empty());
    assert!(payloads.iter().any(| p | p.starts_with("-->")));
    let cls = crate::scanning::markers::class_marker().to_lowercase();
    assert!(
        payloads.iter().any(| p | { p.to_lowercase().contains(&
        format!("<svg onload=alert(1) class={}>", cls)) })
    );
}
#[test]
fn test_generate_dynamic_payloads_string_double() {
    let payloads = generate_dynamic_payloads(
        &InjectionContext::Attribute(Some(DelimiterType::DoubleQuote)),
    );
    assert!(! payloads.is_empty());
    assert!(payloads.iter().any(| p | p.starts_with("\"")));
    assert!(payloads.iter().any(| p | p.starts_with("\"") && p.ends_with("\"")));
}
#[test]
fn test_generate_dynamic_payloads_attribute() {
    let payloads = generate_dynamic_payloads(&InjectionContext::Attribute(None));
    assert!(! payloads.is_empty());
    assert!(payloads.iter().any(| p | p.contains("onerror=alert(1)")));
    let cls = crate::scanning::markers::class_marker().to_lowercase();
    assert!(
        payloads.iter().any(| p | { p.to_lowercase().contains(&
        format!("<img src=x onerror=alert(1) class={}>", cls)) })
    );
}
#[test]
fn test_generate_dynamic_payloads_attribute_none_has_autotriggers() {
    let payloads = generate_dynamic_payloads(&InjectionContext::Attribute(None));
    let id = crate::scanning::markers::id_marker();
    assert!(
        payloads.iter().any(| p | p.contains("autofocus") && p.contains(&
        format!("id={}", id))),
        "expected an `autofocus`-carrying marker payload, got: {:?}", &
        payloads[..payloads.len().min(8)]
    );
    assert!(
        payloads.iter().any(| p | p.contains("ontoggle") && p.contains("popover")),
        "expected an `ontoggle=… popover` payload (auto-fires on popover open)"
    );
}
#[test]
fn test_generate_dynamic_payloads_attribute_single_quote() {
    let payloads = generate_dynamic_payloads(
        &InjectionContext::Attribute(Some(DelimiterType::SingleQuote)),
    );
    assert!(! payloads.is_empty());
    assert!(payloads.iter().any(| p | p.starts_with("'")));
}
#[test]
fn test_generate_dynamic_payloads_attribute_double_quote() {
    let payloads = generate_dynamic_payloads(
        &InjectionContext::Attribute(Some(DelimiterType::DoubleQuote)),
    );
    assert!(! payloads.is_empty());
    assert!(payloads.iter().any(| p | p.starts_with("\"")));
}
#[test]
fn test_generate_dynamic_payloads_url_attribute_prioritizes_protocols() {
    let payloads = generate_dynamic_payloads(
        &InjectionContext::AttributeUrl(Some(DelimiterType::DoubleQuote)),
    );
    assert!(! payloads.is_empty());
    assert!(
        payloads[0].starts_with("javascript:") || payloads[0].starts_with("Javascript:")
        || payloads[0].starts_with("jAvAsCrIpT:") || payloads[0]
        .starts_with("data:text/html,"),
        "expected URL-bearing attribute payloads to start with protocol vectors, got {}",
        payloads[0]
    );
}
#[test]
fn test_generate_dynamic_payloads_javascript() {
    let payloads = generate_dynamic_payloads(&InjectionContext::Javascript(None));
    assert!(! payloads.is_empty());
    assert!(payloads.iter().any(| p | p == "alert(1)"));
    assert!(payloads.iter().any(| p | p == "</script><script>alert(1)</script>"));
}
#[test]
fn test_generate_dynamic_payloads_javascript_single_quote() {
    let payloads = generate_dynamic_payloads(
        &InjectionContext::Javascript(Some(DelimiterType::SingleQuote)),
    );
    assert!(! payloads.is_empty());
    assert!(payloads.iter().any(| p | p.starts_with("'")));
}
#[test]
fn test_generate_dynamic_payloads_javascript_double_quote() {
    let payloads = generate_dynamic_payloads(
        &InjectionContext::Javascript(Some(DelimiterType::DoubleQuote)),
    );
    assert!(! payloads.is_empty());
    assert!(payloads.iter().any(| p | p.starts_with("\"")));
}
#[test]
fn test_generate_dynamic_payloads_javascript_comment() {
    let payloads = generate_dynamic_payloads(
        &InjectionContext::Javascript(Some(DelimiterType::Comment)),
    );
    assert!(! payloads.is_empty());
    assert!(payloads.iter().any(| p | p.starts_with("*/")));
    assert!(payloads.iter().any(| p | p.starts_with("\n")));
}
#[test]
fn test_generate_dynamic_payloads_javascript_backtick() {
    let payloads = generate_dynamic_payloads(
        &InjectionContext::Javascript(Some(DelimiterType::Backtick)),
    );
    assert!(! payloads.is_empty());
    assert!(
        payloads.iter().any(| p | p.starts_with("${") && p.ends_with('}')),
        "expected at least one `${{…}}` template-expression payload, got: {:?}", &
        payloads[..payloads.len().min(5)]
    );
}
#[test]
fn test_generate_dynamic_payloads_comment_single_quote() {
    let payloads = generate_dynamic_payloads(
        &InjectionContext::Html(Some(DelimiterType::Comment)),
    );
    assert!(! payloads.is_empty());
    assert!(payloads.iter().any(| p | p.starts_with("-->")));
}
#[test]
fn test_generate_dynamic_payloads_comment_double_quote() {
    let payloads = generate_dynamic_payloads(
        &InjectionContext::Html(Some(DelimiterType::Comment)),
    );
    assert!(! payloads.is_empty());
    assert!(payloads.iter().any(| p | p.starts_with("-->")));
}
#[test]
fn test_generate_dynamic_payloads_html() {
    let payloads = generate_dynamic_payloads(&InjectionContext::Html(None));
    assert!(! payloads.is_empty());
    let cls = crate::scanning::markers::class_marker().to_lowercase();
    assert!(
        payloads.iter().any(| p | { p.to_lowercase() ==
        format!("<img src=x onerror=alert(1) class={}>", cls) })
    );
}
#[test]
fn test_get_dynamic_payloads_basic() {
    let context = InjectionContext::Html(None);
    let args = ScanArgs {
        detect_outdated_libs: false,
        encoders: vec!["url".to_string(), "html".to_string()],
        ..base_args()
    };
    let payloads = get_dynamic_payloads(&context, &args).unwrap();
    assert!(! payloads.is_empty());
    let cls = crate::scanning::markers::class_marker().to_lowercase();
    assert!(
        payloads.iter().any(| p | { p.to_lowercase() ==
        format!("<img src=x onerror=alert(1) class={}>", cls) })
    );
    assert!(payloads.iter().any(| p | p.contains("%3C")));
    assert!(payloads.iter().any(| p | p.contains("&#x")));
    assert!(
        payloads.iter().any(| p | p.contains("</title>")),
        "should contain title breakout payloads"
    );
    assert!(
        payloads.iter().any(| p | p.contains("</textarea>")),
        "should contain textarea breakout payloads"
    );
}
#[test]
fn test_get_dynamic_payloads_only_custom() {
    let context = InjectionContext::Html(None);
    let args = ScanArgs {
        detect_outdated_libs: false,
        custom_payload: Some("test_payloads.txt".to_string()),
        only_custom_payload: true,
        ..base_args()
    };
    let result = get_dynamic_payloads(&context, &args);
    assert!(result.is_err());
}
#[test]
fn test_get_dynamic_payloads_no_encoders() {
    let context = InjectionContext::Html(None);
    let args = base_args();
    let payloads = get_dynamic_payloads(&context, &args).unwrap();
    assert!(! payloads.is_empty());
    assert!(payloads.iter().all(| p | ! p.contains("%3C") && ! p.contains("&#x")));
}
#[test]
fn test_generate_dynamic_payloads_css_unquoted() {
    let payloads = generate_dynamic_payloads(&InjectionContext::Css(None));
    assert!(! payloads.is_empty());
    assert!(payloads.iter().any(| p | p.contains("</style>")));
    assert!(payloads.iter().any(| p | p.contains("onerror=alert(1)")));
}
#[test]
fn test_generate_dynamic_payloads_css_single_quote() {
    let payloads = generate_dynamic_payloads(
        &InjectionContext::Css(Some(DelimiterType::SingleQuote)),
    );
    assert!(! payloads.is_empty());
    assert!(payloads.iter().any(| p | p.starts_with("');")));
    assert!(payloads.iter().any(| p | p.contains("</style>")));
}
#[test]
fn test_generate_dynamic_payloads_css_double_quote() {
    let payloads = generate_dynamic_payloads(
        &InjectionContext::Css(Some(DelimiterType::DoubleQuote)),
    );
    assert!(! payloads.is_empty());
    assert!(payloads.iter().any(| p | p.starts_with("\");")));
    assert!(payloads.iter().any(| p | p.contains("</style>")));
}
#[test]
fn test_generate_dynamic_payloads_url_attribute_single_quote() {
    let payloads = generate_dynamic_payloads(
        &InjectionContext::AttributeUrl(Some(DelimiterType::SingleQuote)),
    );
    assert!(! payloads.is_empty());
    assert!(
        payloads[0].to_lowercase().starts_with("javascript:") || payloads[0]
        .starts_with("data:text/html,"),
        "expected URL attribute payloads to lead with protocol vectors, got {}",
        payloads[0]
    );
}
#[test]
fn test_generate_adaptive_payloads_filters_angle_brackets_in_attribute() {
    let payloads = generate_adaptive_payloads(
        &InjectionContext::Attribute(Some(DelimiterType::DoubleQuote)),
        &['<', '>'],
        &[],
    );
    assert!(! payloads.is_empty());
    assert!(
        payloads.iter().any(| p | p.contains("autofocus")),
        "expected an autofocus event-handler payload"
    );
}
#[test]
fn test_generate_adaptive_payloads_no_specials_keeps_base() {
    let payloads = generate_adaptive_payloads(&InjectionContext::Html(None), &[], &[]);
    assert!(! payloads.is_empty());
    assert!(payloads.iter().any(| p | p.contains("onerror=alert(1)")));
}
fn tmp_payload_file(name: &str, content: &str) -> std::path::PathBuf {
    panic!("STUB: not implemented");
}
#[test]
fn test_load_custom_payloads_skips_comments_and_blanks() {
    let p = tmp_payload_file("ok", "payload-alpha\n# a comment\n\npayload-beta\n");
    let result = load_custom_payloads(p.to_str().unwrap()).unwrap();
    assert_eq!(result, vec!["payload-alpha".to_string(), "payload-beta".to_string()]);
    let _ = std::fs::remove_file(&p);
}
#[test]
fn test_load_custom_payloads_strips_crlf() {
    let p = tmp_payload_file("crlf", "a\r\nb\r\n");
    let result = load_custom_payloads(p.to_str().unwrap()).unwrap();
    assert_eq!(result, vec!["a".to_string(), "b".to_string()]);
    let _ = std::fs::remove_file(&p);
}
#[test]
fn test_load_custom_payloads_empty_after_strip_errors() {
    let p = tmp_payload_file("empty", "# only a comment\n\n");
    let err = load_custom_payloads(p.to_str().unwrap()).unwrap_err();
    assert!(err.to_string().contains("no usable lines"), "got: {}", err);
    let _ = std::fs::remove_file(&p);
}
#[test]
fn test_load_custom_payloads_caches_by_path() {
    let p = tmp_payload_file("cache", "only-one\n");
    let path = p.to_str().unwrap().to_string();
    let first = load_custom_payloads(&path).unwrap();
    let _ = std::fs::remove_file(&p);
    let second = load_custom_payloads(&path).unwrap();
    assert_eq!(first, second);
    assert_eq!(second, vec!["only-one".to_string()]);
}
fn base_args() -> ScanArgs {
    panic!("STUB: not implemented");
}
#[test]
fn test_get_dynamic_payloads_custom_numeric_alert_value() {
    let args = ScanArgs {
        detect_outdated_libs: false,
        custom_alert_value: "9999".to_string(),
        ..base_args()
    };
    let payloads = get_dynamic_payloads(&InjectionContext::Html(None), &args).unwrap();
    assert!(
        payloads.iter().any(| p | p.contains("alert(9999)")),
        "custom numeric alert value must be substituted into payloads"
    );
}
#[test]
fn test_get_dynamic_payloads_custom_string_alert_value() {
    let args = ScanArgs {
        detect_outdated_libs: false,
        custom_alert_type: "str".to_string(),
        custom_alert_value: "xss".to_string(),
        ..base_args()
    };
    let payloads = get_dynamic_payloads(&InjectionContext::Html(None), &args).unwrap();
    assert!(
        payloads.iter().any(| p | p.contains("alert('xss')")),
        "string alert type must wrap the value in quotes"
    );
}
