use super::*;
#[test]
fn closes_plain_string() {
    assert_eq!(compute_js_breakout("var x = \""), "\"");
    assert_eq!(compute_js_breakout("var x = '"), "'");
    assert_eq!(compute_js_breakout("var x = `"), "`");
}
#[test]
fn closes_nested_call_array_object() {
    assert_eq!(compute_js_breakout("foo(\""), "\")");
    assert_eq!(compute_js_breakout("arr = [\""), "\"]");
    assert_eq!(compute_js_breakout("foo([\""), "\"])");
    assert_eq!(compute_js_breakout("foo({k:\""), "\"})");
    assert_eq!(compute_js_breakout("foo({ bar: [ \""), "\"]})");
}
#[test]
fn ignores_delimiters_inside_strings_and_comments() {
    assert_eq!(compute_js_breakout("foo(\"a)]}b\", \""), "\")");
    assert_eq!(compute_js_breakout("\"a\\\"b"), "\"");
    assert_eq!(compute_js_breakout("foo( // )]}\n  \""), "\")");
    assert_eq!(compute_js_breakout("/* unterminated ("), "*/");
}
#[test]
fn balanced_prefix_needs_no_closer() {
    assert_eq!(compute_js_breakout("var x = 1; "), "");
    assert_eq!(compute_js_breakout("foo(\"a\", bar()); "), "");
}
#[test]
fn template_literal_expression() {
    assert_eq!(compute_js_breakout("`a${foo(\""), "\")}`");
    assert_eq!(compute_js_breakout("`hello "), "`");
}
#[test]
fn covers_scanner_state_edges() {
    assert_eq!(compute_js_breakout("}}])"), "");
    assert_eq!(compute_js_breakout("(["), "])");
    assert_eq!(compute_js_breakout("([)"), "])");
    assert_eq!(compute_js_breakout("'a\\'b'"), "");
    assert_eq!(compute_js_breakout("x='a\\'"), "'");
    assert_eq!(compute_js_breakout("`a\\`b`"), "");
    assert_eq!(compute_js_breakout("/* x */ foo("), ")");
    assert_eq!(compute_js_breakout("x // foo"), "\n");
}
/// True iff `code` parses without errors and contains a top-level `alert(...)`
/// call statement.
fn alert_reaches_top_level(code: &str) -> bool {
    panic!("STUB: not implemented");
}
/// Realistic inline-script prefixes (everything before the reflected value) and
/// the original trailing source after it. The reflected value sits inside a
/// string literal that the prefix opens.
const SCENARIOS: &[(&str, &str)] = &[
    ("var q = \"", "\";"),
    ("search(\"", "\");"),
    ("var a = [\"", "\"];"),
    ("track([\"", "\"]);"),
    ("render({title:\"", "\"});"),
    ("foo({ bar: [ \"", "\" ] });"),
    ("init([{name:\"", "\"}]);"),
    ("var s = '", "';"),
    ("g('", "');"),
];
#[test]
fn computed_breakout_reaches_executable_position() {
    for (prefix, suffix) in SCENARIOS {
        let breaker = compute_js_breakout(prefix);
        let code = format!("{}{};alert(1)//{}", prefix, breaker, suffix);
        assert!(
            alert_reaches_top_level(& code),
            "breakout {:?} failed to reach executable position for prefix {:?} -> {:?}",
            breaker, prefix, code
        );
    }
}
#[test]
fn regex_literals_are_a_known_limitation() {
    let breaker = compute_js_breakout("f(/)/, \"");
    assert_eq!(
        breaker, "\"",
        "regex `)` no longer pops the real paren — limitation may be fixed; \
         the correct breaker for this prefix is \"\\\")\""
    );
}
#[test]
fn naive_breakout_fails_on_nested_scenarios() {
    let nested = [
        ("foo({ bar: [ \"", "\" ] });"),
        ("track([\"", "\"]);"),
        ("render({title:\"", "\"});"),
    ];
    for (prefix, suffix) in nested {
        let quote = prefix.chars().rev().find(|c| *c == '"' || *c == '\'').unwrap();
        let code = format!("{}{};alert(1)//{}", prefix, quote, suffix);
        assert!(
            ! alert_reaches_top_level(& code),
            "naive breakout unexpectedly worked for {:?} — scenario is not actually nested",
            prefix
        );
    }
}
#[test]
fn breakout_templates_cover_common_nestings_and_carry_placeholder() {
    let templates = breakout_templates('"');
    assert!(templates.iter().all(| t | t.contains("{JS}")));
    let mut sorted = templates.clone();
    sorted.sort();
    sorted.dedup();
    assert_eq!(sorted.len(), templates.len());
    assert!(templates.iter().any(| t | t == "\";{JS}//"));
    assert!(templates.iter().any(| t | t == "\"]});{JS}//"));
    assert!(breakout_templates('\'').iter().all(| t | t.starts_with('\'')));
}
#[test]
fn generated_templates_execute_for_their_nesting() {
    let cases = [
        ("\");{JS}//", "foo(\"", "\");"),
        ("\"];{JS}//", "arr=[\"", "\"];"),
        ("\"});{JS}//", "foo({k:\"", "\"});"),
        ("\"]});{JS}//", "foo({k:[\"", "\"]});"),
    ];
    let templates = breakout_templates('"');
    for (tmpl, prefix, suffix) in cases {
        assert!(
            templates.iter().any(| t | t == tmpl),
            "expected template {:?} in generated set {:?}", tmpl, templates
        );
        let payload = tmpl.replace("{JS}", "alert(1)");
        let code = format!("{}{}{}", prefix, payload, suffix);
        assert!(
            alert_reaches_top_level(& code), "template {:?} did not execute in {:?}",
            tmpl, code
        );
    }
}
/// Model the mock server's `escape_quotes` filter: backslash-escape JS quotes.
fn escape_quotes(s: &str) -> String {
    panic!("STUB: not implemented");
}
#[test]
fn escaped_breakout_templates_are_backslash_prefixed() {
    for q in ['"', '\''] {
        let normal = breakout_templates(q);
        let escaped = escaped_breakout_templates(q);
        assert_eq!(normal.len(), escaped.len());
        for (n, e) in normal.iter().zip(escaped.iter()) {
            assert_eq!(
                * e, format!("\\{n}"), "escaped template must be backslash-prefixed"
            );
            assert!(e.contains("{JS}"));
        }
    }
}
#[test]
fn escaped_breakout_executes_under_escaping_where_naive_fails() {
    let cases = [
        ("var x = \"", "\";"),
        ("search(\"", "\");"),
        ("var a = [\"", "\"];"),
        ("foo({ bar: [ \"", "\" ] });"),
        ("var y = '", "';"),
        ("g('", "');"),
    ];
    for (prefix, suffix) in cases {
        let closer = compute_js_breakout(prefix);
        let naive = format!("{closer};alert(1)//");
        let escaped = format!("\\{closer};alert(1)//");
        let naive_code = format!("{prefix}{}{suffix}", escape_quotes(& naive));
        assert!(
            ! alert_reaches_top_level(& naive_code),
            "naive breakout unexpectedly executed under escaping: {naive_code:?}"
        );
        let esc_code = format!("{prefix}{}{suffix}", escape_quotes(& escaped));
        assert!(
            alert_reaches_top_level(& esc_code),
            "escaped breakout failed to execute under escaping: {esc_code:?}"
        );
    }
}
