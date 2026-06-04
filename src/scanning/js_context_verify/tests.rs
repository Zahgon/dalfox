use super::*;
#[test]
fn detects_alert_breakout_in_double_quoted_js_string() {
    let payload = "\"-alert(1)-\"";
    let html = format!(
        "<html><body><script>var c2 = \"{}\";</script></body></html>", payload
    );
    assert!(has_js_context_evidence(payload, & html));
}
#[test]
fn detects_alert_breakout_in_single_quoted_js_string() {
    let payload = "'-alert(1)-'";
    let html = format!(
        "<html><body><script>var c1 = '{}';</script></body></html>", payload
    );
    assert!(has_js_context_evidence(payload, & html));
}
#[test]
fn detects_plus_concat_breakout() {
    let payload = "\"+alert(1)+\"";
    let html = format!("<script>var x = \"{}\";</script>", payload);
    assert!(has_js_context_evidence(payload, & html));
}
#[test]
fn detects_tagged_template_payload() {
    let payload = "alert`1`";
    let html = format!("<script>var x = {};</script>", payload);
    assert!(has_js_context_evidence(payload, & html));
}
#[test]
fn rejects_html_entity_encoded_reflection_in_script() {
    let payload = "'-alert(1)-'";
    let html = "<script>var c5 = '&#x27;-alert(1)-&#x27;';</script>";
    assert!(! has_js_context_evidence(payload, html));
}
#[test]
fn rejects_when_payload_breaks_syntax() {
    let payload = "</script><h1>";
    let html = "<script>var x = \"</script><h1>\";</script>";
    assert!(! has_js_context_evidence(payload, html));
}
#[test]
fn rejects_payload_kept_inside_outer_string_literal() {
    let payload = "'-alert(1)-'";
    let html = format!(
        "<script>var x = decodeURIComponent(\"prefix {} suffix\");</script>", payload
    );
    assert!(
        ! has_js_context_evidence(payload, & html),
        "payload kept entirely inside a string literal must not be verified"
    );
}
#[test]
fn detects_payload_that_breaks_out_of_outer_string_literal() {
    let payload = "\"-alert(1)-\"";
    let html = format!("<script>foo(\"{}\");</script>", payload);
    assert!(has_js_context_evidence(payload, & html));
}
#[test]
fn ignores_pre_existing_alert_outside_payload_range() {
    let payload = "\"-foo-\"";
    let html = format!("<script>alert(1); var x = \"{}\";</script>", payload);
    assert!(! has_js_context_evidence(payload, & html));
}
#[test]
fn detects_set_timeout_string_payload() {
    let payload = "\";setTimeout('alert(1)');\"";
    let html = format!("<script>var x = \"{}\";</script>", payload);
    assert!(has_js_context_evidence(payload, & html));
}
#[test]
fn no_evidence_when_payload_not_in_script_block() {
    let payload = "\"-alert(1)-\"";
    let html = "<html><body>\"-alert(1)-\"</body></html>";
    assert!(! has_js_context_evidence(payload, html));
}
#[test]
fn payload_quick_filter_rejects_non_sink_payload() {
    assert!(! payload_carries_js_sink("<svg/onload=foo>"));
    assert!(payload_carries_js_sink("\"-alert(1)-\""));
    assert!(payload_carries_js_sink("prompt`1`"));
}
#[test]
fn cached_parsed_spans_returns_same_result_for_identical_blocks() {
    let block = "var c2 = \"\"-alert(1)-\"\"; var x = 5; window.foo = 1;";
    let first = cached_parsed_spans(block).expect("parses cleanly");
    let second = cached_parsed_spans(block).expect("parses cleanly (cache hit)");
    assert_eq!(first, second);
    assert!(! first.0.is_empty(), "should record at least one sink span");
}
#[test]
fn detects_comma_operator_bypass() {
    let payload = "\";(0,alert)(1);\"";
    let html = format!("<script>var x = \"{}\";</script>", payload);
    assert!(has_js_context_evidence(payload, & html));
}
#[test]
fn detects_underscore_comma_bypass() {
    let payload = "\";(_,alert)(1);\"";
    let html = format!("<script>var x = \"{}\";</script>", payload);
    assert!(has_js_context_evidence(payload, & html));
}
#[test]
fn detects_array_index_bypass() {
    let payload = "\";[alert][0](1);\"";
    let html = format!("<script>var x = \"{}\";</script>", payload);
    assert!(has_js_context_evidence(payload, & html));
}
#[test]
fn detects_string_keyed_dispatch_bypass() {
    let payload = "\";window[\"alert\"](1);\"";
    let html = format!("<script>var x = \"{}\";</script>", payload);
    assert!(has_js_context_evidence(payload, & html));
}
#[test]
fn detects_document_write_payload() {
    let payload = "\";document.write(1);\"";
    let html = format!("<script>var x = \"{}\";</script>", payload);
    assert!(has_js_context_evidence(payload, & html));
}
#[test]
fn detects_inner_html_assignment_payload() {
    let payload = "\";document.body.innerHTML='<img onerror=alert(1)>';\"";
    let html = format!("<script>var x = \"{}\";</script>", payload);
    assert!(has_js_context_evidence(payload, & html));
}
#[test]
fn detects_outer_html_computed_assignment_payload() {
    let payload = "\";el[\"outerHTML\"]='X';\"";
    let html = format!("<script>var x = \"{}\";</script>", payload);
    assert!(has_js_context_evidence(payload, & html));
}
#[test]
fn detects_srcdoc_assignment_payload() {
    let payload = "\";frame.srcdoc='<img onerror=alert(1)>';\"";
    let html = format!("<script>var x = \"{}\";</script>", payload);
    assert!(has_js_context_evidence(payload, & html));
}
#[test]
fn detects_bare_location_assignment_payload() {
    let payload = "\";location='javascript:alert(1)';\"";
    let html = format!("<script>var x = \"{}\";</script>", payload);
    assert!(has_js_context_evidence(payload, & html));
}
#[test]
fn detects_location_href_assignment_payload() {
    let payload = "\";location.href='javascript:alert(1)';\"";
    let html = format!("<script>var x = \"{}\";</script>", payload);
    assert!(has_js_context_evidence(payload, & html));
}
#[test]
fn detects_window_location_member_assignment_payload() {
    let payload = "\";window.location='javascript:alert(1)';\"";
    let html = format!("<script>var x = \"{}\";</script>", payload);
    assert!(has_js_context_evidence(payload, & html));
}
#[test]
fn detects_jsonp_callback_alert_payload() {
    let payload = "alert(1);foo";
    let body = format!("{payload}({{\"data\":\"x\"}})");
    assert!(
        has_js_context_evidence(payload, & body),
        "JSONP-style body with reflected callee should yield JS evidence"
    );
}
#[test]
fn jsonp_fallback_skipped_when_script_block_present() {
    let payload = "harmless";
    let body = "<html><body><script>alert(1)</script></body></html>";
    assert!(
        ! has_js_context_evidence(payload, body),
        "fallback must not run when script blocks exist"
    );
}
#[test]
fn jsonp_fallback_respects_payload_range() {
    let payload = "harmless";
    let body = "alert(1);foo({\"data\":1})";
    assert!(! has_js_context_evidence(payload, body));
}
#[test]
fn does_not_flag_navigation_assignment_with_safe_url() {
    let payload = "\";location.href='/about';\"";
    let html = format!("<script>var x = \"{}\";</script>", payload);
    assert!(
        ! has_js_context_evidence(payload, & html),
        "navigation to a relative URL should not be flagged"
    );
}
#[test]
fn does_not_flag_assignment_to_innocuous_property() {
    let payload = "\";el.textContent='alert(1)';\"";
    let html = format!("<script>var x = \"{}\";</script>", payload);
    assert!(
        ! has_js_context_evidence(payload, & html),
        "textContent is not an HTML-parsing sink"
    );
}
#[test]
fn cached_parsed_spans_distinct_for_different_blocks() {
    let a = "var c1 = ''-alert(1)-'';";
    let b = "var c2 = \"-prompt(1)-\";";
    let sa = cached_parsed_spans(a).expect("a parses");
    let sb = cached_parsed_spans(b).expect("b parses");
    assert_ne!(sa, sb);
}
#[test]
fn redirect_location_wrapper_does_not_trigger_js_context() {
    let payload = "javascript:alert(1)";
    let body = format!("<html><body>{}</body></html>", payload);
    assert!(
        ! has_js_context_evidence(payload, & body),
        "wrapped Location body must not produce JS-context evidence"
    );
}
#[test]
fn detects_js_sinks_inside_loops() {
    let payload1 = "for(let i=0;i<1;i++){alert(1)}";
    let html1 = format!("<script>{}</script>", payload1);
    assert!(has_js_context_evidence(payload1, & html1));
    let payload2 = "while(true){alert(1)}";
    let html2 = format!("<script>{}</script>", payload2);
    assert!(has_js_context_evidence(payload2, & html2));
    let payload3 = "do{alert(1)}while(false)";
    let html3 = format!("<script>{}</script>", payload3);
    assert!(has_js_context_evidence(payload3, & html3));
}
#[test]
fn detects_js_sinks_inside_conditionals() {
    let payload1 = "if(true){alert(1)}else{print()}";
    let html1 = format!("<script>{}</script>", payload1);
    assert!(has_js_context_evidence(payload1, & html1));
    let payload2 = "switch(1){case 1:alert(1);break;}";
    let html2 = format!("<script>{}</script>", payload2);
    assert!(has_js_context_evidence(payload2, & html2));
    let payload3 = "true?alert(1):0";
    let html3 = format!("<script>var x = {};</script>", payload3);
    assert!(has_js_context_evidence(payload3, & html3));
}
#[test]
fn detects_js_sinks_inside_error_handling() {
    let payload1 = "try{throw 1}catch(e){alert(1)}finally{print()}";
    let html1 = format!("<script>{}</script>", payload1);
    assert!(has_js_context_evidence(payload1, & html1));
}
#[test]
fn detects_js_sinks_in_advanced_expressions() {
    let payload_arrow = "(()=>{alert(1)})()";
    let html_arrow = format!("<script>{}</script>", payload_arrow);
    assert!(has_js_context_evidence(payload_arrow, & html_arrow));
    let payload_func = "(function(){alert(1)})()";
    let html_func = format!("<script>{}</script>", payload_func);
    assert!(has_js_context_evidence(payload_func, & html_func));
    let payload_label = "lbl:alert(1)";
    let html_label = format!("<script>{}</script>", payload_label);
    assert!(has_js_context_evidence(payload_label, & html_label));
    let payload_obj = "var o={x:alert(1)}";
    let html_obj = format!("<script>{}</script>", payload_obj);
    assert!(has_js_context_evidence(payload_obj, & html_obj));
    let payload_template = "alert(`${1}`)";
    let html_template = format!("<script>{}</script>", payload_template);
    assert!(has_js_context_evidence(payload_template, & html_template));
    let payload_new = "new Function('alert(1)')()";
    let html_new = format!("<script>{}</script>", payload_new);
    assert!(has_js_context_evidence(payload_new, & html_new));
    let payload_logical = "true&&alert(1)";
    let html_logical = format!("<script>{}</script>", payload_logical);
    assert!(has_js_context_evidence(payload_logical, & html_logical));
    let payload_chain = "window?.alert(1)";
    let html_chain = format!("<script>{}</script>", payload_chain);
    assert!(has_js_context_evidence(payload_chain, & html_chain));
}
