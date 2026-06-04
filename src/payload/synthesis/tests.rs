use super::*;
use crate::parameter_analysis::{DelimiterType, InjectionContext};
/// Every probed special character, used to assert the filter-constraint
/// invariant exhaustively.
const ALL_SPECIALS: &[char] = crate::parameter_analysis::SPECIAL_PROBE_CHARS;
/// Core invariant: a synthesized payload must never contain a character the
/// filter is known to strip.
fn assert_obeys_filter(payloads: &[String], invalid: &[char]) {
    panic!("STUB: not implemented");
}
fn html() -> InjectionContext {
    panic!("STUB: not implemented");
}
#[test]
fn produces_payloads_for_every_context_when_unfiltered() {
    let contexts = [
        InjectionContext::Html(None),
        InjectionContext::Html(Some(DelimiterType::Comment)),
        InjectionContext::Attribute(Some(DelimiterType::SingleQuote)),
        InjectionContext::Attribute(Some(DelimiterType::DoubleQuote)),
        InjectionContext::Attribute(None),
        InjectionContext::AttributeUrl(Some(DelimiterType::DoubleQuote)),
        InjectionContext::Javascript(Some(DelimiterType::SingleQuote)),
        InjectionContext::Javascript(Some(DelimiterType::DoubleQuote)),
        InjectionContext::Javascript(Some(DelimiterType::Backtick)),
        InjectionContext::Javascript(Some(DelimiterType::Comment)),
        InjectionContext::Javascript(None),
        InjectionContext::Css(None),
        InjectionContext::Css(Some(DelimiterType::SingleQuote)),
        InjectionContext::Css(Some(DelimiterType::DoubleQuote)),
    ];
    for ctx in contexts {
        let payloads = synthesize_payloads(&ctx, &[], &[], &[], None);
        assert!(! payloads.is_empty(), "expected synthesized payloads for {:?}", ctx);
    }
}
#[test]
fn output_is_capped_and_deduped() {
    for ctx in [
        InjectionContext::Html(None),
        InjectionContext::Attribute(Some(DelimiterType::DoubleQuote)),
        InjectionContext::Javascript(Some(DelimiterType::SingleQuote)),
    ] {
        let payloads = synthesize_payloads(&ctx, &[], &[], &[], None);
        assert!(payloads.len() <= MAX_SYNTHESIZED, "cap exceeded for {:?}", ctx);
        let mut sorted = payloads.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(sorted.len(), payloads.len(), "duplicates for {:?}", ctx);
    }
}
#[test]
fn obeys_filter_for_assorted_blocked_sets() {
    let blocked_sets: &[&[char]] = &[
        &['<', '>'],
        &['('],
        &['(', ')'],
        &['"'],
        &['\''],
        &['<', '>', '(', ')'],
        &[';', '/'],
        &['=', '<', '>'],
        ALL_SPECIALS,
    ];
    let contexts = [
        InjectionContext::Html(None),
        InjectionContext::Html(Some(DelimiterType::Comment)),
        InjectionContext::Attribute(Some(DelimiterType::SingleQuote)),
        InjectionContext::Attribute(Some(DelimiterType::DoubleQuote)),
        InjectionContext::Attribute(None),
        InjectionContext::AttributeUrl(Some(DelimiterType::DoubleQuote)),
        InjectionContext::Javascript(Some(DelimiterType::SingleQuote)),
        InjectionContext::Javascript(Some(DelimiterType::Backtick)),
        InjectionContext::Javascript(None),
        InjectionContext::Css(None),
    ];
    for invalid in blocked_sets {
        for ctx in &contexts {
            let payloads = synthesize_payloads(ctx, invalid, &[], &[], None);
            assert_obeys_filter(&payloads, invalid);
        }
    }
}
#[test]
fn everything_blocked_yields_nothing() {
    for ctx in [
        html(),
        InjectionContext::Attribute(Some(DelimiterType::DoubleQuote)),
        InjectionContext::Javascript(Some(DelimiterType::SingleQuote)),
    ] {
        let payloads = synthesize_payloads(&ctx, ALL_SPECIALS, &[], &[], None);
        assert!(payloads.is_empty(), "expected empty for {:?}", ctx);
    }
}
#[test]
fn html_text_context_needs_angles() {
    let payloads = synthesize_payloads(&html(), &['<'], &[], &[], None);
    assert!(
        payloads.is_empty(),
        "HTML text context should yield nothing when `<` is stripped, got {:?}", payloads
    );
}
#[test]
fn attribute_context_survives_angle_stripping() {
    let ctx = InjectionContext::Attribute(Some(DelimiterType::DoubleQuote));
    let payloads = synthesize_payloads(&ctx, &['<', '>'], &[], &[], None);
    assert!(
        ! payloads.is_empty(),
        "attribute context should still synthesize angle-free payloads"
    );
    for p in &payloads {
        assert!(! p.contains('<') && ! p.contains('>'), "angle leaked in {:?}", p);
    }
    assert!(
        payloads.iter().any(| p | p.contains("onmouseover=") || p.contains("onfocus=")),
        "expected an event-handler injection, got {:?}", payloads
    );
}
#[test]
fn paren_blocked_falls_back_to_backtick_call() {
    let ctx = InjectionContext::Attribute(Some(DelimiterType::DoubleQuote));
    let payloads = synthesize_payloads(&ctx, &['(', ')'], &[], &[], None);
    assert!(! payloads.is_empty());
    assert_obeys_filter(&payloads, &['(', ')']);
    assert!(
        payloads.iter().any(| p | p.contains("alert`1`")),
        "expected a backtick call form, got {:?}", payloads
    );
    assert!(
        payloads.iter().all(| p | ! p.contains("alert(1)")),
        "paren call should have been filtered out"
    );
}
#[test]
fn single_quote_attr_needs_the_quote() {
    let ctx = InjectionContext::Attribute(Some(DelimiterType::SingleQuote));
    let payloads = synthesize_payloads(&ctx, &['\''], &[], &[], None);
    assert!(
        payloads.is_empty(),
        "single-quote attribute with `'` stripped should yield nothing, got {:?}",
        payloads
    );
}
#[test]
fn backtick_js_context_uses_template_interpolation() {
    let ctx = InjectionContext::Javascript(Some(DelimiterType::Backtick));
    let payloads = synthesize_payloads(&ctx, &[], &[], &[], None);
    assert!(
        payloads.iter().any(| p | p.contains("${alert(1)}")),
        "expected `${{alert(1)}}` interpolation, got {:?}", payloads
    );
}
#[test]
fn js_string_context_includes_nested_closer_breakouts() {
    let ctx = InjectionContext::Javascript(Some(DelimiterType::DoubleQuote));
    let payloads = synthesize_payloads(&ctx, &[], &[], &[], None);
    assert!(
        payloads.iter().any(| p | p == "\";alert(1)//"),
        "expected the bare string-close breakout, got {:?}", payloads
    );
    assert!(
        payloads.iter().any(| p | p == "\"]});alert(1)//"),
        "expected the nested array-in-object-in-call breakout, got {:?}", payloads
    );
}
#[test]
fn js_string_context_survives_angle_stripping() {
    let ctx = InjectionContext::Javascript(Some(DelimiterType::SingleQuote));
    let payloads = synthesize_payloads(&ctx, &['<', '>'], &[], &[], None);
    assert!(! payloads.is_empty());
    assert!(
        payloads.iter().any(| p | p.starts_with('\'')),
        "expected a quote-breakout JS payload, got {:?}", payloads
    );
}
#[test]
fn high_confidence_payloads_carry_a_marker() {
    let class = crate::scanning::markers::class_marker();
    let id = crate::scanning::markers::id_marker();
    for ctx in [
        html(),
        InjectionContext::Attribute(Some(DelimiterType::DoubleQuote)),
        InjectionContext::Css(None),
    ] {
        let payloads = synthesize_payloads(&ctx, &[], &[], &[], None);
        assert!(
            payloads.iter().take(3).any(| p | p.contains(class) || p.contains(id)),
            "expected a marker in the lead payloads for {:?}: {:?}", ctx, &
            payloads[..payloads.len().min(3)]
        );
    }
}
#[test]
fn html_lead_payload_is_the_most_reliable_shape() {
    let payloads = synthesize_payloads(&html(), &[], &[], &[], None);
    assert!(
        payloads[0].starts_with("<svg onload=alert(1)"), "unexpected lead payload: {:?}",
        payloads[0]
    );
}
#[test]
fn attribute_url_context_includes_protocol_payload() {
    let ctx = InjectionContext::AttributeUrl(Some(DelimiterType::DoubleQuote));
    let payloads = synthesize_payloads(&ctx, &[], &[], &[], None);
    assert!(
        payloads.iter().any(| p | p.contains("javascript:alert(1)")),
        "expected a javascript: protocol payload, got {:?}", payloads
    );
}
#[test]
fn empty_profile_matches_no_filtering() {
    let payloads = synthesize_payloads(&html(), &[], &[], &[], None);
    assert!(payloads.len() > 5);
}
#[test]
fn escaped_quote_js_context_emits_backslash_breakout() {
    let ctx = InjectionContext::Javascript(Some(DelimiterType::DoubleQuote));
    let plain = synthesize_payloads(&ctx, &[], &[], &[], None);
    assert!(plain.iter().any(| p | p == "\";alert(1)//"));
    assert!(
        ! plain.iter().any(| p | p == "\\\";alert(1)//"),
        "must not emit an escaped breakout without the escaped signal"
    );
    let escaped = synthesize_payloads(&ctx, &[], &[], &['"'], None);
    assert!(
        escaped.iter().any(| p | p == "\\\";alert(1)//"),
        "expected the escaped breakout `\\\";alert(1)//`, got {escaped:?}"
    );
    assert!(
        escaped.iter().any(| p | p == "\\\"]});alert(1)//"),
        "expected a nested escaped breakout"
    );
    assert!(
        ! escaped.iter().any(| p | p == "\"]});alert(1)//"),
        "the inert raw *nested* breakouts must be dropped when the delimiter is escaped \
         (the depth-0 close still comes from the static JS templates)"
    );
    assert!(
        escaped.iter().any(| p | p.contains("</script>")),
        "expected the marker-carrying </script> breakout to survive the cap"
    );
}
#[test]
fn observed_breakout_reaches_shape_beyond_fixed_catalog() {
    let ctx = InjectionContext::Javascript(Some(DelimiterType::DoubleQuote));
    let observed = "\"}]])";
    let with_prefix = synthesize_payloads(&ctx, &[], &[], &[], Some(observed));
    assert_eq!(
        with_prefix.first().map(String::as_str), Some("\"}]]);alert(1)//"),
        "observed breakout must be emitted first, got {with_prefix:?}"
    );
    let without = synthesize_payloads(&ctx, &[], &[], &[], None);
    assert!(
        ! without.iter().any(| p | p == "\"}]]);alert(1)//"),
        "the fixed catalog must not already cover this deep nesting"
    );
}
#[test]
fn observed_breakout_dedups_against_catalog() {
    let ctx = InjectionContext::Javascript(Some(DelimiterType::DoubleQuote));
    let observed = "\"]})";
    let out = synthesize_payloads(&ctx, &[], &[], &[], Some(observed));
    assert_eq!(out.first().map(String::as_str), Some("\"]});alert(1)//"));
    let n = out.iter().filter(|p| *p == "\"]});alert(1)//").count();
    assert_eq!(n, 1, "the coinciding breakout must appear exactly once, got {out:?}");
}
#[test]
fn observed_breakout_escaped_prepends_backslash() {
    let ctx = InjectionContext::Javascript(Some(DelimiterType::DoubleQuote));
    let out = synthesize_payloads(&ctx, &[], &[], &['"'], Some("\"}]])"));
    assert!(
        out.iter().any(| p | p == "\\\"}]]);alert(1)//"),
        "expected backslash-prefixed observed breakout, got {out:?}"
    );
}
#[test]
fn observed_breakout_respects_filter() {
    let ctx = InjectionContext::Javascript(Some(DelimiterType::DoubleQuote));
    let out = synthesize_payloads(&ctx, &[']'], &[], &[], Some("\"}]])"));
    assert_obeys_filter(&out, &[']']);
    assert!(
        ! out.iter().any(| p | p.contains(']')),
        "blocked `]` must not appear in any synthesized payload, got {out:?}"
    );
    assert!(! out.is_empty(), "other payloads must still synthesize");
}
#[test]
fn observed_breakout_none_is_purely_additive() {
    let ctx = InjectionContext::Javascript(Some(DelimiterType::DoubleQuote));
    let out = synthesize_payloads(&ctx, &[], &[], &[], None);
    assert!(out.iter().any(| p | p == "\";alert(1)//"));
    assert!(out.iter().any(| p | p == "\"]});alert(1)//"));
}
/// True when `payload` uses no character the filter strips (survives intact).
fn survives(payload: &str, blocked: &[char]) -> bool {
    panic!("STUB: not implemented");
}
/// True when `payload` carries a construct that executes script.
fn executes(payload: &str) -> bool {
    panic!("STUB: not implemented");
}
fn has_marker(payload: &str, class: &str, id: &str) -> bool {
    panic!("STUB: not implemented");
}
#[derive(Default, Clone, Copy)]
struct Coverage {
    exec: usize,
    verifiable: usize,
}
fn coverage(payloads: &[String], blocked: &[char], class: &str, id: &str) -> Coverage {
    panic!("STUB: not implemented");
}
#[test]
fn synthesis_closes_catalog_coverage_gaps() {
    let class = crate::scanning::markers::class_marker();
    let id = crate::scanning::markers::id_marker();
    let scenarios: &[(&str, InjectionContext, &[char])] = &[
        (
            "attr(\") + strip <>",
            InjectionContext::Attribute(Some(DelimiterType::DoubleQuote)),
            &['<', '>'],
        ),
        (
            "attr(\") + strip ()",
            InjectionContext::Attribute(Some(DelimiterType::DoubleQuote)),
            &['(', ')'],
        ),
        (
            "attr(\") + strip <> ()",
            InjectionContext::Attribute(Some(DelimiterType::DoubleQuote)),
            &['<', '>', '(', ')'],
        ),
        (
            "attr(') + strip <> ()",
            InjectionContext::Attribute(Some(DelimiterType::SingleQuote)),
            &['<', '>', '(', ')'],
        ),
        ("html + strip \"'", InjectionContext::Html(None), &['"', '\'']),
        ("html + strip ()", InjectionContext::Html(None), &['(', ')']),
        (
            "js(') + strip <>",
            InjectionContext::Javascript(Some(DelimiterType::SingleQuote)),
            &['<', '>'],
        ),
        (
            "attrUrl(\") + strip <>",
            InjectionContext::AttributeUrl(Some(DelimiterType::DoubleQuote)),
            &['<', '>'],
        ),
    ];
    let mut total_catalog_verif = 0usize;
    let mut total_netnew_verif = 0usize;
    let mut gaps_closed = 0usize;
    println!(
        "\n{:<26} | catalog(exec/verif) | synth(exec/verif) | net-new verif", "scenario"
    );
    println!("{}", "-".repeat(82));
    for (label, ctx, blocked) in scenarios {
        let mut catalog = crate::scanning::xss_common::generate_dynamic_payloads(ctx);
        catalog.sort();
        catalog.dedup();
        let synth = synthesize_payloads(ctx, blocked, &[], &[], None);
        let catalog_set: std::collections::HashSet<&String> = catalog.iter().collect();
        let synth_only: Vec<String> = synth
            .iter()
            .filter(|p| !catalog_set.contains(*p))
            .cloned()
            .collect();
        let cat = coverage(&catalog, blocked, class, id);
        let syn = coverage(&synth, blocked, class, id);
        let netnew = coverage(&synth_only, blocked, class, id);
        println!(
            "{:<26} | {:>6}/{:<6}      | {:>5}/{:<5}     | {}", label, cat.exec, cat
            .verifiable, syn.exec, syn.verifiable, netnew.verifiable
        );
        total_catalog_verif += cat.verifiable;
        total_netnew_verif += netnew.verifiable;
        if cat.verifiable == 0 && syn.verifiable > 0 {
            gaps_closed += 1;
        }
    }
    println!("{}", "-".repeat(82));
    println!(
        "verifiable payloads — catalog total: {}, net-new from synthesis: {}, complete gaps closed: {}",
        total_catalog_verif, total_netnew_verif, gaps_closed
    );
    assert!(
        gaps_closed > 0,
        "synthesis closed no catalog coverage gaps — expected at least one"
    );
    assert!(
        total_netnew_verif > 0,
        "synthesis added no verifiable payloads beyond the catalog"
    );
}
#[test]
fn synthesis_is_fast_and_bounded() {
    let contexts = [
        InjectionContext::Html(None),
        InjectionContext::Attribute(Some(DelimiterType::DoubleQuote)),
        InjectionContext::Javascript(Some(DelimiterType::SingleQuote)),
        InjectionContext::AttributeUrl(Some(DelimiterType::DoubleQuote)),
        InjectionContext::Css(None),
    ];
    let blocked_sets: &[&[char]] = &[
        &[],
        &['<', '>'],
        &['(', ')'],
        &['<', '>', '(', ')'],
    ];
    let start = std::time::Instant::now();
    let mut produced = 0usize;
    let iterations = 1_000;
    for _ in 0..iterations {
        for ctx in &contexts {
            for blocked in blocked_sets {
                let out = synthesize_payloads(ctx, blocked, &[], &[], None);
                assert!(out.len() <= MAX_SYNTHESIZED);
                produced += out.len();
            }
        }
    }
    let elapsed = start.elapsed();
    let calls = iterations * contexts.len() * blocked_sets.len();
    println!(
        "synthesis perf: {} calls, {} payloads, {:?} ({:.1} ns/call)", calls, produced,
        elapsed, elapsed.as_nanos() as f64 / calls as f64
    );
    assert!(
        elapsed.as_secs() < 5, "synthesis unexpectedly slow: {:?} for {} calls", elapsed,
        calls
    );
}
