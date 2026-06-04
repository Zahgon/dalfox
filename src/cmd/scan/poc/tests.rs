use super::*;
use crate::scanning::result::{FindingType, Result};
fn informational(inject_type: &str) -> Result {
    panic!("STUB: not implemented");
}
#[test]
fn informational_block_plain_is_compact_and_colored() {
    let r = informational("OutdatedComponent");
    let out = render_finding_block(&r, "plain", false, false);
    assert!(out.contains("[INF][OutdatedComponent]"), "{out}");
    assert!(out.contains("https://example.com"));
    assert!(out.contains("jQuery 1.7.2"));
    assert!(out.contains("CVE-2020-11023"));
    assert!(out.contains("\x1b[36m"));
    assert!(! out.contains("[POC]"));
    assert!(! out.contains("Payload:"));
}
#[test]
fn informational_block_non_plain_summary_not_cyan() {
    let r = informational("OutdatedComponent");
    let out = render_finding_block(&r, "curl", false, false);
    assert!(out.contains("[INF][OutdatedComponent]"));
    assert!(
        ! out.contains("\x1b[36m"), "non-plain summary must not be cyan-colored: {out:?}"
    );
}
#[test]
fn informational_block_defaults_tag_when_inject_type_empty() {
    let r = informational("");
    let out = render_finding_block(&r, "plain", false, false);
    assert!(out.contains("[INF][Informational]"), "{out}");
}
