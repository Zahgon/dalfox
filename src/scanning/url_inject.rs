//! Shared helpers for constructing injected URLs for reflection / DOM XSS testing.
//!
//! This consolidates logic that previously appeared in multiple modules (reflection checks,
//! scanning orchestration, etc.). Centralizing the transformation avoids subtle divergence
//! (e.g., inconsistent path segment encoding or query param insertion).
//!
//! Notes:
//! - Query parameter injection: replaces existing parameter value or appends when absent.
//! - Path segment injection: parameter name pattern "path_segment_{idx}" where idx is the
//!   zero-based index of the segment in the URL path. Only simple visible encoding is
//!   applied (space, '#', '?', '%') to keep the payload recognizable in PoCs without
//!   breaking path semantics. Additional encoding strategies (full percent-encoding,
//!   unicode escaping) can be layered in higher-level modules if needed.
use crate::parameter_analysis::{Location, Param};
use std::borrow::Cow;
const HEX: &[u8; 16] = b"0123456789ABCDEF";
fn is_hex(byte: u8) -> bool {
    panic!("STUB: not implemented");
}
/// Percent-encode a query component directly into `out`, preserving existing `%XX` sequences.
fn encode_query_component_preserving_pct_into(raw: &str, out: &mut String) {
    panic!("STUB: not implemented");
}
/// Selectively encode a path segment for readability while preserving most characters
/// for exploit clarity. This mirrors prior inline logic (space, '#', '?', '%').
/// If more rigorous encoding is desired, enhance or replace this function centrally.
fn selective_path_segment_encode(raw: &str) -> Cow<'_, str> {
    panic!("STUB: not implemented");
}
/// Resolve the URL where a Query-location param should be probed.
///
/// When `param` was discovered through a `<form action=...>`, its
/// `form_action_url` points at the form's action endpoint — that's the URL
/// hosting the sink, not the page where the `<form>` tag was found. Without
/// this redirection, GET-form scans probe the form-host page (no sink) and
/// produce a false negative even though discovery flagged the field as
/// reflecting at the action URL.
///
/// For non-Query locations and for params without a `form_action_url`, the
/// caller's `target_url` is returned unchanged.
pub fn effective_query_base(target_url: &url::Url, param: &Param) -> url::Url {
    panic!("STUB: not implemented");
}
/// HTTP method that will actually be used to send a payload-bearing
/// request for `param`. Body-bearing locations are always POSTed (see
/// `check_reflection::build_test_request`), independent of the target's
/// own method — so finding metadata should reflect POST, not GET.
pub fn effective_method(target_method: &str, param: &Param) -> String {
    panic!("STUB: not implemented");
}
/// Build a URL string with the given parameter injected/replaced by `injected`.
/// For Location::Query it rewrites or appends the query pair.
/// For Location::Path it replaces the indexed segment derived from param name pattern
/// "path_segment_{idx}". Other locations return the original URL unchanged.
///
/// Returns the new URL as a String. (We return String instead of Url to avoid
/// repeated parse/serialize overhead in hot loops; caller already holds original Url.)
pub fn build_injected_url(base: &url::Url, param: &Param, injected: &str) -> String {
    panic!("STUB: not implemented");
}
/// HPP (HTTP Parameter Pollution) strategy variants.
/// Different server stacks handle duplicate query parameters differently,
/// so we generate multiple HPP variants to increase bypass probability.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HppPosition {
    /// Payload appears as the last duplicate: `?p=safe&p=<payload>`
    /// Effective against: PHP/Apache (uses last), Ruby/Rack (uses last)
    Last,
    /// Payload appears as the first duplicate: `?p=<payload>&p=safe`
    /// Effective against: JSP/Tomcat (uses first), Python/Flask (uses first)
    First,
    /// Payload only, no safe decoy: `?p=<payload>&p=<payload>`
    /// Useful when server concatenates (ASP.NET/IIS joins with comma)
    Both,
}
/// Build an HPP URL variant for a query parameter.
/// Returns the URL with the parameter duplicated according to the given `position`.
/// For non-Query locations, returns `None` (HPP only applies to query params).
pub fn build_hpp_url(
    base: &url::Url,
    param: &Param,
    injected: &str,
    position: HppPosition,
) -> Option<String> {
    panic!("STUB: not implemented");
}
/// Generate all HPP URL variants for a given payload.
/// Returns up to 3 variants (Last, First, Both) for query params, empty vec for others.
pub fn build_hpp_urls(
    base: &url::Url,
    param: &Param,
    injected: &str,
) -> Vec<(String, HppPosition)> {
    panic!("STUB: not implemented");
}
#[cfg(test)]
mod tests;
