//! Proof-of-concept rendering: `plain` / `curl` / `httpie` / `http-request`
//! POC lines plus the full plain-text finding block (POC header + tree). Split
//! out of `scan.rs` so the rendering logic lives apart from orchestration.
use super::GLOBAL_ENCODERS;
use super::postprocess::extract_context;
use crate::encoding::{
    base64_encode, double_url_encode, html_entity_encode, quadruple_url_encode,
    triple_url_encode, url_encode,
};
use crate::scanning::result::FindingType;
#[allow(dead_code)]
pub(crate) fn build_ast_dom_message(
    description: &str,
    source: &str,
    target_url: &str,
    payload: &str,
) -> String {
    panic!("STUB: not implemented");
}
/// Short label used in the plain POC line so a reader can tell at a glance
/// whether the param lived in the URL, an HTTP header (or cookie jar),
/// the body, or the URL fragment. The `Cookie` header gets its own tag
/// since users typically copy/paste cookie strings rather than raw headers.
fn poc_location_tag(location: &str, param: &str) -> Option<&'static str> {
    panic!("STUB: not implemented");
}
/// Returns true when the wire location is something the POC URL alone
/// can express. Header / Cookie / Body / JsonBody / MultipartBody all
/// require side channels (header, cookie jar, body) so we must NOT
/// synthesize a `?param=payload` query — that historically produced
/// misleading POC URLs like `http://target/?X-Custom-Header=<svg…>` for
/// findings that actually came from header injection.
fn poc_location_in_url(location: &str) -> bool {
    panic!("STUB: not implemented");
}
pub(crate) fn generate_poc(
    result: &crate::scanning::result::Result,
    poc_type: &str,
) -> String {
    panic!("STUB: not implemented");
}
/// Render a runnable `curl` invocation that reproduces the finding.
/// For header / cookie / body locations we emit the matching side-channel
/// flag so copy-pasting actually exercises the same wire request — a plain
/// URL would silently lose the payload.
fn render_curl_poc(
    result: &crate::scanning::result::Result,
    attack_url: &str,
) -> String {
    panic!("STUB: not implemented");
}
/// `httpie` mirror of [`render_curl_poc`].
fn render_httpie_poc(
    result: &crate::scanning::result::Result,
    attack_url: &str,
) -> String {
    panic!("STUB: not implemented");
}
/// Render a single finding as the user-visible "plain" block — POC header
/// line followed by the tree details (Issue / Payload / optional Line /
/// optional Request / optional Response). Always emits ANSI escape codes;
/// the caller decides whether to print as-is or strip via `cprintln!` /
/// `strip_ansi` (e.g. when `--no-color` is in effect).
///
/// Shared by the end-of-scan plain renderer and the mid-scan streaming
/// printer so the two paths can't drift apart and so the same finding
/// isn't emitted twice with different shapes (the old streamer printed
/// just the POC line, then end-of-scan re-emitted POC + tree, leaving
/// users with a duplicated POC URL).
/// Render an informational finding (no payload/parameter): a single tagged
/// summary line plus an evidence sub-line. Cyan in `plain`, uncolored otherwise.
fn render_informational_block(
    result: &crate::scanning::result::Result,
    poc_type: &str,
) -> String {
    panic!("STUB: not implemented");
}
pub(crate) fn render_finding_block(
    result: &crate::scanning::result::Result,
    poc_type: &str,
    include_request: bool,
    include_response: bool,
) -> String {
    panic!("STUB: not implemented");
}
#[cfg(test)]
mod tests;
