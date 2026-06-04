//! # Stage 1: Discovery
//!
//! Identifies which parameters reflect user input in the HTTP response.
//!
//! **Input:** `Target` (URL, method, headers, cookies) + `ScanArgs` flags.
//!
//! **Output:** Appends `Param` entries to the shared `reflection_params` list.
//! Each `Param` carries:
//! - `name`, `value`, `location` (Query/Body/Header/Path/Fragment)
//! - `valid_specials` / `invalid_specials` — **naive** classification based on
//!   whether the character already appears in the response body (not yet
//!   actively probed).
//! - `injection_context` — **naive** guess from surrounding HTML/JS context.
//! - `pre_encoding` — `None` at this stage (set later in Stage 3).
//!
//! **Side effects:** HTTP requests (one per parameter per location type).
//! Respects `--skip-discovery`, `--skip-reflection-header`, etc.
use crate::cmd::scan::ScanArgs;
use crate::parameter_analysis::{
    Location, Param, classify_special_chars, detect_injection_context, detect_js_breakout,
};
use crate::scanning::url_inject::build_injected_url;
use crate::target_parser::Target;
use scraper;
use std::sync::{Arc, OnceLock};
use tokio::sync::{Mutex, Semaphore};
use tokio::time::{Duration, sleep};
use crate::scanning::selectors;
/// Cached regex for detecting JSON.stringify patterns in JavaScript source.
fn json_stringify_regex() -> &'static regex::Regex {
    panic!("STUB: not implemented");
}
/// Cached regex for extracting key names from JSON-like object literals.
fn json_key_regex() -> &'static regex::Regex {
    panic!("STUB: not implemented");
}
/// Names the operator explicitly targeted with `-p name:<wanted>` (e.g.
/// `-p Referer:header`, `-p sid:cookie`, `-p file:multipart`). These are
/// explicit injection points, so callers probe them even when the matching
/// `--skip-reflection-*` sweep (or the mining phase) is disabled — mirroring
/// how `-d` body params are honored under `--skip-mining`.
pub(crate) fn explicit_param_names(param_specs: &[String], wanted: &str) -> Vec<String> {
    panic!("STUB: not implemented");
}
pub async fn check_discovery(
    target: &mut Target,
    args: &ScanArgs,
    reflection_params: Arc<Mutex<Vec<Param>>>,
    semaphore: Arc<Semaphore>,
) {
    panic!("STUB: not implemented");
}
/// Collapse duplicate `Param` entries that share the same identity
/// (name, location, effective wire name, pre-encoding pipeline). When
/// two entries describe the same wire slot, merge their metadata in
/// place: keep the entry with the richer `injection_context` /
/// `valid_specials` / `invalid_specials` / `framework_sink`, and union
/// the special-character sets so later payload generation sees the
/// widest valid surface either probe observed.
///
/// `(name, location, effective_wire_name, pre_encoding_pipeline)` is
/// the smallest set of fields that meaningfully distinguishes one
/// injection point from another at scan time — same name in a query
/// vs body slot is two different sinks, but two pushes of `?query=`
/// from the URL and from a `<form>` echo are not.
pub(crate) fn dedupe_reflection_params(params: &mut Vec<Param>) {
    panic!("STUB: not implemented");
}
fn merge_char_sets(a: Option<Vec<char>>, b: Option<Vec<char>>) -> Option<Vec<char>> {
    panic!("STUB: not implemented");
}
fn intersect_char_sets(a: Option<Vec<char>>, b: Option<Vec<char>>) -> Option<Vec<char>> {
    panic!("STUB: not implemented");
}
/// Extract parameters from URL hash fragments for AST DOM-XSS analysis
/// correlation.
///
/// Handles two formats:
/// - SPA routing: `#/path?key=value&key2=value2`
/// - Simple fragments: `#key=value&key2=value2`
///
/// No HTTP requests are needed — fragments are client-side only — and
/// the run_scanning loop now skips `Location::Fragment` params for
/// reflection probes (HTTP servers never see the fragment) to avoid the
/// "discovered but never fuzzed" phantom that dogfood surfaced. The
/// params still get registered so the AST DOM analyzer can correlate a
/// `location.hash`-source finding with the user-supplied key.
pub async fn check_fragment_discovery(
    target: &Target,
    reflection_params: Arc<Mutex<Vec<Param>>>,
) {
    panic!("STUB: not implemented");
}
pub async fn check_query_discovery(
    target: &Target,
    reflection_params: Arc<Mutex<Vec<Param>>>,
    semaphore: Arc<Semaphore>,
) {
    panic!("STUB: not implemented");
}
/// Common HTTP headers to proactively test for reflection,
/// even when they are not explicitly provided by the user.
const COMMON_PROBE_HEADERS: &[&str] = &[
    "Referer",
    "User-Agent",
    "Accept",
    "Accept-Language",
    "Authorization",
    "Cookie",
    "X-Forwarded-For",
    "X-Forwarded-Host",
    "X-Custom-Header",
    "X-Debug",
    "Origin",
];
/// Differential probe to detect "blanket header echo" sites — printenv /
/// phpinfo-style endpoints (e.g. xss-quiz.int21h.jp) that render every
/// incoming header value back into the response. Without this guard,
/// each entry in [`COMMON_PROBE_HEADERS`] turns into an independent
/// reflection finding with identical payloads, drowning out actual
/// signal. We send one request with a header whose name is
/// guaranteed-unused (so no legitimate code path looks for it): if the
/// marker still reflects, the site echoes everything header-shaped,
/// and we should skip the default probe list.
///
/// User-supplied headers (`target.headers`) are NOT suppressed — the
/// user explicitly opted into testing those, and their findings remain
/// useful for narrowing a stored-XSS / cookie-injection vector.
async fn detect_blanket_header_echo(target: &Target) -> bool {
    panic!("STUB: not implemented");
}
pub async fn check_header_discovery(
    target: &Target,
    args: &ScanArgs,
    reflection_params: Arc<Mutex<Vec<Param>>>,
    semaphore: Arc<Semaphore>,
) {
    panic!("STUB: not implemented");
}
/// Discover reflections in path segments by replacing each segment with the test marker
pub async fn check_path_discovery(
    target: &Target,
    reflection_params: Arc<Mutex<Vec<Param>>>,
    semaphore: Arc<Semaphore>,
) {
    panic!("STUB: not implemented");
}
pub async fn check_cookie_discovery(
    target: &Target,
    args: &ScanArgs,
    reflection_params: Arc<Mutex<Vec<Param>>>,
    semaphore: Arc<Semaphore>,
) {
    panic!("STUB: not implemented");
}
/// Discover POST form parameters by parsing HTML forms from the GET response.
pub async fn check_form_discovery(
    target: &Target,
    reflection_params: Arc<Mutex<Vec<Param>>>,
    semaphore: Arc<Semaphore>,
) {
    panic!("STUB: not implemented");
}
#[cfg(test)]
mod tests;
