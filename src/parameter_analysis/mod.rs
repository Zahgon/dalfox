//! # Parameter Analysis (Stages 1–3)
//!
//! Orchestrates Discovery → Mining → Active Probing to produce a finalized
//! list of reflected parameters with confirmed injection characteristics.
//!
//! ## Stage 3: Active Probing (`active_probe_param`)
//!
//! **Input:** `DiscoveredParams` — parameters from Stages 1-2 with naive
//! special character classification and injection context.
//!
//! **Output:** `ProbedParams` — parameters with:
//! - `valid_specials` / `invalid_specials` actively confirmed via per-char probes
//! - `injection_context` refined from actual response analysis
//! - `pre_encoding` auto-detected (base64, 2base64, 2url, 3url) when `<` is
//!   invalid in naive check but valid after encoding
//!
//! **Side effects:** One batched probe request per parameter that carries
//! every `SPECIAL_PROBE_CHARS` entry between the open/close markers; the
//! reflected segment is scanned to classify each char. Falls back to a
//! per-char fan-out (one request per char) only when the batched probe
//! reflects the markers but strips every special char — a likely WAF
//! tripwire on the dense payload that per-char probes can sidestep. All
//! work runs under `target.workers` semaphore gating.
pub mod discovery;
pub mod mining;
pub use mining::detect_injection_context;
pub use discovery::*;
pub use mining::*;
pub static REQUEST_COUNTER: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(
    0,
);
use crate::cmd::scan::ScanArgs;
use crate::target_parser::Target;
use indicatif::{MultiProgress, ProgressBar, ProgressStyle};
use serde::{Deserialize, Serialize};
use serde_json::{self, Value};
use std::sync::Arc;
use tokio::sync::{Mutex, Semaphore};
/// Parameters after Stage 1 (Discovery) and Stage 2 (Mining).
/// Each `Param` has naive `valid_specials`/`invalid_specials` and a tentative
/// `injection_context`, but `pre_encoding` is still `None`.
pub type DiscoveredParams = Vec<Param>;
/// Parameters after Stage 3 (Active Probing).
/// Each `Param` now carries actively confirmed `valid_specials`/`invalid_specials`,
/// a refined `injection_context`, and auto-detected `pre_encoding`.
pub type ProbedParams = Vec<Param>;
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum Location {
    Query,
    Body,
    JsonBody,
    MultipartBody,
    Header,
    Path,
    Fragment,
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum DelimiterType {
    SingleQuote,
    DoubleQuote,
    /// JavaScript template literal (backtick-quoted string). Distinct from
    /// `'` / `"` because the breakout payload is different — inside a
    /// template literal, `${expr}` evaluates the expression with no need
    /// to escape the surrounding quote.
    Backtick,
    Comment,
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum InjectionContext {
    Html(Option<DelimiterType>),
    Javascript(Option<DelimiterType>),
    Attribute(Option<DelimiterType>),
    AttributeUrl(Option<DelimiterType>),
    Css(Option<DelimiterType>),
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Param {
    pub name: String,
    pub value: String,
    pub location: Location,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub injection_context: Option<InjectionContext>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub valid_specials: Option<Vec<char>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub invalid_specials: Option<Vec<char>>,
    /// Pre-encoding required before injection (e.g. "base64", "2base64").
    /// When set, payloads are pre-encoded before sending and reflection is
    /// checked against the original (decoded) payload.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pre_encoding: Option<String>,
    /// Composable pre-encoding pipeline. Takes precedence over `pre_encoding`
    /// when present. Used for nested encodings that the legacy single-step
    /// field cannot express, e.g. `JsonField{pointer:"/move_url"} → Base64`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pre_encoding_pipeline: Option<crate::encoding::pipeline::EncodingPipeline>,
    /// HTTP-layer parameter name used when the payload must be inserted at a
    /// different name than this `Param.name`. Set when `name` is a synthetic
    /// nested-field display label (e.g. `qs[move_url]`) but the wire-level
    /// substitution targets the parent parameter (`qs`). When `None`, callers
    /// fall back to `name`.
    ///
    /// Currently honored in the `Location::Query` substitution paths
    /// (`build_injected_url`, `active_probe_param`). `Location::Body`,
    /// `Header`, `JsonBody`, `MultipartBody` still substitute by `name`
    /// because nested-field discovery (`infer_nested_pipelines`) only
    /// emits Query params today. Extend those branches before enabling
    /// nested discovery on other locations.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wire_name: Option<String>,
    /// POST target URL resolved from form action attribute.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub form_action_url: Option<String>,
    /// Page URL where the form was discovered (for stored XSS verification).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub form_origin_url: Option<String>,
    /// Framework-specific innerHTML-style sink the marker landed inside
    /// during discovery: `"v-html"`, `"data-bind"`, `"ng-bind-html"`,
    /// `"dangerouslySetInnerHTML"`. When set, the reflection is rendered
    /// as raw HTML by the framework at runtime — entity-encoded
    /// payloads also execute because the browser decodes them at
    /// attribute-value parse time before innerHTML assignment. Used to
    /// upgrade the finding's `inject_type` label so users can tell
    /// framework-sink reflections apart from generic attribute echo.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub framework_sink: Option<String>,
    /// Special characters that reflect back only in *escaped* form — the server
    /// inserts a backslash before them (e.g. `"` → `\"`, the classic
    /// JS-string-escaping filter). Distinct from `valid_specials` (reflected
    /// raw) and `invalid_specials` (stripped/encoded): an escaped quote *is*
    /// present in the response but cannot break out raw, so payload synthesis
    /// uses a backslash-prefixed breakout (`\";…`) instead. Populated by the
    /// quote-escape probe in `active_probe_param` (issue #1072).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub escaped_specials: Option<Vec<char>>,
    /// Exact JS breakout closer computed from the *observed* inline-`<script>`
    /// source between the enclosing script's content start and this parameter's
    /// reflection point (issue #1073 follow-up). For a reflection nested inside
    /// e.g. `foo({ bar: [ "…" ] })` this carries `"]})` — the minimal sequence
    /// that closes the open string and every unbalanced `([{` to reach an
    /// executable statement position. Computed once at detection time (where the
    /// response body is available) via
    /// [`crate::payload::js_breakout::compute_js_breakout`] and consumed by
    /// payload synthesis, which emits the matching breakout *first* (highest
    /// confidence) ahead of the fixed depth-0–3 catalog. `None` when the
    /// reflection is not inside an inline `<script>` body, or when the observed
    /// prefix already sits at statement position (nothing to close) — in which
    /// case synthesis falls back to the fixed catalog exactly as before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub js_breakout: Option<String>,
}
impl Param {
    /// HTTP-level parameter name (parent param when this is a nested-field
    /// virtual param, otherwise `name`).
    pub fn effective_wire_name(&self) -> &str {
        panic!("STUB: not implemented");
    }
}
/// Set of special characters to probe with patterns like: dalfox'<char>dlafox"
/// Order preserved for deterministic output.
pub const SPECIAL_PROBE_CHARS: &[char] = &[
    '/', '\\', '\'', '{', '`', '<', '>', '"', '(', ')', ';', '=', '|', '}', '[', '.',
    ':', ']', '+', ',', '$', '-',
];
/// Skeleton classification helper.
/// Given a response body that already contains the reflection marker (dynamic nonce),
/// return (valid, invalid) special chars based on naive presence detection.
/// TODO:
/// 1. Actively send mutated payloads per character (e.g. dalfox'<c>dlafox")
/// 2. Parse the reflected segment boundaries to avoid false positives
/// 3. Detect normalization (HTML entity encoding, URL encoding) and still treat as "valid"
pub fn classify_special_chars(body: &str) -> (Vec<char>, Vec<char>) {
    panic!("STUB: not implemented");
}
/// Return common encoded variants (HTML entities / numeric) for a character.
/// Used to treat encoded reflection as still valid.
pub fn encoded_variants(c: char) -> Vec<&'static str> {
    panic!("STUB: not implemented");
}
/// Extract segment between first open marker and subsequent close marker
fn extract_reflected_segment(body: &str) -> Option<&str> {
    panic!("STUB: not implemented");
}
/// Send one probe request that injects `payload` into `param`'s location and
/// return the response text combined with any redirect Location header. The
/// payload is sent verbatim — pre-encoding must already be applied by the
/// caller. Returns `None` when the request fails, the server returns a status
/// in `target.ignore_return`, or the body cannot be read.
async fn send_probe_request_for_param(
    client: &reqwest::Client,
    target: &Target,
    param: &Param,
    payload: &str,
) -> Option<String> {
    panic!("STUB: not implemented");
}
/// Check whether a single char `c` is observable in the reflected segment,
/// either as the literal char, one of its HTML/numeric entity variants, or
/// its `%HH` URL-encoded form. Matches the legacy per-char classification.
fn char_reflected_in_segment(segment: &str, c: char) -> bool {
    panic!("STUB: not implemented");
}
/// Active probe for one parameter. Sends a single **batched** probe carrying
/// all `SPECIAL_PROBE_CHARS` between the open/close markers, then classifies
/// each char by inspecting the reflected segment of the response. This
/// replaces the previous per-char fan-out (one request per character) with
/// one request per parameter — the dominant request-count reducer at scan
/// time.
///
/// Sentinels that bracket each quote in the quote-escape probe (issue #1072).
/// Alphanumeric so a character filter won't strip them, and distinct so the
/// reflected slice belonging to each quote is unambiguous. Probe value shape:
/// `OPEN + A + " + B + ' + C + CLOSE`.
const ESC_SENT_A: &str = "eqaq7z";
const ESC_SENT_B: &str = "eqbq7z";
const ESC_SENT_C: &str = "eqcq7z";
const ESC_SENT_D: &str = "eqdq7z";
/// Return the substring of `hay` strictly between the first occurrence of `a`
/// and the next occurrence of `b` after it.
fn slice_between<'a>(hay: &'a str, a: &str, b: &str) -> Option<&'a str> {
    panic!("STUB: not implemented");
}
/// True when `slice` ends with `quote` preceded by an ODD number of
/// backslashes — i.e. the quote is backslash-*escaped* (`\"`), not a real
/// closing quote. An even run (`\\"`, a literal backslash then a real quote)
/// is NOT escaped, so this rejects the doubled-backslash false positive.
fn quote_is_backslash_escaped(slice: &str, quote: char) -> bool {
    panic!("STUB: not implemented");
}
/// Pure classifier for the quote-escape probe. The probe reflects as
/// `A <dq> B <sq> C <bs> D`, where each `<…>` is the (possibly transformed)
/// region for `"`, `'` and a lone `\`. A quote is reported escaped only when
/// (1) the server leaves a backslash RAW (`<bs>` == `\`) — the `\";…` bypass
/// needs our injected `\` to survive; a server that doubles backslashes
/// (`\` → `\\`) would re-escape it and neutralise the breakout — AND (2) the
/// quote came back with an odd-length backslash prefix (genuinely escaped).
fn classify_escaped_quotes(segment: &str) -> Vec<char> {
    panic!("STUB: not implemented");
}
/// The quote-escape probe value: `OPEN + A "B 'C \D + CLOSE`. Sentinels bracket
/// the two quotes and a lone backslash so each reflected region is unambiguous.
fn escape_probe_value() -> String {
    panic!("STUB: not implemented");
}
/// Pure: from a probe response `body`, extract the reflected segment and report
/// which of the `valid` quotes came back backslash-escaped. Returns `None` when
/// the probe didn't reflect (no segment), distinct from an empty vec (reflected
/// but nothing escaped).
fn escaped_quotes_from_response(body: &str, valid: &[char]) -> Option<Vec<char>> {
    panic!("STUB: not implemented");
}
/// Send one quote-escape probe for `param` and classify which valid quotes
/// reflect back backslash-escaped. Returns `None` if the probe didn't reflect.
async fn detect_escaped_quotes_via_probe(
    client: &reqwest::Client,
    target: &Target,
    param: &Param,
    valid: &[char],
    semaphore: &Arc<Semaphore>,
) -> Option<Vec<char>> {
    panic!("STUB: not implemented");
}
/// Coverage safety net: if the batched probe is reflected but **no** char
/// survives in the reflected segment (likely the server's WAF tripped on the
/// dense special-char payload, while individual chars would pass), the
/// function falls back to the legacy per-char loop so payload generators
/// still see an accurate valid/invalid split.
pub async fn active_probe_param(
    target: &Target,
    mut param: Param,
    semaphore: Arc<Semaphore>,
) -> Param {
    panic!("STUB: not implemented");
}
pub async fn analyze_parameters(
    target: &mut Target,
    args: &ScanArgs,
    multi_pb: Option<Arc<MultiProgress>>,
) {
    panic!("STUB: not implemented");
}
/// The `-p name:<type>` label for a param's location, matching the `-p`
/// spec grammar. `Location::Header` resolves to `"cookie"` when the name is one
/// of the target's cookies, else `"header"`. Single source of truth shared by
/// `filter_params` and `ensure_explicit_params`.
fn param_type_label(p: &Param, target: &Target) -> &'static str {
    panic!("STUB: not implemented");
}
fn filter_params(
    params: Vec<Param>,
    param_specs: &[String],
    target: &Target,
) -> Vec<Param> {
    panic!("STUB: not implemented");
}
/// Guarantee that every explicit `-p name:<type>` injection point is present
/// in `params`, synthesizing any that discovery/mining did not seed.
///
/// `-p` is otherwise just a *filter* over discovered params, so a `--skip-*`
/// flag that suppresses the phase which would have seeded a location silently
/// drops the operator's explicit target (the #1044 / #1045 bug class). This is
/// the general guard: a named target is always tested, whatever was skipped.
///
/// Synthesized params carry no `injection_context` (scanning then uses the
/// context-agnostic fallback payloads) and no special-char profile (the active
/// probing stage fills that in). `path` and `fragment` are excluded: path
/// segments are positional (`path_segment_N`, not name-addressable) and
/// fragments are never sent to the server, so neither can be seeded by name.
fn ensure_explicit_params(
    params: &mut Vec<Param>,
    param_specs: &[String],
    target: &Target,
) {
    panic!("STUB: not implemented");
}
#[cfg(test)]
mod tests;
