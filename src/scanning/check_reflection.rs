//! # Stage 5: Reflection Check
//!
//! Determines whether a specific payload string appears in the HTTP response,
//! accounting for server-side transformations (HTML-entity encoding, URL
//! encoding, etc.).
//!
//! **Input:** `(Param, payload: &str)` — a single parameter + candidate payload.
//!
//! **Output:** `(Option<ReflectionKind>, Option<String>)` — the kind of
//! reflection detected (Raw, HtmlEntityDecoded, UrlDecoded, HtmlThenUrlDecoded)
//! and the response body text. `None` kind means no reflection found.
//!
//! **Side effects:** One HTTP request per call (with rate-limit retry).
//! Applies `pre_encoding` from the `Param` before sending. Checks response
//! against the *raw* (unencoded) payload. Suppresses reflection inside safe
//! tags (textarea, noscript, style, xmp, plaintext, title).
use crate::parameter_analysis::{Location, Param};
use crate::target_parser::Target;
use regex::Regex;
use reqwest::Client;
use std::sync::OnceLock;
use tokio::time::{Duration, sleep};
/// Re-export for callers outside this module (e.g. DOM verification, active probing).
pub use crate::encoding::pre_encoding::apply_pre_encoding;
/// Maximum number of iterative URL-decode passes when building payload variants.
const MAX_URL_DECODE_ITERATIONS: usize = 4;
/// Purely numeric reflection probe. Sent for parameters that showed no
/// reflection with the normal alphanumeric markers, to catch injection
/// points behind letter-stripping filters (e.g. `gsub(/[a-zA-Z]/, "")`),
/// which would erase a normal marker but leave digits intact. Shared with
/// `parameter_analysis::discovery` so both probe paths stay in sync.
pub const NUMERIC_PROBE_MARKER: &str = "90197752";
/// Consecutive WAF block responses (HTTP 403/406/429/503) tolerated before
/// adaptive backoff engages. Below this, blocks are assumed transient.
const WAF_BACKOFF_THRESHOLD: u32 = 3;
/// Maximum exponential-backoff escalation step. Caps the doubling so the
/// raw delay plateaus at `WAF_BACKOFF_BASE_MS << WAF_BACKOFF_MAX_ESCALATION`
/// before the absolute `WAF_BACKOFF_CAP_MS` ceiling is applied.
const WAF_BACKOFF_MAX_ESCALATION: u32 = 4;
/// Base backoff delay (milliseconds), doubled once per escalation step.
const WAF_BACKOFF_BASE_MS: u64 = 2000;
/// Absolute ceiling (milliseconds) on a single adaptive-backoff sleep.
const WAF_BACKOFF_CAP_MS: u64 = 30_000;
/// Check whether *all* occurrences of `payload` in `html` fall inside safe tags
/// (textarea, noscript, style, xmp, plaintext, title).  If the payload appears
/// at least once outside a safe tag, returns `false`.
///
/// Uses a simple tag-stack approach on the raw HTML for reliability, because DOM
/// parsers like `scraper` may normalize text content inside raw-text elements.
/// Find `needle` in `haystack` using ASCII case-insensitive comparison,
/// starting from byte offset `from`. Returns the byte offset of the match.
fn find_ascii_case_insensitive(
    haystack: &[u8],
    needle: &[u8],
    from: usize,
) -> Option<usize> {
    panic!("STUB: not implemented");
}
/// Pre-computed safe tag patterns: (open_tag_prefix, close_tag)
/// e.g. ("textarea" → (b"<textarea", b"</textarea>"))
const SAFE_TAG_PATTERNS: &[(&[u8], &[u8])] = &[
    (b"<textarea", b"</textarea>"),
    (b"<noscript", b"</noscript>"),
    (b"<xmp", b"</xmp>"),
    (b"<plaintext", b"</plaintext>"),
    (b"<title", b"</title>"),
];
fn is_in_safe_context(html: &str, payload: &str) -> bool {
    panic!("STUB: not implemented");
}
/// Round `idx` up to the next UTF-8 char boundary in `s` (or to `s.len()`).
/// Prevents `&s[idx..]` from panicking when `idx` lands inside a multi-byte
/// codepoint — e.g. when a payload contains a full-width character such as
/// `＜` (3 bytes) and we advance by a single byte to find overlapping matches.
#[inline]
fn next_char_boundary(s: &str, mut idx: usize) -> usize {
    panic!("STUB: not implemented");
}
/// Like `is_in_safe_context` but also checks decoded forms of the payload.
/// This catches cases where an encoded payload (URL/HTML-entity) is sent,
/// the server decodes it, and reflects the decoded form inside a safe tag.
fn is_in_safe_context_decoded(html: &str, payload: &str) -> bool {
    panic!("STUB: not implemented");
}
/// True when a path-segment parameter's "reflection" should be ignored because
/// it came from a non-2xx response. Error pages frequently echo the requested
/// URL/path verbatim, producing reflections that don't represent real
/// injection points.
///
/// **Note**: this is the body-less fast path. The full scan-time check uses
/// [`should_suppress_path_reflection_with_body`], which keeps non-2xx
/// findings when the marker reflects outside URL-style attributes — those
/// are genuinely exploitable error-page XSS (e.g. a 404 template that
/// renders the requested URI inside `<td>...</td>`). Retained for legacy
/// tests pinning the conservative status-code-only semantics.
#[cfg(test)]
fn should_suppress_path_reflection(location: &Location, status_code: u16) -> bool {
    matches!(location, Location::Path) && !(200..300).contains(&status_code)
}
/// HTML attributes that carry URL values. Reflections that land *only*
/// inside one of these are noise: browsers parse them as URLs, so an
/// injected `<` doesn't open a tag and the payload can't escape into a
/// script-execution sink. Used by the URL-echo classifier below to keep
/// firing-range-style canonical-link / `<a href>` reflections suppressed
/// while letting `<td>URI</td>` style error-page reflections survive.
const URL_VALUED_ATTRS: &[&[u8]] = &[
    b"href",
    b"src",
    b"action",
    b"formaction",
    b"cite",
    b"data",
    b"manifest",
    b"poster",
    b"srcset",
    b"longdesc",
    b"background",
    b"usemap",
    b"codebase",
    b"profile",
    b"ping",
    b"archive",
];
/// True when every occurrence of `marker` in `html` sits inside an HTML
/// attribute value whose attribute name is URL-valued (see
/// [`URL_VALUED_ATTRS`]). Used to keep generic error-page URL echo
/// suppressed (canonical link, `<a href>`, breadcrumb anchors) while
/// allowing genuine path-XSS sinks — text content, non-URL attribute
/// values, script blocks — to surface.
///
/// Conservative: a single non-URL-attr occurrence flips the result to
/// `false`, since one exploitable sink is enough to keep the finding.
pub(crate) fn marker_reflects_in_url_attr_only(html: &str, marker: &str) -> bool {
    panic!("STUB: not implemented");
}
/// Walk backwards from byte offset `at` looking for the surrounding HTML
/// attribute context. Returns `true` when the byte sits inside a quoted
/// or unquoted attribute value whose attribute name is in
/// [`URL_VALUED_ATTRS`]. Returns `false` for text content (we hit `>`
/// before finding `=`) and for non-URL attributes.
fn occurrence_is_in_url_attr(bytes: &[u8], at: usize) -> bool {
    panic!("STUB: not implemented");
}
/// Body-aware version of [`should_suppress_path_reflection`]. Lets
/// exploitable error-page reflections (404 templates that render the URI
/// in `<td>`, 500 fallbacks that emit `<h1>You searched for X</h1>`,
/// etc.) reach the V/R reporter so users don't lose those true positives.
///
/// Suppresses when, on a non-2xx response:
///   * the body is empty (nothing to classify — preserve legacy conservatism), OR
///   * the raw payload bytes don't appear in the body (only the
///     percent-encoded form is present — browsers render `%3Csvg…%3E`
///     as literal text, no tag is parsed), OR
///   * every raw occurrence sits inside a URL-valued attribute
///     ([`URL_VALUED_ATTRS`]) — canonical link / `<a href>` URL echo.
pub(crate) fn should_suppress_path_reflection_with_body(
    location: &Location,
    status_code: u16,
    body: &str,
    payload: &str,
) -> bool {
    panic!("STUB: not implemented");
}
/// Find every `<script>...</script>` byte range in `html`. Used by the
/// safe-context heuristic for entity-encoded reflections.
fn script_block_ranges(html: &str) -> Vec<(usize, usize)> {
    panic!("STUB: not implemented");
}
/// Helper: every occurrence of `needle` in `haystack` falls inside one of the
/// supplied byte ranges.
fn all_occurrences_in_ranges(
    haystack: &str,
    needle: &str,
    ranges: &[(usize, usize)],
) -> bool {
    panic!("STUB: not implemented");
}
/// True when the payload is reflected only inside `<script>...</script>` blocks
/// (either as raw bytes or via HTML-entity encoding such as `&lt;` for `<`)
/// AND the parsed JS introduces no sink call within the payload's byte range.
/// Such reflections render as inert JavaScript text (e.g. `var x = '&#x27;…'`
/// or `var x = "&lt;img onerror=alert(1)>"`) and are not exploitable, so they
/// should not be reported as Reflected.
fn is_payload_inert_in_scripts(html: &str, payload: &str) -> bool {
    panic!("STUB: not implemented");
}
static ENTITY_REGEX: OnceLock<Regex> = OnceLock::new();
static NAMED_ENTITY_REGEX: OnceLock<Regex> = OnceLock::new();
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReflectionKind {
    Raw,
    HtmlEntityDecoded,
    UrlDecoded,
    HtmlThenUrlDecoded,
}
/// Decode a subset of HTML entities (numeric dec & hex) for reflection normalization.
/// Examples:
///   "&#x3c;script&#x3e;" -> "<script>"
///   "&#60;alert(1)&#62;"  -> "<alert(1)>"
fn decode_html_entities(input: &str) -> String {
    panic!("STUB: not implemented");
}
/// Decode form-style URL-encoded text where spaces may be preserved as '+'.
/// This is intentionally narrow and only used for reflection normalization.
fn decode_form_urlencoded_like(input: &str) -> Option<String> {
    panic!("STUB: not implemented");
}
fn payload_variants(payload: &str) -> Vec<String> {
    panic!("STUB: not implemented");
}
/// Returns true when at least one occurrence of a payload variant (raw or
/// HTML-entity-decoded form) sits inside a context where HTML entity
/// escaping is *not* sufficient to neutralize the injection — namely
/// `<script>` / `<style>` raw-text content or an HTML event-handler
/// attribute (`on*=…`). When this returns `false`, the entity-escaped
/// reflection is safe by construction and can be suppressed.
fn html_entity_reflection_in_unsafe_context(html: &str, variants: &[String]) -> bool {
    panic!("STUB: not implemented");
}
/// True when every HTML-significant character (`<`, `>`, `"`, `'`) in the
/// payload is already represented as an HTML entity reference. Such payloads
/// reflected verbatim are inert in HTML body / regular-attribute contexts —
/// the browser decodes the entities into text characters rather than
/// re-parsing them as markup, so no element or attribute boundary is
/// crossed. Returns `false` when the payload carries any raw structural
/// character (which would be exploitable on reflection).
fn payload_is_fully_entity_encoded(payload: &str) -> bool {
    panic!("STUB: not implemented");
}
/// True when the payload carries no raw structural HTML characters
/// (`<`, `>`, `"`, `'`) but does contain at least one ASCII-fullwidth
/// codepoint (U+FF01-U+FF5E). Output of the `unicode` adaptive encoder.
/// Reflected verbatim such payloads are inert in every browser context:
/// fullwidth codepoints are distinct Unicode characters, never normalized
/// to ASCII by the HTML, JS, CSS, or URL parsers, so they cannot start a
/// tag, break an attribute, or form an executable URL scheme.
fn payload_is_fully_fullwidth_encoded(payload: &str) -> bool {
    panic!("STUB: not implemented");
}
/// True when the payload carries no raw structural HTML characters
/// (`<`, `>`, `"`, `'`) and URL-decoding actually transforms it. Such
/// payloads reflected verbatim are inert in HTML body, non-URL attribute,
/// `<script>`, `<style>`, and event-handler contexts — none of those
/// parsers percent-decode their content. The one remaining execution path
/// (URL-valued attributes navigating to an executable scheme) is handled
/// separately by [`url_encoded_payload_reflects_in_unsafe_url_context`].
fn payload_is_fully_url_encoded(payload: &str) -> bool {
    panic!("STUB: not implemented");
}
/// True when a percent-encoded payload that decodes to a JS-executable URL
/// scheme (`javascript:`, `data:text/html`, `data:image/svg`, `vbscript:`)
/// is reflected inside at least one URL-valued attribute. URL attributes
/// are the one context where browsers percent-decode the value (when
/// parsing the URL), so a dangerous decoded scheme there is exploitable
/// on navigation. Other contexts (body, non-URL attr, script, style,
/// event-handler) never decode percent encoding, so they remain safe.
fn url_encoded_payload_reflects_in_unsafe_url_context(
    html: &str,
    payload: &str,
) -> bool {
    panic!("STUB: not implemented");
}
/// Determine if payload is reflected in any normalization variant.
pub(crate) fn classify_reflection(
    resp_text: &str,
    payload: &str,
) -> Option<ReflectionKind> {
    panic!("STUB: not implemented");
}
/// True when the payload embeds a Dalfox marker (class/id, dynamic or
/// legacy) and that marker appears in `resp_text` only after ASCII
/// case-folding. Used as a last-chance reflection signal for servers
/// that uppercase / lowercase every reflected byte (xssmaze
/// `obfuscation/level2`, `casemanip/level3`) where every other variant
/// check still produces a byte-exact mismatch.
///
/// The fallback intentionally returns `false` whenever any carried
/// marker is already present in `resp_text` under exact case: the
/// standard reflection-variant paths above will have already fired (or
/// can be reached by callers via `has_marker_evidence`) and we should
/// not double-classify the same response as a case-folded reflection.
fn marker_case_fold_reflected(resp_text: &str, payload: &str) -> bool {
    panic!("STUB: not implemented");
}
/// True iff `needle` appears in `haystack` under ASCII case-fold,
/// without allocating a lowercased copy of either string.
fn ascii_ci_contains(haystack: &str, needle: &str) -> bool {
    panic!("STUB: not implemented");
}
/// Resolve SXSS check URLs with priority:
/// 1. --sxss-url (explicit) -> single URL
/// 2. param.form_origin_url -> page where form was discovered
/// 3. param.form_action_url -> form action (GET to check stored output)
/// 4. target.url -> fallback
///
/// Deduplicates URLs to avoid redundant checks.
pub(crate) fn resolve_sxss_check_urls(
    target: &Target,
    param: &Param,
    args: &crate::cmd::scan::ScanArgs,
) -> Vec<url::Url> {
    panic!("STUB: not implemented");
}
async fn fetch_injection_response(
    target: &Target,
    param: &Param,
    payload: &str,
    args: &crate::cmd::scan::ScanArgs,
) -> Option<String> {
    panic!("STUB: not implemented");
}
async fn fetch_injection_response_with_client(
    client: &Client,
    target: &Target,
    param: &Param,
    payload: &str,
    args: &crate::cmd::scan::ScanArgs,
) -> Option<String> {
    panic!("STUB: not implemented");
}
/// Inject `payload`, then classify reflection in the response.
///
/// Pass `Some(client)` to reuse a pooled HTTP client (MCP / REST runners);
/// pass `None` on the CLI path to build a default client per request from
/// the target. Returns the reflection kind (suppressed to `None` when the
/// match lands only in a known-safe context) together with the response
/// body, or `(None, None)` when no response was obtained.
pub async fn check_reflection_with_response(
    client: Option<&Client>,
    target: &Target,
    param: &Param,
    payload: &str,
    args: &crate::cmd::scan::ScanArgs,
) -> (Option<ReflectionKind>, Option<String>) {
    panic!("STUB: not implemented");
}
/// Test-only convenience wrapper over [`check_reflection_with_response`]:
/// discards the body and reports only whether a (non-safe-context) reflection
/// was found, always building a default client. Production code calls
/// [`check_reflection_with_response`] directly with a pooled client.
#[cfg(test)]
async fn check_reflection(
    target: &Target,
    param: &Param,
    payload: &str,
    args: &crate::cmd::scan::ScanArgs,
) -> bool {
    check_reflection_with_response(None, target, param, payload, args).await.0.is_some()
}
/// HPP reflection check: send a request using a pre-built HPP URL (with duplicate params)
/// and check if the payload is reflected in the response.
pub async fn check_reflection_with_hpp_url(
    client: &Client,
    target: &Target,
    _param: &Param,
    payload: &str,
    hpp_url: &str,
    args: &crate::cmd::scan::ScanArgs,
) -> (Option<ReflectionKind>, Option<String>) {
    panic!("STUB: not implemented");
}
#[cfg(test)]
mod tests;
