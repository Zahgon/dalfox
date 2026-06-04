//! WAF-specific bypass strategies.
//!
//! Each detected WAF type maps to a set of encoding, mutation, and evasion
//! techniques optimized for that particular WAF.
use super::WafType;
/// Types of payload mutations that can be applied for WAF bypass.
///
/// `Display` produces a stable PascalCase name suitable for JSON keys
/// in `target_summary.waf.bypass.mutations_applied[]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MutationType {
    /// Insert HTML comments inside tag names: `<scr<!---->ipt>`
    HtmlCommentSplit,
    /// Tab/newline between tag and attribute: `<img\t\nsrc=x>`
    WhitespaceMutation,
    /// JavaScript comment splitting: `al/**/ert(1)`
    JsCommentSplit,
    /// Backtick instead of parentheses: `` alert`1` ``
    BacktickParens,
    /// Constructor chain: `[].constructor.constructor('alert(1)')()`
    ConstructorChain,
    /// Unicode escapes in JS: `\u0061lert(1)`
    UnicodeJsEscape,
    /// Mixed decimal/hex HTML entities
    MixedHtmlEntities,
    /// Alternating case for HTML tags: `<ScRiPt>`
    CaseAlternation,
    /// Use `/` instead of space between tag and attributes: `<svg/onload=alert(1)>`
    /// Bypasses CRS 941160 regex that expects whitespace before attributes.
    SlashSeparator,
    /// Replace parentheses with HTML entities: `alert&#40;1&#41;`
    /// Bypasses CRS 941370 JS function call detection.
    HtmlEntityParens,
    /// SVG animate/set element execution: `<svg><animate onbegin=alert(1) attributeName=x>`
    /// Bypasses CRS 941110 tag denylist which may not include SVG animation elements.
    SvgAnimateExec,
    /// Exotic whitespace chars (vertical tab 0x0B, form feed 0x0C) between tag and attrs.
    /// Bypasses CRS 941320 tag handler regex that only checks \\s (space/tab/newline).
    ExoticWhitespace,
}
impl std::fmt::Display for MutationType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        panic!("STUB: not implemented");
    }
}
/// Per-target effectiveness telemetry for the WAF bypass pass.
///
/// `variants_generated` records, per `MutationType`, how many distinct
/// payload variants the mutation contributed *for this target*
/// (post-dedup, pre-encoder). It's a "did the mutation even apply"
/// signal — a value of 0 means the strategy declared the mutation but
/// the target's payload set didn't shape-match any of it.
///
/// `bypass_requests` is the total HTTP request count sent under the
/// active bypass strategy, and `bypass_blocks` is the subset that
/// returned a WAF block status (403/406/429/503). The ratio gives a
/// rough "did the bypass help" signal that surfaces alongside the
/// detected WAF in `target_summary.waf.bypass`.
#[derive(Debug, Default)]
pub struct MutationStats {
    pub variants_generated: std::sync::Mutex<
        std::collections::HashMap<MutationType, u64>,
    >,
    pub bypass_requests: std::sync::atomic::AtomicU64,
    pub bypass_blocks: std::sync::atomic::AtomicU64,
}
impl MutationStats {
    pub fn record_variant(&self, m: MutationType) {
        panic!("STUB: not implemented");
    }
    pub fn record_request(&self, blocked: bool) {
        panic!("STUB: not implemented");
    }
    pub fn snapshot(&self) -> MutationStatsSnapshot {
        panic!("STUB: not implemented");
    }
}
/// Plain-data view of `MutationStats` suitable for JSON serialization.
#[derive(Debug, Default, Clone)]
pub struct MutationStatsSnapshot {
    pub variants: std::collections::HashMap<MutationType, u64>,
    pub bypass_requests: u64,
    pub bypass_blocks: u64,
}
/// A bypass strategy composed of extra encoders and payload mutations.
#[derive(Debug, Clone, Default)]
pub struct BypassStrategy {
    /// Extra encoder names to add beyond user-specified ones.
    pub extra_encoders: Vec<String>,
    /// Payload mutations to apply.
    pub mutations: Vec<MutationType>,
    /// Extra delay (ms) hint to avoid rate-limiting WAFs.
    pub extra_delay_hint_ms: u64,
}
/// Get the optimal bypass strategy for a specific WAF type.
pub fn get_bypass_strategy(waf: &WafType) -> BypassStrategy {
    panic!("STUB: not implemented");
}
/// Pick a bypass strategy for `WafType::Unknown(hint)` based on what the
/// detector inferred about the block. Two hint shapes reach here today:
///
///   - `"HTTP <code>"` from `fingerprint_with_probe` when a provocation
///     payload elicited a 403/406/429/503 but no header/body fingerprint
///     matched. The status code carries useful intent: 429/503 means the
///     edge is rate-limiting, 406 is content-type/encoding-driven, 403 is
///     a generic block.
///   - Arbitrary `--force-waf <name>` when the user supplied a name we
///     don't recognize. Falls through to the conservative default.
fn unknown_strategy_for(hint: &str) -> BypassStrategy {
    panic!("STUB: not implemented");
}
/// Merge bypass strategies from multiple detected WAFs into a single combined strategy.
pub fn merge_strategies(waf_types: &[&WafType]) -> BypassStrategy {
    panic!("STUB: not implemented");
}
/// Apply payload mutations to a list of base payloads, generating additional bypass variants.
/// Returns the original payloads plus mutated variants.
///
/// The `max_variants_per_payload` parameter caps how many mutation variants are generated
/// per base payload to prevent payload explosion.
pub fn apply_mutations(
    payloads: &[String],
    mutations: &[MutationType],
    max_variants_per_payload: usize,
) -> Vec<String> {
    panic!("STUB: not implemented");
}
/// Like `apply_mutations` but also returns each output's origin: `None`
/// for the unmodified base payload, `Some(MutationType)` for variants.
///
/// Callers that want to attribute scan outcomes to specific mutations
/// (effectiveness telemetry) consume this; callers that just need the
/// payload list use the shorter `apply_mutations`.
pub fn apply_mutations_tagged(
    payloads: &[String],
    mutations: &[MutationType],
    max_variants_per_payload: usize,
) -> Vec<(String, Option<MutationType>)> {
    panic!("STUB: not implemented");
}
/// Apply a single mutation type to a payload.
fn apply_single_mutation(payload: &str, mutation: &MutationType) -> String {
    panic!("STUB: not implemented");
}
/// JS sinks whose `name(...)` call shape the keyword-call mutations
/// (`backtick_parens`, `constructor_chain`) rewrite. Kept explicit so we
/// only touch real execution sinks and not arbitrary `foo(bar)` text.
/// First match wins, so order is priority-driven.
const CALL_SINK_NAMES: &[&str] = &["alert", "confirm", "prompt", "print", "eval"];
/// Locate the first `<sink>(...)` call in `payload` and return
/// `(name_start, open_paren_idx, close_paren_idx)`. Uses balanced-paren
/// matching from the opening `(` so nested parens in the argument
/// (`alert((1))`, `alert(String(1))`) close correctly. Returns `None`
/// when no known sink call is present or its parens are unbalanced.
fn find_sink_call(payload: &str) -> Option<(usize, usize, usize)> {
    panic!("STUB: not implemented");
}
/// Locate the first HTML tag opening (`<` followed by 2+ ASCII letters,
/// optionally preceded by `/`) and return `(letters_start, letters_len)`.
/// Used by tag-based mutations to operate on any HTML tag rather than a
/// fixed list of hardcoded names.
fn find_first_tag_name(payload: &str) -> Option<(usize, usize)> {
    panic!("STUB: not implemented");
}
/// Locate the first `<TAG SEP ATTR` pattern where SEP is a space or `/`
/// and ATTR is an ASCII identifier. Returns `(tag_lower, sep_index,
/// sep_char)` for the caller to act on. Single-pass over the payload.
fn find_first_tag_attr_break(payload: &str) -> Option<(String, usize, char)> {
    panic!("STUB: not implemented");
}
/// Replace one byte at `idx` in `payload` with `new_char` (ASCII).
/// Caller guarantees `idx` is on an ASCII byte boundary.
fn replace_byte_at(payload: &str, idx: usize, new_char: char) -> String {
    panic!("STUB: not implemented");
}
/// Insert `<!---->` partway through the first HTML tag name encountered.
///
/// Split offset is `min(3, ceil(len/2))` so short tags (`img`, `svg`)
/// split after 2 letters and longer tags (`script`, `iframe`) split
/// after 3 — preserves prior behavior while extending coverage to every
/// HTML tag rather than the original 11-entry literal list.
fn html_comment_split(payload: &str) -> String {
    panic!("STUB: not implemented");
}
/// Pick the alt whitespace char for a `<TAG SEP ATTR` match.
///
/// Covers any HTML tag now (not the original 14-entry literal list).
/// The mapping reproduces prior outputs for the tags that were already
/// covered (svg/body → newline, details/audio → carriage return,
/// everything else → tab) and extends "tab" to every other tag.
fn whitespace_alt_char(tag_lower: &str, sep: char) -> char {
    panic!("STUB: not implemented");
}
/// Replace the space/slash between an HTML tag and its first attribute
/// with a tab/newline/CR (per `whitespace_alt_char`). Mutates the first
/// matching break in the payload.
fn whitespace_mutation(payload: &str) -> String {
    panic!("STUB: not implemented");
}
/// JS sinks worth splitting with `/**/`. Keeping this list explicit
/// (rather than splitting any IDENT) avoids mutating identifiers that
/// just happen to contain a paren — e.g. `class=foo(bar)`.
const JS_SINK_NAMES: &[&str] = &[
    "alert",
    "confirm",
    "prompt",
    "eval",
    "Function",
    "setTimeout",
    "setInterval",
    "fetch",
    "XMLHttpRequest",
    "import",
    "execScript",
];
/// Split a JS sink name with `/**/` partway through, on the first
/// match found in the payload. Split offset is `len/2` (floor) so the
/// two halves each carry a recognizable substring — matches the prior
/// per-name behavior (`al/**/ert`, `con/**/firm`, `pro/**/mpt`, …).
/// Tries `name(` first, then `` name` `` (template-literal call form)
/// so both `alert(1)` and `` alert`1` `` get mutated.
fn js_comment_split(payload: &str) -> String {
    panic!("STUB: not implemented");
}
/// Render the inside of a backtick template literal for a sink-call
/// argument. Bare numbers and simple quoted strings reduce to their raw
/// text (`1` → `` `1` ``, `'XSS'` → `` `XSS` ``); anything else — member
/// access, regex, expressions — is wrapped in `${…}` so it still
/// evaluates (`document.domain` → `` `${document.domain}` ``).
fn backtick_template_body(arg: &str) -> String {
    panic!("STUB: not implemented");
}
/// Replace a sink call's parentheses with a backtick template literal.
/// `alert(1)` → `` alert`1` ``, `alert(document.domain)` →
/// `` alert`${document.domain}` ``, `alert('XSS')` → `` alert`XSS` ``.
/// Generalised over the argument so it fires on real payloads instead of
/// a fixed `alert(1)` / `confirm(1)` table.
fn backtick_parens(payload: &str) -> String {
    panic!("STUB: not implemented");
}
/// Wrap a JS snippet as a string literal, picking a quote char that
/// avoids escaping when possible, falling back to single-quote with the
/// inner single quotes backslash-escaped. Keeps the constructor-chain
/// string valid even when the call argument itself is quoted.
fn wrap_js_string(s: &str) -> String {
    panic!("STUB: not implemented");
}
/// Wrap a sink call in a constructor chain to dodge keyword detection.
/// `alert(1)` → `[].constructor.constructor('alert(1)')()`. Generalised
/// over the argument and quote-aware, so `alert('XSS')` becomes
/// `[].constructor.constructor("alert('XSS')")()` rather than a no-op.
fn constructor_chain(payload: &str) -> String {
    panic!("STUB: not implemented");
}
/// Replace first chars of JS function names with unicode escapes.
/// `alert` → `\u0061lert`
/// JS keywords / globals worth escaping the first letter of as
/// `\u00XX`. Restricted to identifiers a WAF regex is likely to match
/// literally; first match wins so the order is roughly priority-driven.
const JS_ESCAPE_NAMES: &[&str] = &[
    "alert",
    "confirm",
    "prompt",
    "eval",
    "document",
    "window",
    "location",
    "fetch",
    "Function",
    "setTimeout",
    "setInterval",
    "parent",
    "self",
    "top",
];
fn unicode_js_escape(payload: &str) -> String {
    panic!("STUB: not implemented");
}
/// Encode angle brackets with mixed decimal and hex HTML entities.
/// `<` → `&#60;` (decimal), `>` → `&#x3e;` (hex)
fn mixed_html_entities(payload: &str) -> String {
    panic!("STUB: not implemented");
}
/// Replace the space between an HTML tag and its first attribute with
/// `/`. CRS rule 941160 expects whitespace; the slash slips past it
/// while still being a valid attribute separator. No-op when the
/// payload already uses `/` as the separator.
fn slash_separator(payload: &str) -> String {
    panic!("STUB: not implemented");
}
/// Replace parentheses with HTML entities to bypass JS function call detection.
/// `alert(1)` → `alert&#40;1&#41;`
/// Also supports `&lpar;`/`&rpar;` named entities.
fn html_entity_parens(payload: &str) -> String {
    panic!("STUB: not implemented");
}
/// Generate SVG animate element-based execution payload.
/// If the payload contains `<svg onload=X>`, transform to `<svg><animate onbegin=X attributeName=x dur=1s>`
/// For other payloads containing event handlers, wrap in SVG animate.
fn svg_animate_exec(payload: &str) -> String {
    panic!("STUB: not implemented");
}
/// Pick the alt exotic-whitespace char (\x0B vertical tab vs \x0C form
/// feed) for a `<TAG SEP ATTR` match. CRS rule 941320 only checks `\s`
/// (space/tab/newline); both VT and FF slip past it.
///
/// Mapping reproduces prior outputs for the tags previously listed —
/// svg/body/details with a space separator get `\x0C`, slash-separated
/// or any other tag get `\x0B` — and extends `\x0B` to every other tag.
fn exotic_alt_char(tag_lower: &str, sep: char) -> char {
    panic!("STUB: not implemented");
}
/// Replace the separator between an HTML tag and its first attribute
/// with an exotic whitespace char. Mutates only the first match.
fn exotic_whitespace(payload: &str) -> String {
    panic!("STUB: not implemented");
}
/// Alternate the case of HTML tag characters.
/// `<script>` → `<ScRiPt>`, `<img` → `<ImG`
fn case_alternate(payload: &str) -> String {
    panic!("STUB: not implemented");
}
#[cfg(test)]
mod tests;
