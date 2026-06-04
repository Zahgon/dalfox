//! # Scanning (Stages 4–6)
//!
//! Drives payload generation, reflection checking, and DOM verification for
//! each probed parameter. [`run_scanning`] is the orchestrator: it builds the
//! per-parameter jobs (`generate_param_jobs`) and fans them out across
//! `ScanWorkerCtx::scan_param` workers.
//!
//! ## Stage 4: Payload Generation (`generate_param_jobs`)
//! Builds per-parameter payload sets based on `injection_context`, CSP bypass,
//! technology-specific payloads, and WAF bypass mutations/encoders.
//! Output: `ParamPayloadJob` tuples fed into the concurrent scan loop.
//!
//! ## Stage 5: Reflection Check (`ScanWorkerCtx::run_reflection_phase`, see
//! also the `check_reflection` module)
//! Each payload is injected and the response is checked for reflection.
//!
//! ## Stage 6: DOM Verification (`ScanWorkerCtx::run_dom_phase`, see also
//! the `check_dom_verification` module)
//! Reflected payloads are verified for actual DOM evidence to upgrade
//! findings from "R" (Reflected) to "V" (DOM-verified).
pub mod ast_dom_analysis;
pub mod ast_integration;
pub mod check_dom_verification;
pub mod check_reflection;
pub mod js_context_verify;
pub mod light_verify;
pub mod markers;
pub mod result;
pub mod selectors;
pub mod tech_detect;
pub mod url_inject;
pub mod vuln_libs;
pub mod xss_blind;
pub mod xss_common;
use crate::cmd::scan::ScanArgs;
use crate::parameter_analysis::Param;
use crate::scanning::check_dom_verification::check_dom_verification_with_client;
use crate::scanning::check_reflection::check_reflection_with_response;
use crate::scanning::result::FindingType;
use crate::target_parser::Target;
use indicatif::{MultiProgress, ProgressBar, ProgressStyle};
use std::collections::HashSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::time::Duration;
use tokio::sync::{Mutex, RwLock, Semaphore};
/// Maximum number of WAF mutation variants generated per base payload.
/// Prevents payload explosion when WAF bypass mutations are applied.
const MAX_WAF_MUTATION_VARIANTS_PER_PAYLOAD: usize = 3;
/// Build a `with_key("req_per_sec", …)` tracker for an indicatif progress bar.
///
/// `start` is the value of `crate::REQUEST_COUNT` captured at bar creation;
/// the tracker renders `(REQUEST_COUNT - start) / pb.elapsed()` as
/// `XXXX.X req/s` with a fixed-width field so the bar's trailing columns
/// don't jitter as the rate changes magnitude.
///
/// Caveats baked into the displayed value:
///   - `REQUEST_COUNT` is process-global, so when several targets in the
///     same host group scan concurrently the per-target bar reflects the
///     group's combined HTTP rate (which matches the overall bar). This is
///     intentionally a "combined" view — a strictly per-target counter
///     would need plumbing through every HTTP call site.
///   - `{eta}` next to this field is still computed by indicatif from
///     `pos/len` rate, not request rate. In practice ETA still reads
///     sensibly because the bar finishes the moment the inner loop exits.
pub(crate) fn req_per_sec_tracker(
    start: u64,
) -> impl Fn(
    &indicatif::ProgressState,
    &mut dyn std::fmt::Write,
) + Send + Sync + Clone + 'static {
    panic!("STUB: not implemented");
    #[allow(unreachable_code)]
    |_0: &indicatif::ProgressState, _1: &mut dyn std::fmt::Write| {
        panic!("STUB: not implemented")
    }
}
/// Format `delta` requests over `elapsed_secs` as the right-aligned
/// `XXXX.X req/s` field rendered by [`req_per_sec_tracker`]. Extracted as
/// a pure helper so the rate / formatting contract can be tested without
/// constructing an `indicatif::ProgressState`.
///
/// `elapsed_secs <= 0.0` yields `0.0 req/s` (avoids div-by-zero on the
/// first tick before the bar has accumulated any duration).
pub(crate) fn format_req_per_sec(delta: u64, elapsed_secs: f64) -> String {
    panic!("STUB: not implemented");
}
/// A per-parameter work unit for the scan loop: the parameter, its reflection
/// payloads (checked in Stage 5), and its DOM payloads (verified in Stage 6).
pub type ParamPayloadJob = (Param, Vec<String>, Vec<String>);
/// Count how many results in `results` match the `--limit-result-type` filter.
/// Returns `results.len()` when filter is `"all"` (default).
/// `filter` must already be uppercased (normalised once at scan start).
fn count_matching_results(
    results: &[crate::scanning::result::Result],
    filter: &str,
) -> usize {
    panic!("STUB: not implemented");
}
struct FoundParams {
    reflection: HashSet<String>,
    dom: HashSet<String>,
}
/// Label written to `Result.inject_type` for findings produced by the scan
/// loop. Findings under `--sxss` are prefixed so JSON / markdown / plain
/// reports distinguish stored from reflected results — downstream tooling
/// parses this field, so the contract is pinned by `tests::test_inject_type_label_for_sxss`.
fn inject_type_label_for(sxss: bool) -> &'static str {
    panic!("STUB: not implemented");
}
/// True when the payload that produced the finding looks like a
/// client-side template interpolation. `{{` / `}}` is sufficient on its
/// own — Mustache, Handlebars, AngularJS, Vue and Ember all share that
/// delimiter. Used to refine `inject_type` to `*-CSTI` so plain / JSON
/// output makes the framework-injection finding distinguishable from a
/// generic HTML reflection.
fn is_template_shaped_payload(payload: &str) -> bool {
    panic!("STUB: not implemented");
}
/// Map a framework innerHTML-sink directive name (recorded on
/// `Param.framework_sink` during discovery) to the short suffix used in
/// `inject_type`. Anything unrecognised falls back to a generic
/// `-FrameworkSink` so the user still sees the class of finding even if
/// dalfox grows support for a new directive name later.
fn framework_sink_suffix(sink: &str) -> &'static str {
    panic!("STUB: not implemented");
}
/// Refine the base `inject_type` label. Order of precedence:
///   1. `-VHtml` / `-DataBind` / `-NgBindHtml` from a discovered
///      framework innerHTML sink (highest signal — entity-encoded
///      reflections in these attributes still execute).
///   2. `-CSTI` for client-side template payloads (`{{ … }}`).
///   3. base label only.
///
/// Mirrors the SXSS prefixing convention (`sxss-inHTML-VHtml`) so
/// downstream parsers don't have to special-case ordering.
#[cfg(test)]
fn inject_type_for_payload(sxss: bool, payload: &str) -> String {
    inject_type_for_payload_with_sink(sxss, payload, None)
}
fn inject_type_for_payload_with_sink(
    sxss: bool,
    payload: &str,
    framework_sink: Option<&str>,
) -> String {
    panic!("STUB: not implemented");
}
fn reflection_kind_note(
    kind: crate::scanning::check_reflection::ReflectionKind,
) -> &'static str {
    panic!("STUB: not implemented");
}
/// Drop payloads whose raw bytes carry an HTML-structural character the
/// server has been observed to filter (recorded in
/// `Param.invalid_specials` by Stage 3 active probing). Raw `<`/`>` cannot
/// pass through a server-side blocklist that strips those bytes after
/// decoding, so the corresponding payload has no chance to reflect — every
/// HTTP request spent on it is wasted. The encoded variants of the same
/// payload (`%3Csvg%3E`, `&lt;svg&gt;`, multi-URL-encoded forms) carry no
/// raw `<`/`>` themselves and survive this pass, preserving the bypass
/// surface for naive filters that decode only once.
///
/// Conservative on quotes: attribute-breakout payloads intentionally lead
/// with the same delimiter character the surrounding HTML attribute uses,
/// and that delimiter must already be a "valid" special (the server
/// emitted it), so pruning on `"`/`'` would mistakenly drop the very
/// payloads that exploit attribute injection.
fn prune_blocked_raw_angles(
    payloads: Vec<String>,
    invalid_specials: &[char],
) -> Vec<String> {
    panic!("STUB: not implemented");
}
/// Common encoded forms of `<` / `>` we look for when deciding whether a
/// payload depends on angle brackets. A payload that carries any of these
/// forms is hoping the server single-pass-decodes the input — when the
/// server filters `<` after decode (the common case), the bypass fails.
/// Hoisting payloads that carry no angle bracket in any form (event-
/// handler quote-breakouts, protocol-URI payloads) ahead of these
/// angle-dependent variants lets the scanner hit a working payload first
/// and short-circuit the rest of the loop via `reflection_found_locally`.
const ANGLE_ENCODED_NEEDLES_LT: &[&str] = &[
    "%3C",
    "%3c",
    "%253C",
    "%253c",
    "&lt;",
    "&LT;",
    "&#60;",
    "&#x3c;",
    "&#x3C;",
    "&#x003c;",
    "&#x003C;",
];
const ANGLE_ENCODED_NEEDLES_GT: &[&str] = &[
    "%3E",
    "%3e",
    "%253E",
    "%253e",
    "&gt;",
    "&GT;",
    "&#62;",
    "&#x3e;",
    "&#x3E;",
    "&#x003e;",
    "&#x003E;",
];
/// True when the payload carries no `<` or `>` in any of: raw bytes,
/// percent-encoded form (single or double), or HTML entity (named,
/// decimal, hex). Used to hoist angle-free payloads to the front of the
/// payload list when `Param.invalid_specials` flags angle brackets — those
/// payloads (event-handler quote-breakouts, `javascript:` protocol URIs)
/// are the ones that actually reflect through an angle-stripping filter,
/// and the loop's `reflection_found_locally` short-circuit means the
/// first hit zeros out the rest of the budget.
fn payload_is_angle_free(p: &str) -> bool {
    panic!("STUB: not implemented");
}
/// Stable-partition the payload list so payloads that don't depend on
/// `<`/`>` (in any encoded form) come first when active probing has
/// flagged angles as invalid. Pairs with [`prune_blocked_raw_angles`]:
/// pruning kills raw-angle payloads outright, hoisting reorders the
/// remaining list so the angle-free survivors get tested before the
/// encoded-angle variants whose only hope is a naive single-pass-decode
/// filter (rare in practice). Net effect: the first reflection-finding
/// request usually comes from an angle-free payload, the loop short-
/// circuits, and the budget for the param collapses from thousands of
/// requests to dozens.
fn hoist_angle_free_payloads(
    payloads: Vec<String>,
    invalid_specials: &[char],
) -> Vec<String> {
    panic!("STUB: not implemented");
}
fn get_fallback_reflection_payloads(
    args: &ScanArgs,
) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    panic!("STUB: not implemented");
}
fn get_js_breakout_payloads() -> Vec<String> {
    panic!("STUB: not implemented");
}
pub(crate) fn get_dom_payloads(
    param: &Param,
    args: &ScanArgs,
) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    panic!("STUB: not implemented");
}
/// Run AST-based DOM XSS static analysis on the given response HTML.
///
/// Extracts JavaScript blocks, analyses each for DOM XSS flows, performs
/// lightweight runtime verification, and returns any findings.  De-duplicates
/// against `ast_seen` (shared across calls for the same parameter).
async fn run_ast_dom_analysis(
    client: &reqwest::Client,
    target: &Target,
    param: &Param,
    response_text: &str,
    ast_seen: &mut HashSet<String>,
) -> Vec<crate::scanning::result::Result> {
    panic!("STUB: not implemented");
}
fn build_request_text(target: &Target, param: &Param, payload: &str) -> String {
    panic!("STUB: not implemented");
}
fn ast_source_uses_browser_url_surface(source: &str) -> bool {
    panic!("STUB: not implemented");
}
/// Compute the WAF bypass strategy for this scan. Returns `None` when WAF
/// bypass is disabled (`--waf-bypass off`), no WAF was fingerprinted, or the
/// fingerprint set is empty — in which case payload generation skips the
/// mutation / extra-encoder expansion entirely.
fn compute_waf_strategy(
    target: &Target,
    args: &ScanArgs,
) -> Option<crate::waf::bypass::BypassStrategy> {
    panic!("STUB: not implemented");
}
/// Pre-merge the payloads shared across every parameter: CSP-bypass payloads
/// (when CSP was analysed) followed by technology-specific payloads (when a
/// stack was fingerprinted). Built once per scan so [`generate_param_jobs`]
/// can clone the merged set per parameter instead of recomputing it.
fn build_shared_payloads(target: &Target) -> Vec<String> {
    panic!("STUB: not implemented");
}
/// Expand a parameter's base payload set into its WAF-bypass variants,
/// keeping the two bypass axes orthogonal instead of multiplying them.
///
/// Output order (front to back), de-duplicated while preserving first
/// occurrence:
///   1. the originals — cheapest, browser-native; they reflect first so a
///      param whose base shape isn't filtered short-circuits immediately;
///   2. raw structural mutations (`<scr<!---->ipt>`, `<ScRiPt>`, …) — the
///      highest-probability WAF bypass that needs no server-side decode,
///      front-loaded so an actively-blocking WAF surfaces a working bypass
///      before we spend requests on the heavier encoder variants;
///   3. encoder variants of the originals (`%3C…`, fullwidth, zwsp, …) —
///      transport-style evasion that relies on the app decoding the wire
///      bytes back into an executable payload.
///
/// Crucially this does *not* emit `encode(mutate(p))`: cross-encoding a
/// structural mutation buries its bypass under transport encoding and needs
/// both an app-side decode *and* browser tolerance of the mutated shape — a
/// compound condition that rarely lands while costing one request apiece.
/// Skipping it shrinks the per-param request count from `N·(1+m)·(1+k)` to
/// `N·(1+m+k)` with no loss of reach on either axis.
///
/// `stats`, when present, records each generated mutation variant against
/// its `MutationType` for `target_summary.waf.bypass.mutations_applied[]`
/// (counted pre-dedup against the encoder set, matching the prior
/// "did the mutation apply" semantics).
fn expand_waf_payloads(
    base: &[String],
    strategy: &crate::waf::bypass::BypassStrategy,
    stats: Option<&crate::waf::bypass::MutationStats>,
) -> Vec<String> {
    panic!("STUB: not implemented");
}
/// === Stage 4: Payload Generation — build per-parameter payload sets ===
///
/// For each (non-fragment) reflection parameter, build a [`ParamPayloadJob`]
/// of `(param, reflection payloads, DOM payloads)` by applying, in order:
/// context-aware base generation, the shared CSP/tech payloads, WAF bypass
/// mutations + extra encoders, the adaptive angle prune/hoist, and the
/// `--max-payloads-per-param` cap. Returns the jobs plus the total payload
/// count used to size the progress bar (one tick per reflection + DOM
/// payload).
fn generate_param_jobs(
    target: &Target,
    args: &ScanArgs,
    waf_strategy: Option<&crate::waf::bypass::BypassStrategy>,
    shared_payloads: &[String],
) -> (Vec<ParamPayloadJob>, u64) {
    panic!("STUB: not implemented");
}
/// Build the per-target indicatif progress bar (one tick per reflection /
/// DOM payload). Returns `None` when no `MultiProgress` is supplied (quiet /
/// embedded runs), in which case the scan loop simply skips the `inc(1)`
/// calls.
fn build_scan_progress_bar(
    multi_pb: &Option<Arc<MultiProgress>>,
    total_tasks: u64,
    target: &Target,
) -> Option<ProgressBar> {
    panic!("STUB: not implemented");
}
/// Render `pb` in its terminal "done" state and stop it.
///
/// The in-progress style paints the label through a `{wave}` shimmer and has
/// no `{msg}` slot, so a plain `finish_with_message` would never show the
/// completion text. Swap in a compact `{prefix} [elapsed] {msg}` style first:
/// a status glyph (green `✓` / yellow `⚠`), the elapsed time, then the final
/// message — replacing the wave rather than printing alongside it.
pub(crate) fn finish_scan_bar(pb: &ProgressBar, prefix: String, msg: String) {
    panic!("STUB: not implemented");
}
/// Log WAF block statistics gathered during the scan (debug builds only).
fn log_waf_block_stats(target: &Target) {
    panic!("STUB: not implemented");
}
/// Collapse this target's R findings that are already proven by one of its
/// own V findings on the same `(param, inject_type)`, adjusting
/// `findings_count` for any dropped duplicates. Multiple per-param payload
/// variants typically surface the same logical issue twice — keep the
/// strongest evidence and drop weaker R duplicates. See
/// [`collapse_redundant_reflected`] for the target-scoping rationale.
async fn collapse_target_results(
    results: &Arc<Mutex<Vec<crate::scanning::result::Result>>>,
    findings_count: &Arc<AtomicUsize>,
    target: &Target,
) {
    panic!("STUB: not implemented");
}
/// Outcome of a per-parameter scan phase. `Abort` mirrors the pre-refactor
/// `return` out of the worker task: a global `--limit` was reached mid-phase,
/// so the worker stops immediately and drops any results batched so far (the
/// limit is already hit and the scan is winding down). A `break`-style early
/// exit (cancellation) instead yields `Continue`, so later phases run their
/// own cancellation checks and the batched results are still flushed.
enum PhaseFlow {
    Continue,
    Abort,
}
/// Mutable per-parameter state shared across a single worker's probe,
/// reflection, DOM, and HPP phases.
#[derive(Default)]
struct ParamScanState {
    /// Findings batched locally, flushed to the shared vector once at the
    /// end of the worker (one lock acquisition instead of one per finding).
    local_results: Vec<crate::scanning::result::Result>,
    /// AST findings already recorded for this param (dedup key set).
    ast_seen: HashSet<String>,
    /// AST DOM analysis runs at most once per param.
    ast_analysis_done: bool,
    /// Reflection already confirmed for this param locally — skip the
    /// remaining reflection payloads.
    reflection_found_locally: bool,
    /// DOM XSS already confirmed for this param locally — skip the
    /// remaining DOM payloads.
    dom_found_locally: bool,
}
/// Shared, cheaply-clonable context handed to each spawned worker. Every
/// field is an `Arc`/handle, so `clone()` per worker is just a refcount
/// bump (plus a `ProgressBar` clone, itself an `Arc` internally).
#[derive(Clone)]
struct ScanWorkerCtx {
    args: Arc<ScanArgs>,
    target: Arc<Target>,
    client: Arc<reqwest::Client>,
    results: Arc<Mutex<Vec<crate::scanning::result::Result>>>,
    found_params: Arc<RwLock<FoundParams>>,
    findings_count: Arc<AtomicUsize>,
    pb: Option<ProgressBar>,
    overall_pb: Option<Arc<indicatif::ProgressBar>>,
    limit_result_type: Arc<str>,
    cancel: Option<Arc<std::sync::atomic::AtomicBool>>,
    finding_tx: Option<
        tokio::sync::mpsc::UnboundedSender<crate::scanning::result::Result>,
    >,
    semaphore: Arc<Semaphore>,
    /// Live per-parameter completion counter (see `run_scanning`'s
    /// `params_done`). Bumped once per finished parameter worker.
    params_done: Option<Arc<AtomicU32>>,
}
impl ScanWorkerCtx {
    /// True when a cancellation flag was supplied and is now set.
    fn cancelled(&self) -> bool {
        panic!("STUB: not implemented");
    }
    /// True when a global `--limit` was supplied and the running findings
    /// tally has reached it.
    fn limit_reached(&self) -> bool {
        panic!("STUB: not implemented");
    }
    /// Stream a new finding through the channel (if provided) before it is
    /// batched into the shared results — so the CLI can print the full
    /// finding block (POC + Issue + Payload + Line) while the scan is still
    /// running instead of waiting for the end-of-scan flush. The response
    /// body is forwarded so the CLI's `L13:` context line can be extracted
    /// from the actual response; it's dropped from the clone at the receiver
    /// after use. Channel is unbounded but the total payload is bounded by
    /// the (small) finding count.
    fn stream_finding(&self, r: &crate::scanning::result::Result) {
        panic!("STUB: not implemented");
    }
    /// Flush locally-batched findings into the shared results vector with a
    /// single lock acquisition, bumping `findings_count` by the number that
    /// match `--limit-result-type`.
    async fn flush_results(
        &self,
        local_results: &mut Vec<crate::scanning::result::Result>,
    ) {
        panic!("STUB: not implemented");
    }
    /// Scan a single parameter end-to-end: acquire a worker permit, probe
    /// for reflection (running a one-shot AST analysis on the probe
    /// response), then run the reflection, DOM, and HPP phases before
    /// flushing the batched findings.
    async fn scan_param(
        &self,
        param: Param,
        reflection_payloads: Vec<String>,
        dom_payloads: Vec<String>,
    ) {
        panic!("STUB: not implemented");
    }
    /// Stage 0 fast probe: detect whether the param reflects at all before
    /// blasting the full payload set. Runs the sandwich marker probe, a
    /// one-shot AST DOM analysis on the probe response, and a numeric-only
    /// fallback probe (to catch letter-stripping filters). Returns whether
    /// any reflection was observed; AST findings are pushed into `state`.
    async fn probe_param(&self, param: &Param, state: &mut ParamScanState) -> bool {
        panic!("STUB: not implemented");
    }
    /// === Stage 5: Reflection Check ===
    ///
    /// Inject each reflection payload, recording an R (Reflected) finding —
    /// or upgrading to a V (Verified) finding when the reflection response
    /// itself already carries browser-executable DOM evidence (the static V
    /// upgrade). Lazily runs AST analysis if the probe had no usable
    /// response. Returns `Abort` when the global limit was reached mid-loop.
    async fn run_reflection_phase(
        &self,
        param: &Param,
        reflection_payloads: Vec<String>,
        state: &mut ParamScanState,
    ) -> PhaseFlow {
        panic!("STUB: not implemented");
    }
    /// === Stage 6: DOM Verification ===
    ///
    /// Inject each DOM payload and verify actual DOM evidence, recording a V
    /// (Verified) finding on the first hit (one per param). Returns `Abort`
    /// when the global limit was reached mid-loop.
    async fn run_dom_phase(
        &self,
        param: &Param,
        dom_payloads: Vec<String>,
        state: &mut ParamScanState,
    ) -> PhaseFlow {
        panic!("STUB: not implemented");
    }
    /// HPP (HTTP Parameter Pollution) phase: re-test the param with
    /// duplicate-parameter URLs. Only runs for query params under `--hpp`,
    /// uses a small subset of reflection payloads to avoid request
    /// explosion, and records at most one finding per param.
    async fn run_hpp_phase(
        &self,
        param: &Param,
        hpp_payloads: Vec<String>,
        state: &mut ParamScanState,
    ) {
        panic!("STUB: not implemented");
    }
}
#[allow(clippy::too_many_arguments)]
pub async fn run_scanning(
    target: &Target,
    args: Arc<ScanArgs>,
    results: Arc<Mutex<Vec<crate::scanning::result::Result>>>,
    multi_pb: Option<Arc<MultiProgress>>,
    overall_pb: Option<Arc<indicatif::ProgressBar>>,
    findings_count: Arc<AtomicUsize>,
    cancel: Option<Arc<std::sync::atomic::AtomicBool>>,
    finding_tx: Option<
        tokio::sync::mpsc::UnboundedSender<crate::scanning::result::Result>,
    >,
    params_done: Option<Arc<AtomicU32>>,
) {
    panic!("STUB: not implemented");
}
/// Drop Reflected findings on the *current target* that are already covered
/// by a Verified finding on the same `(param, inject_type)` for that same
/// target. Verified and AST findings are preserved.
///
/// Scope is critical: this runs at the end of each target's scan against
/// the shared cross-target results vector. Without scoping, a V finding on
/// one target would silently drop every later R finding on different
/// targets that share the same reflection shape (param + inject_type) —
/// which on benchmarks like xssmaze is the common case.
fn collapse_redundant_reflected(
    results: Vec<crate::scanning::result::Result>,
    target_url: &str,
) -> Vec<crate::scanning::result::Result> {
    panic!("STUB: not implemented");
}
pub use xss_blind::{blind_scan_forms, blind_scanning};
#[cfg(test)]
mod tests;
