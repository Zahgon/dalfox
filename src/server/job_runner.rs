//! Background scan execution: spawning isolated runtimes, running the scan
//! pipeline, recording terminal state, and firing completion webhooks. Also
//! hosts `hydrate_preflight_target`, shared with the preflight handler.
use super::*;
/// Spawn `run_scan_job` on the blocking pool with full panic / runtime-build
/// isolation. Without this wrapper, a panic inside the spawned task — or a
/// failure to build the inner current-thread runtime — silently drops the
/// `JoinHandle` and leaves the job pinned in `Queued`/`Running` forever.
/// `purge_expired_jobs` only collects terminal jobs, so the orphan also
/// leaks the job slot indefinitely.
pub(crate) fn spawn_scan_task(
    state: AppState,
    job_id: String,
    url: String,
    opts: ScanOptions,
    include_request: bool,
    include_response: bool,
) {
    panic!("STUB: not implemented");
}
/// Best-effort recovery path used when the scan runtime could not be built at
/// all. Builds a tiny one-shot runtime just to update the job map and fire
/// the terminal webhook; if even that fails, the job is unrecoverable from
/// this thread.
fn fail_job_via_fresh_runtime(state: &AppState, job_id: &str, url: &str, msg: String) {
    panic!("STUB: not implemented");
}
/// Transition a non-terminal job into `Error` and fire the terminal webhook
/// if the job had a callback_url. Safe to call even after the job has
/// reached a terminal state (the update is gated on `!is_terminal()`), so
/// panic / cancel races don't clobber a real outcome — and because we only
/// fire the webhook when the transition actually happened, subscribers
/// don't receive duplicate notifications.
///
/// The webhook is dispatched after the jobs lock is released so a slow
/// callback URL can't block concurrent job updates. We use the default
/// reqwest client because the panic / parse-error paths may not have a
/// fully-built target available; this still mirrors the contract that
/// every terminal state fires the webhook (see commit aeb8cdb).
pub(crate) async fn mark_job_error(
    state: &AppState,
    job_id: &str,
    url: &str,
    msg: String,
) {
    panic!("STUB: not implemented");
}
/// Decision made by the run_scan_job preamble after looking up the job.
/// Capturing it in a value type lets us release the jobs lock before any
/// awaits — important because the pre-cancelled path needs to fire a
/// webhook and we don't want to hold the lock across that network call.
enum StartDecision {
    Run { progress: JobProgress, cancel_flag: Arc<std::sync::atomic::AtomicBool> },
    /// Job was cancelled (or its cancel flag set) before the scan task got
    /// a chance to start. Caller must still fire the webhook so subscribers
    /// see a terminal callback for this scan_id.
    PreCancelled { callback_url: Option<String> },
    /// Job was deleted from the map between submission and dispatch.
    Missing,
}
pub(crate) async fn run_scan_job(
    state: AppState,
    job_id: String,
    url: String,
    opts: ScanOptions,
    include_request: bool,
    include_response: bool,
) {
    panic!("STUB: not implemented");
}
/// POST the scan-completion payload to the configured webhook, if any.
///
/// Only `http`/`https` URLs are dialed, which blocks non-network schemes such
/// as `file://`. NOTE: this is *not* a host-based SSRF guard — the callback
/// host is whatever the scan submitter supplied, so loopback, link-local
/// (e.g. cloud metadata at 169.254.169.254), and RFC1918 addresses are all
/// reachable, and the full result JSON is POSTed there. This is inherent to
/// the server being a URL scanner (the scan target itself is unrestricted in
/// the same way), so host filtering is intentionally left to deployment: run
/// `dalfox server` with `--api-key` and appropriate network egress controls
/// when exposing it to untrusted submitters.
///
/// The status string is the same one we put in the response payload
/// (`"done"` / `"cancelled"` / `"error"`) so downstream consumers can branch
/// on it without re-deriving terminal state.
pub(crate) async fn send_terminal_webhook(
    state: &AppState,
    callback_url: Option<String>,
    job_id: &str,
    url: &str,
    status_label: &str,
    results: &[SanitizedResult],
    client: Option<reqwest::Client>,
) {
    panic!("STUB: not implemented");
}
/// Build a hydrated Target from the preflight request options.
pub(crate) fn hydrate_preflight_target(
    target_url: &str,
    opts: &ScanOptions,
    timeout_secs: u64,
) -> Result<crate::target_parser::Target, String> {
    panic!("STUB: not implemented");
}
