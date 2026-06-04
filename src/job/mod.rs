//! Shared job-lifecycle domain for the REST server and MCP runtime.
//!
//! Both interfaces track asynchronous scans in an in-memory `HashMap<String, Job>`
//! with identical requirements: status transitions, progress counters, retention
//! TTL, reachability probing that respects the scan's HTTP config, and bounds
//! validation on scan options. This module owns those pieces so the two
//! interfaces stay in lockstep. It lives at the crate root (rather than under
//! `cmd`) because it is a subsystem shared by `server` and `mcp`, not a command.
use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64};
use serde::{Deserialize, Serialize};
use crate::scanning::result::SanitizedResult;
use crate::target_parser::Target;
/// Status of an asynchronous scan job (used by both REST server and MCP).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum JobStatus {
    Queued,
    Running,
    Done,
    Error,
    Cancelled,
}
impl fmt::Display for JobStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        panic!("STUB: not implemented");
    }
}
/// How long terminal jobs (done/error/cancelled) are retained in memory before
/// being auto-purged. Prevents unbounded growth in long-running processes.
pub const JOB_RETENTION_SECS: i64 = 3600;
/// Maximum HTTP request timeout accepted via scan options (inclusive).
pub const MAX_TIMEOUT_SECS: u64 = 299;
/// Maximum delay-between-requests accepted via scan options (inclusive).
pub const MAX_DELAY_MS: u64 = 9999;
/// Maximum worker count accepted via scan options (inclusive).
pub const MAX_WORKERS: usize = 500;
/// Current unix time in milliseconds (UTC).
pub fn now_ms() -> i64 {
    panic!("STUB: not implemented");
}
/// Parse a lowercase status string back into `JobStatus`. Returns `None` for
/// unknown values so callers can surface a precise error instead of silently
/// matching nothing.
pub fn parse_job_status(s: &str) -> Option<JobStatus> {
    panic!("STUB: not implemented");
}
/// Progress counters shared with a running scan task.
#[derive(Clone, Default)]
pub struct JobProgress {
    pub requests_sent: Arc<AtomicU64>,
    pub findings_so_far: Arc<AtomicU64>,
    pub params_total: Arc<AtomicU32>,
    pub params_tested: Arc<AtomicU32>,
}
/// Single in-memory representation of an asynchronous scan used by both the
/// REST server and the MCP runtime. `callback_url` is only populated by the
/// REST server's webhook feature; MCP leaves it `None`.
#[derive(Clone)]
pub struct Job {
    pub status: JobStatus,
    /// Sanitized findings, wrapped in `Arc` so cloning a Job for outbound
    /// responses is a pointer bump rather than a deep copy of potentially
    /// large raw request/response bodies.
    pub results: Option<Arc<Vec<SanitizedResult>>>,
    pub progress: JobProgress,
    pub cancelled: Arc<AtomicBool>,
    pub error_message: Option<String>,
    /// The original target URL submitted for scanning.
    pub target_url: String,
    /// Optional webhook URL to POST results to. REST-server only.
    pub callback_url: Option<String>,
    /// Unix ms when the scan was enqueued.
    pub queued_at_ms: i64,
    /// Unix ms when the scan transitioned to Running.
    pub started_at_ms: Option<i64>,
    /// Unix ms when the scan reached a terminal state (done/error/cancelled).
    pub finished_at_ms: Option<i64>,
}
impl Job {
    /// Construct a freshly-queued Job for `target_url`, with timestamps and
    /// flags set to their initial "just enqueued" state.
    pub fn new_queued(target_url: String) -> Self {
        panic!("STUB: not implemented");
    }
    pub fn is_terminal(&self) -> bool {
        panic!("STUB: not implemented");
    }
    /// Total elapsed ms from `started_at_ms` to `finished_at_ms` (or now, for
    /// still-running jobs). `None` if the scan never started.
    pub fn duration_ms(&self) -> Option<i64> {
        panic!("STUB: not implemented");
    }
}
/// Remove terminal jobs whose `finished_at_ms` is older than `retention_secs`
/// seconds ago. The caller is expected to hold the jobs map's lock.
pub fn purge_expired_jobs(jobs: &mut HashMap<String, Job>, retention_secs: i64) {
    panic!("STUB: not implemented");
}
/// RAII guard that aborts a background `JoinHandle` on drop, including the
/// panic path. Both the REST server and MCP spawn a small progress-mirroring
/// task that must not outlive `run_scan_job` — without this guard, a panic
/// between the spawn and the manual `abort()` call would leak the task.
pub struct AbortOnDrop<T>(pub tokio::task::JoinHandle<T>);
impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        panic!("STUB: not implemented");
    }
}
/// Send one request mirroring the scan's HTTP configuration (method, headers,
/// cookies, User-Agent, body, proxy, timeout, redirects). Returns true iff a
/// response came back — content/status are not inspected.
///
/// Used by preflight reachability probes so the result reflects what a real
/// scan would see, not what a default reqwest client sees.
/// True when `url` (after trimming) carries an `http`/`https` scheme. The
/// scheme is matched case-insensitively because URI schemes are
/// case-insensitive (RFC 3986 §3.1) and `parse_target` already lowercases the
/// scheme — so `HTTP://x` is a valid target the scanner would otherwise dial.
/// Shared by the REST server (`/scan`, `/preflight`) and the MCP scan/preflight
/// tools so the accepted-target contract is identical everywhere. Allocation-
/// and panic-free (byte-prefix compare, never slices on a char boundary).
pub fn has_http_scheme(url: &str) -> bool {
    panic!("STUB: not implemented");
}
/// The `error_message` recorded when a scan target can't be connected to.
/// Shared by the REST server and MCP so the client-facing string — which
/// callers grep to tell "unreachable" apart from "scanned, no findings" —
/// has a single source of truth. Carries the `CONNECTION_FAILED` code that
/// `/preflight` already returns in its `error_code` field.
pub fn unreachable_error_message() -> String {
    panic!("STUB: not implemented");
}
pub async fn send_reachability_probe(target: &Target) -> bool {
    panic!("STUB: not implemented");
}
#[cfg(test)]
mod tests;
