//! Dalfox MCP (Model Context Protocol) integration
//!
//! Exposes MCP tools over stdio when `dalfox mcp` is executed:
//! 1. `scan_with_dalfox`     - Start an asynchronous XSS scan on a single target URL
//! 2. `get_results_dalfox`   - Fetch status/results of a previously started scan (with polling hints)
//! 3. `list_scans_dalfox`    - List all tracked scans with their statuses
//! 4. `cancel_scan_dalfox`   - Cancel a queued or running scan
//! 5. `preflight_dalfox`     - Analyze target without attack payloads (parameter discovery + impact estimate)
//! 6. `delete_scan_dalfox`   - Remove a tracked scan from memory
//!
//! Design goals (minimal blocking server):
//! - In-memory job storage only (no persistence)
//! - Non-blocking scans via `tokio::spawn`
//! - Lean tool schemas (only input params are schematized)
//! - Result output as JSON (string content) to avoid complex schema for findings
//!
//! Example client flow (conceptual):
//!   call_tool(name="scan_with_dalfox", arguments={"target":"https://example.com"})
//!     -> {"scan_id":"<id>","status":"queued"}
//!   call_tool(name="get_results_dalfox", arguments={"scan_id":"<id>"})
//!     -> {"scan_id":"<id>","status":"running"}
//!     -> {"scan_id":"<id>","status":"done","results":[ ... ]}
//!
//! The MCP runtime (stdio JSON-RPC) is provided by the `rmcp` crate.
use std::collections::HashMap;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use rmcp::schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;
use rmcp::{
    ErrorData, handler::server::wrapper::Parameters, model::{CallToolResult, Content},
    tool, tool_handler, tool_router,
};
use crate::{
    cmd::scan::ScanArgs,
    job::{
        AbortOnDrop, JOB_RETENTION_SECS, Job, JobStatus, MAX_DELAY_MS, MAX_TIMEOUT_SECS,
        MAX_WORKERS, has_http_scheme, now_ms, parse_job_status,
        purge_expired_jobs as purge_jobs_map, send_reachability_probe,
        unreachable_error_message,
    },
    parameter_analysis::analyze_parameters,
    scanning::result::{Result as ScanResult, SanitizedResult},
    target_parser::parse_target,
};
thread_local! {
    #[doc = " Per-blocking-thread current_thread runtime. Built lazily on first use"]
    #[doc = " and reused for the lifetime of the worker thread, so the second scan"]
    #[doc = " scheduled onto the same blocking-pool slot doesn't pay"] #[doc =
    " `Builder::new_current_thread().build()` again."] static SCAN_RUNTIME :
    std::cell::RefCell < Option < tokio::runtime::Runtime >> = const {
    std::cell::RefCell::new(None) };
}
/// Run `f` on a current_thread runtime cached in thread-local storage and
/// return its result. The closure receives a borrow of the runtime so
/// callers can issue `block_on`. Returns `None` if runtime construction
/// fails — extremely rare; `tag` is logged to identify the call site.
fn run_on_thread_runtime<F, R>(tag: &str, f: F) -> Option<R>
where
    F: FnOnce(&tokio::runtime::Runtime) -> R,
{
    panic!("STUB: not implemented");
}
/// Transition a non-terminal job into `Error` with the supplied message.
/// Safe to call after panic or runtime-build failure: gated on
/// `!is_terminal()` so it won't clobber a real outcome, and recovers from
/// mutex poisoning by taking the inner guard rather than re-panicking.
fn mark_job_error_sync(
    jobs: &Arc<StdMutex<HashMap<String, Job>>>,
    job_id: &str,
    msg: String,
) {
    panic!("STUB: not implemented");
}
/// Cheap view of a `Job` containing only what a tool response needs. Built
/// while holding the jobs lock so the lock can be released before any
/// JSON serialization or computation runs.
struct JobSnapshot {
    status: JobStatus,
    target_url: String,
    results: Option<Arc<Vec<SanitizedResult>>>,
    progress: crate::job::JobProgress,
    error_message: Option<String>,
    queued_at_ms: i64,
    started_at_ms: Option<i64>,
    finished_at_ms: Option<i64>,
}
/// Render timestamp/duration fields into the given JSON object.
fn write_timestamps(job: &Job, out: &mut serde_json::Map<String, serde_json::Value>) {
    panic!("STUB: not implemented");
}
/// Apply (offset, limit) pagination to a result vector and return the sliced
/// payload plus a descriptor the client can use to request the next page.
///
/// - `offset` past the end yields an empty slice (not an error).
/// - `limit == 0` means "return everything from offset onward".
/// - When `results` is `None` (scan hasn't completed), returns `(None, …)`
///   with `total=0` so the client can distinguish "no findings yet" from
///   "zero findings".
fn paginate_results(
    results: Option<&Vec<SanitizedResult>>,
    offset: usize,
    limit: usize,
) -> (Option<Vec<SanitizedResult>>, serde_json::Value) {
    panic!("STUB: not implemented");
}
/// Minimum interval between consecutive `purge_expired_jobs` sweeps. The
/// retention TTL is measured in hours, so a per-call O(n) scan over every job
/// is wasted work — sweeping at most once a minute keeps the map bounded
/// without paying for it on every tool dispatch.
const PURGE_MIN_INTERVAL_MS: i64 = 60_000;
/// MCP handler state.
#[derive(Clone)]
pub struct DalfoxMcp {
    jobs: Arc<StdMutex<HashMap<String, Job>>>,
    last_purge_ms: Arc<AtomicI64>,
}
impl Default for DalfoxMcp {
    fn default() -> Self {
        panic!("STUB: not implemented");
    }
}
impl DalfoxMcp {
    pub fn new() -> Self {
        panic!("STUB: not implemented");
    }
    fn log(level: &str, msg: &str) {
        panic!("STUB: not implemented");
    }
    /// Run the retention sweep, but at most once per `PURGE_MIN_INTERVAL_MS`.
    /// Retention is measured in hours so coarse-grained sweeping is fine, and
    /// the throttle avoids locking + scanning the whole map on every tool
    /// dispatch under bursty MCP traffic.
    fn purge_expired_jobs(&self) {
        panic!("STUB: not implemented");
    }
    /// Execute a scan job (parameter discovery + scanning) using a fully prepared ScanArgs.
    async fn run_job(&self, scan_id: String, scan_args: Arc<ScanArgs>) {
        panic!("STUB: not implemented");
    }
}
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct ScanWithDalfoxParams {
    /// Target URL to scan for XSS vulnerabilities. Must start with http:// or https://.
    /// Example: "https://example.com/search?q=test"
    pub target: String,
    /// Specific parameters to test. Supports location hints via "name:location" syntax.
    /// Locations: query, body, header, cookie, path, json.
    /// Examples: ["q", "id:query", "user:body", "auth:header"]
    #[serde(default)]
    pub param: Vec<String>,
    /// HTTP method to use for requests (GET, POST, PUT, etc.).
    #[serde(default = "default_method")]
    pub method: String,
    /// Request body data for POST/PUT. Supports form-urlencoded and JSON.
    /// Example: "user=admin&pass=test" or "{\"user\":\"admin\"}"
    #[serde(default)]
    pub data: Option<String>,
    /// Custom HTTP headers. Each entry as "Name: Value".
    /// Example: ["Authorization: Bearer token", "X-Custom: value"]
    #[serde(default)]
    pub headers: Vec<String>,
    /// Cookies to include. Each entry as "name=value".
    /// Example: ["session=abc123", "lang=en"]
    #[serde(default)]
    pub cookies: Vec<String>,
    /// Custom User-Agent header string.
    #[serde(default)]
    pub user_agent: Option<String>,
    /// Encoding strategies to apply to payloads. Available: url, html, base64, 2url, 3url, 4url, none.
    /// Default: ["url", "html"]
    #[serde(default = "default_encoders")]
    pub encoders: Vec<String>,
    /// HTTP request timeout in seconds (1-299). Default: 10
    #[serde(default = "default_timeout")]
    #[schemars(range(min = 1, max = 299))]
    pub timeout: u64,
    /// Delay between requests in milliseconds (0-9999). Default: 0
    #[serde(default)]
    #[schemars(range(max = 9999))]
    pub delay: u64,
    /// Follow HTTP redirects (3xx). Default: false
    #[serde(default)]
    pub follow_redirects: bool,
    /// HTTP/SOCKS proxy URL. Example: "http://127.0.0.1:8080"
    #[serde(default)]
    pub proxy: Option<String>,
    /// Include the raw HTTP request text in each finding for forensic analysis.
    #[serde(default)]
    pub include_request: bool,
    /// Include the raw HTTP response body in each finding for forensic analysis.
    #[serde(default)]
    pub include_response: bool,
    /// Skip parameter mining (DOM and dictionary-based discovery). Default: false
    #[serde(default)]
    pub skip_mining: bool,
    /// Skip initial parameter discovery from HTML. Default: false
    #[serde(default)]
    pub skip_discovery: bool,
    /// Enable deep scan mode for more thorough testing. Default: false
    #[serde(default)]
    pub deep_scan: bool,
    /// Skip AST-based JavaScript analysis. Default: false
    #[serde(default)]
    pub skip_ast_analysis: bool,
    /// Also report outdated / known-vulnerable JS libraries (informational,
    /// CWE-1104, 0 extra requests). Default: false
    #[serde(default)]
    pub detect_outdated_libs: bool,
    /// Blind XSS callback URL (e.g., your Burp Collaborator or interact.sh URL).
    #[serde(default)]
    pub blind_callback_url: Option<String>,
    /// Number of concurrent workers (1-500). Default: 50
    #[serde(default = "default_workers")]
    #[schemars(range(min = 1, max = 500))]
    pub workers: usize,
}
fn default_method() -> String {
    panic!("STUB: not implemented");
}
fn default_encoders() -> Vec<String> {
    panic!("STUB: not implemented");
}
fn default_timeout() -> u64 {
    panic!("STUB: not implemented");
}
fn default_workers() -> usize {
    panic!("STUB: not implemented");
}
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct GetResultsDalfoxParams {
    /// The scan_id returned by scan_with_dalfox when the scan was started.
    pub scan_id: String,
    /// Zero-based index of the first finding to return. Default: 0.
    /// Use with `limit` to page through large result sets.
    #[serde(default)]
    pub offset: usize,
    /// Maximum number of findings to return in this response. Omit or set
    /// to 0 to return all findings from `offset` onward.
    #[serde(default)]
    pub limit: usize,
}
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct ListScansDalfoxParams {
    /// Optional status filter: "queued", "running", "done", "error", or "cancelled". Omit to list all.
    #[serde(default)]
    pub status: Option<String>,
}
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct CancelScanDalfoxParams {
    /// The scan_id of the scan to cancel.
    pub scan_id: String,
}
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct DeleteScanDalfoxParams {
    /// The scan_id of the scan to delete from memory.
    /// The scan must be in a terminal state (done, error, cancelled).
    pub scan_id: String,
}
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct PreflightDalfoxParams {
    /// Target URL to analyze. Must start with http:// or https://.
    pub target: String,
    /// Specific parameters to test. Supports location hints via "name:location" syntax.
    #[serde(default)]
    pub param: Vec<String>,
    /// HTTP method to use. Default: GET
    #[serde(default = "default_method")]
    pub method: String,
    /// Request body data for POST/PUT.
    #[serde(default)]
    pub data: Option<String>,
    /// Custom HTTP headers. Each entry as "Name: Value".
    #[serde(default)]
    pub headers: Vec<String>,
    /// Cookies to include. Each entry as "name=value".
    #[serde(default)]
    pub cookies: Vec<String>,
    /// Custom User-Agent header string.
    #[serde(default)]
    pub user_agent: Option<String>,
    /// HTTP request timeout in seconds (1-299). Default: 10
    #[serde(default = "default_timeout")]
    #[schemars(range(min = 1, max = 299))]
    pub timeout: u64,
    /// HTTP/SOCKS proxy URL.
    #[serde(default)]
    pub proxy: Option<String>,
    /// Follow HTTP redirects. Default: false
    #[serde(default)]
    pub follow_redirects: bool,
    /// Skip parameter mining. Default: false
    #[serde(default)]
    pub skip_mining: bool,
    /// Skip parameter discovery. Default: false
    #[serde(default)]
    pub skip_discovery: bool,
}
#[tool_router]
impl DalfoxMcp {
    /// Start an asynchronous Dalfox XSS scan (returns immediately with scan_id).
    #[tool(
        name = "scan_with_dalfox",
        description = "Start an asynchronous XSS vulnerability scan on a target URL. \
Returns immediately with {scan_id, target, status: \"queued\"}. \
Use get_results_dalfox to poll for results until status is done/error/cancelled. \
Scans for reflected, DOM-based, and stored XSS using parameter analysis, \
payload mutation, and AST-based JavaScript verification. \
Supports custom headers, cookies, POST data, and encoding strategies. \
Final results (via get_results_dalfox) include finding type \
(V=Verified, R=Reflected, A=AST-detected), severity, CWE, payload, and evidence."
    )]
    async fn scan_with_dalfox(
        &self,
        Parameters(params): Parameters<ScanWithDalfoxParams>,
    ) -> Result<CallToolResult, ErrorData> {
        panic!("STUB: not implemented");
    }
    /// Fetch status and (if done) results for a scan.
    #[tool(
        name = "get_results_dalfox",
        description = "Poll scan status and retrieve results by scan_id. \
Returns {scan_id, target, status, results, pagination, progress}. \
Status is one of: queued, running, done, error, cancelled. \
When done, results is an array of findings. Each finding includes: type \
(V=Verified, A=AST-detected, R=Reflected), type_description, inject_type, \
method, param, payload, evidence, cwe, severity, and message_str. \
Use the optional `offset` and `limit` parameters to page through large \
result sets; pagination describes {total, offset, limit, returned, has_more}. \
When status is 'error', includes error_message explaining the failure reason. \
When running/done/cancelled, includes progress: {params_total, params_tested, \
requests_sent, findings_so_far, estimated_completion_pct (0-100), \
suggested_poll_interval_ms (recommended delay before next poll; 0 when done/cancelled)}. \
Call this repeatedly until status is 'done', 'error', or 'cancelled'."
    )]
    async fn get_results_dalfox(
        &self,
        Parameters(params): Parameters<GetResultsDalfoxParams>,
    ) -> Result<CallToolResult, ErrorData> {
        panic!("STUB: not implemented");
    }
    /// List all scans with their current status.
    #[tool(
        name = "list_scans_dalfox",
        description = "List all tracked scans and their statuses. \
Optionally filter by status (queued, running, done, error, cancelled). \
Returns {total, scans} where each scan has: scan_id, target (original URL), \
status, and result_count."
    )]
    async fn list_scans_dalfox(
        &self,
        Parameters(params): Parameters<ListScansDalfoxParams>,
    ) -> Result<CallToolResult, ErrorData> {
        panic!("STUB: not implemented");
    }
    /// Preflight check: discover parameters and estimate scan impact without sending attack payloads.
    #[tool(
        name = "preflight_dalfox",
        description = "Analyze a target URL without sending attack payloads. \
Performs parameter discovery and mining synchronously (no polling needed). \
Returns {target, reachable (bool), method, params_discovered (count), \
estimated_total_requests (int), params: [{name, location, estimated_requests}]}. \
If unreachable, returns reachable=false with error_code. \
Use before scan_with_dalfox to estimate scan impact and verify reachability."
    )]
    async fn preflight_dalfox(
        &self,
        Parameters(params): Parameters<PreflightDalfoxParams>,
    ) -> Result<CallToolResult, ErrorData> {
        panic!("STUB: not implemented");
    }
    /// Cancel a queued or running scan.
    #[tool(
        name = "cancel_scan_dalfox",
        description = "Cancel a scan by scan_id. Returns {scan_id, target, cancelled: true, \
previous_status}. For running scans, the background task stops at the next \
cancellation checkpoint (typically within seconds). \
The job remains in the list with status 'cancelled' so partial results can \
still be retrieved via get_results_dalfox."
    )]
    async fn cancel_scan_dalfox(
        &self,
        Parameters(params): Parameters<CancelScanDalfoxParams>,
    ) -> Result<CallToolResult, ErrorData> {
        panic!("STUB: not implemented");
    }
    /// Delete a scan entry from the in-memory store.
    #[tool(
        name = "delete_scan_dalfox",
        description = "Delete a scan by scan_id, permanently removing it from memory. \
Only terminal scans (done, error, cancelled) can be deleted — a running or \
queued scan must be cancelled first via cancel_scan_dalfox. \
Returns {scan_id, deleted: true, previous_status}. \
Terminal scans are also auto-purged after 1 hour."
    )]
    async fn delete_scan_dalfox(
        &self,
        Parameters(params): Parameters<DeleteScanDalfoxParams>,
    ) -> Result<CallToolResult, ErrorData> {
        panic!("STUB: not implemented");
    }
}
#[tool_handler]
impl rmcp::handler::server::ServerHandler for DalfoxMcp {}
/// Run an MCP (stdio) server exposing Dalfox tools.
/// Blocks until the client disconnects or the process is terminated.
pub async fn run_mcp_server() -> Result<(), Box<dyn std::error::Error>> {
    panic!("STUB: not implemented");
}
#[cfg(test)]
mod tests;
