//! Small server-wide helpers: structured logging, scan-id derivation, cookie
//! parsing, scan-option validation, and the job-retention purge wrapper.
use super::*;
/// Reject scan-option values that are outside the supported range so callers
/// get a precise 400 instead of having the server silently substitute defaults.
pub(crate) fn validate_scan_options(opts: &ScanOptions) -> Result<(), String> {
    panic!("STUB: not implemented");
}
/// Thin wrapper over `crate::job::purge_expired_jobs` that acquires the jobs
/// lock for the caller.
pub(crate) async fn purge_expired_jobs(state: &AppState) {
    panic!("STUB: not implemented");
}
/// Parse an optional numeric query parameter, distinguishing "absent" (→
/// `Ok(None)`, use the default) from "present but unparseable" (→ `Err`).
/// GET /scan used to swallow `?timeout=abc` / `?worker=-5` via
/// `.and_then(|s| s.parse().ok())`, silently dropping the caller's override
/// and running with the default — while `?timeout=0` was correctly rejected.
/// This makes the bad-input handling consistent: a malformed value is a 400,
/// not a silent fallback.
pub(crate) fn parse_num_query<T>(
    params: &HashMap<String, String>,
    key: &str,
) -> Result<Option<T>, String>
where
    T: std::str::FromStr,
{
    panic!("STUB: not implemented");
}
/// Split the server's HTTP-style `Cookie` header value (`a=b; c=d`) into
/// `(name, value)` pairs. Earlier code did a single `split_once('=')` on the
/// whole input, which silently folded `; c=d` into the value of the first
/// pair — `preflight_handler` already used the `;`-split form, so the two
/// endpoints disagreed on what a multi-cookie header meant.
pub(crate) fn split_cookie_pairs(raw: &str) -> Vec<(String, String)> {
    panic!("STUB: not implemented");
}
pub(crate) fn log(state: &AppState, level: &str, message: &str) {
    panic!("STUB: not implemented");
}
