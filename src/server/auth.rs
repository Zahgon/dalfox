//! API-key authentication for the HTTP API.
use super::*;
/// Constant-time byte comparison. Returns false for differing lengths
/// without iterating, which leaks length only — never the contents. Used
/// for the API-key check so an attacker can't recover the key byte-by-byte
/// from response-time differences.
pub(crate) fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    panic!("STUB: not implemented");
}
pub(crate) fn check_api_key(state: &AppState, headers: &HeaderMap) -> bool {
    panic!("STUB: not implemented");
}
