//! Response serialization, the shared `{code,msg,data}` envelope, and JSONP
//! wrapping. `make_api_response` is the single exit point every handler uses
//! so CORS headers and JSONP behave identically across endpoints.
use super::*;
pub(crate) fn validate_jsonp_callback(cb: &str) -> Option<String> {
    panic!("STUB: not implemented");
}
/// Try to extract a valid JSONP callback from query params. Returns `Some(cb)` if JSONP is
/// enabled and a valid callback name is present; `None` otherwise.
pub(crate) fn extract_jsonp_callback(
    state: &AppState,
    params: &std::collections::HashMap<String, String>,
) -> Option<String> {
    panic!("STUB: not implemented");
}
/// Build the final HTTP response body, applying JSONP wrapping when a valid callback is present.
/// Returns `(content_type_override, body_string)`.  When `jsonp_cb` is `Some`, the body is
/// wrapped as `callback(json);` and the content-type is set to `application/javascript`.
pub(crate) fn build_response_body<T: Serialize>(
    resp: &T,
    jsonp_cb: Option<&str>,
) -> (Option<&'static str>, String) {
    panic!("STUB: not implemented");
}
/// Convenience: build a complete axum response tuple with CORS + optional JSONP.
pub(crate) fn make_api_response<T: Serialize>(
    state: &AppState,
    req_headers: &HeaderMap,
    params: &std::collections::HashMap<String, String>,
    status: StatusCode,
    resp: &T,
) -> (StatusCode, HeaderMap, String) {
    panic!("STUB: not implemented");
}
