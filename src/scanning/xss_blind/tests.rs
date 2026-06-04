use super::*;
use axum::{
    Router, body::{Body, to_bytes},
    extract::State, http::{Request, StatusCode},
    response::{Html, IntoResponse},
    routing::{any, get},
};
use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use tokio::sync::Mutex;
use tokio::time::{Duration, sleep};
#[derive(Clone, Debug)]
struct CapturedRequest {
    method: String,
    uri: String,
    headers: HashMap<String, String>,
    body: String,
}
type CaptureState = Arc<Mutex<Vec<CapturedRequest>>>;
async fn capture_handler(
    State(state): State<CaptureState>,
    request: Request<Body>,
) -> impl IntoResponse {
    panic!("STUB: not implemented");
    #[allow(unreachable_code)] loop {}
}
async fn start_capture_server() -> (SocketAddr, CaptureState) {
    panic!("STUB: not implemented");
}
fn make_target(addr: SocketAddr, path: &str) -> Target {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_send_blind_request_query_injects_payload_and_keeps_existing_state() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_send_blind_request_query_appends_when_param_missing() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_send_blind_request_mutates_body_header_and_cookie_targets() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_send_blind_request_unknown_param_type_falls_back_to_default_path() {
    panic!("STUB: not implemented");
}
async fn start_form_server(html: &'static str) -> (SocketAddr, CaptureState) {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_blind_scan_forms_posts_payload_for_same_origin_post_form() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_blind_scan_forms_skips_get_forms() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_blind_scan_forms_skips_cross_origin_action() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_blind_scan_forms_preserves_hidden_csrf_and_skips_hidden_rotation() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_blind_scan_forms_uses_get_to_fetch_even_when_target_is_post() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_blind_scan_forms_overrides_caller_content_type() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_blind_scan_forms_skips_multipart() {
    panic!("STUB: not implemented");
}
#[tokio::test]
async fn test_blind_scanning_sends_requests_for_query_body_header_and_cookie() {
    panic!("STUB: not implemented");
}
