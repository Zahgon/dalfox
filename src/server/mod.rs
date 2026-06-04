//! HTTP API server for dalfox. The module is split into focused submodules:
//!
//! - [`types`] — request/response payloads and [`ServerArgs`]/`AppState`.
//! - [`auth`] — API-key authentication.
//! - [`cors`] — CORS response-header construction.
//! - [`response`] — the shared `{code,msg,data}` envelope + JSONP wrapping.
//! - [`util`] — logging, scan-id, cookie parsing, option validation, purge.
//! - [`job_runner`] — background scan execution and completion webhooks.
//! - [`handlers`] — the axum route handlers.
//!
//! The imports below are re-exported (`pub(crate) use`) so every submodule can
//! pull a single consistent name set in via `use super::*`, and the test module
//! keeps resolving everything through `use super::*` unchanged.
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use axum::{Router, routing::{get, options, post}};
use tokio::sync::Mutex;
pub(crate) use axum::{
    Json, extract::{Path, Query, State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
};
pub(crate) use clap::Args;
pub(crate) use serde::{Deserialize, Serialize};
pub(crate) use crate::cmd::scan::ScanArgs;
pub(crate) use crate::job::{
    AbortOnDrop, JOB_RETENTION_SECS, Job, JobProgress, JobStatus, MAX_DELAY_MS,
    MAX_TIMEOUT_SECS, MAX_WORKERS, has_http_scheme, now_ms, parse_job_status,
    purge_expired_jobs as purge_jobs_map, send_reachability_probe,
    unreachable_error_message,
};
pub(crate) use crate::parameter_analysis::analyze_parameters;
pub(crate) use crate::scanning::result::{Result as ScanResult, SanitizedResult};
pub(crate) use crate::target_parser::parse_target;
mod auth;
mod cors;
mod handlers;
mod job_runner;
mod response;
mod types;
mod util;
pub use types::ServerArgs;
pub(crate) use auth::*;
pub(crate) use cors::*;
pub(crate) use handlers::*;
pub(crate) use job_runner::*;
pub(crate) use response::*;
pub(crate) use types::*;
pub(crate) use util::*;
pub async fn run_server(args: ServerArgs) {
    panic!("STUB: not implemented");
}
#[cfg(test)]
mod tests;
