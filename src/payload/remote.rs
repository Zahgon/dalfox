use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::Duration;
use reqwest::Client;
use tokio::task::JoinSet;
/// Cache for remote XSS payloads (deduplicated, sorted).
static REMOTE_PAYLOADS: OnceLock<Arc<Vec<String>>> = OnceLock::new();
/// Cache for remote parameter wordlists (deduplicated, sorted).
static REMOTE_WORDS: OnceLock<Arc<Vec<String>>> = OnceLock::new();
/// Default timeout for remote fetch operations.
const DEFAULT_TIMEOUT_SECS: u64 = 15;
static PAYLOAD_PROVIDER_REGISTRY: OnceLock<Mutex<HashMap<String, Vec<String>>>> = OnceLock::new();
static WORDLIST_PROVIDER_REGISTRY: OnceLock<Mutex<HashMap<String, Vec<String>>>> = OnceLock::new();
fn ensure_default_registries() {
    panic!("STUB: not implemented");
}
pub fn register_payload_provider<N: AsRef<str>>(name: N, urls: Vec<String>) {
    panic!("STUB: not implemented");
}
pub fn register_wordlist_provider<N: AsRef<str>>(name: N, urls: Vec<String>) {
    panic!("STUB: not implemented");
}
pub fn list_payload_providers() -> Vec<String> {
    panic!("STUB: not implemented");
}
pub fn list_wordlist_providers() -> Vec<String> {
    panic!("STUB: not implemented");
}
#[derive(Clone, Debug, Default)]
pub struct RemoteFetchOptions {
    pub timeout_secs: Option<u64>,
    pub proxy: Option<String>,
}
/// Build a reqwest Client with the given remote fetch options (timeout, proxy).
fn build_remote_client(
    opts: &RemoteFetchOptions,
) -> Result<Client, Box<dyn std::error::Error>> {
    panic!("STUB: not implemented");
}
/// Initialize and cache remote XSS payloads with explicit options (timeout/proxy).
/// This is idempotent: subsequent calls are no-ops once initialized.
pub async fn init_remote_payloads_with(
    providers: &[String],
    opts: RemoteFetchOptions,
) -> Result<(), Box<dyn std::error::Error>> {
    panic!("STUB: not implemented");
}
/// Initialize and cache remote parameter wordlists with explicit options (timeout/proxy).
/// This is idempotent: subsequent calls are no-ops once initialized.
pub async fn init_remote_wordlists_with(
    providers: &[String],
    opts: RemoteFetchOptions,
) -> Result<(), Box<dyn std::error::Error>> {
    panic!("STUB: not implemented");
}
/// Public API: Initialize and cache remote XSS payloads for the given providers.
/// - providers: case-insensitive tokens such as "portswigger", "payloadbox"
/// - Returns Ok(()) when initialized or already initialized. Never panics.
pub async fn init_remote_payloads(
    providers: &[String],
) -> Result<(), Box<dyn std::error::Error>> {
    panic!("STUB: not implemented");
}
/// Public API: Get a clone of the cached remote XSS payloads (if initialized).
/// Returns None if `init_remote_payloads` has not been called yet.
pub fn get_remote_payloads() -> Option<Arc<Vec<String>>> {
    panic!("STUB: not implemented");
}
/// Public API: Initialize and cache remote parameter wordlists for the given providers.
/// - providers: case-insensitive tokens such as "burp", "assetnote"
/// - Returns Ok(()) when initialized or already initialized. Never panics.
pub async fn init_remote_wordlists(
    providers: &[String],
) -> Result<(), Box<dyn std::error::Error>> {
    panic!("STUB: not implemented");
}
/// Public API: Get a clone of the cached remote parameter words (if initialized).
/// Returns None if `init_remote_wordlists` has not been called yet.
pub fn get_remote_words() -> Option<Arc<Vec<String>>> {
    panic!("STUB: not implemented");
}
/// Helper: Return true if remote payloads have been initialized.
pub fn has_remote_payloads() -> bool {
    panic!("STUB: not implemented");
}
/// Helper: Return true if remote wordlists have been initialized.
pub fn has_remote_wordlists() -> bool {
    panic!("STUB: not implemented");
}
/// Build the list of remote URLs for the given payload providers.
fn collect_payload_provider_urls(providers: &[String]) -> Vec<String> {
    panic!("STUB: not implemented");
}
/// Build the list of remote URLs for the given wordlist providers.
fn collect_wordlist_provider_urls(providers: &[String]) -> Vec<String> {
    panic!("STUB: not implemented");
}
/// Concurrently fetch multiple text endpoints and concatenate their contents.
/// Any individual fetch failure will be logged to stderr and skipped.
async fn fetch_multiple_text_lists(client: &Client, urls: &[String]) -> String {
    panic!("STUB: not implemented");
}
/// Sanitize a blob of text into lines:
/// - split on newlines
/// - trim whitespace
/// - drop empty lines
/// - drop comment lines starting with '#', '//', or ';'
fn sanitize_lines(text: &str) -> Vec<String> {
    panic!("STUB: not implemented");
}
/// Deduplicate and sort lines (case-sensitive).
fn dedup_and_sort(mut lines: Vec<String>) -> Vec<String> {
    panic!("STUB: not implemented");
}
#[cfg(test)]
mod tests;
