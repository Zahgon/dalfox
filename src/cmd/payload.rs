use clap::Args;
use crate::cmd::scan::ScanOutcome;
const KNOWN_SELECTORS: &[&str] = &[
    "event-handlers",
    "useful-tags",
    "payloadbox",
    "portswigger",
    "uri-scheme",
];
/// Manage or inspect payloads (no local flags).
///
/// Note:
/// - The legacy enum-* flags have been removed.
/// - This subcommand currently provides a brief summary only.
/// - Payload selection and application is handled by the scanning engine.
#[derive(Args, Debug, Clone)]
#[command(
    about = "Manage or inspect payloads",
    long_about = "Selectors:\n  - event-handlers: list all DOM event handler attribute names (e.g., onclick, onmouseover)\n  - useful-tags: list useful HTML tag names often used in XSS contexts (e.g., script, img, svg)\n  - payloadbox: fetch and print remote XSS payloads from PayloadBox\n  - portswigger: fetch and print remote XSS payloads from PortSwigger\n  - uri-scheme: print scheme-based XSS payloads (javascript:, data:, etc.)"
)]
pub struct PayloadArgs {
    #[arg(
        value_name = "SELECTOR",
        help = "Payload selector\nAvailable selectors:\n  - event-handlers\n  - useful-tags\n  - payloadbox\n  - portswigger\n  - uri-scheme",
        long_help = "Selector to enumerate payload resources.\nSupported selectors:\n  - event-handlers: print all DOM event handler attribute names (e.g., onclick, onmouseover)\n  - useful-tags: print useful HTML tag names used for XSS payloads (e.g., script, img, svg)\n  - payloadbox: fetch and print remote XSS payloads from PayloadBox\n  - portswigger: fetch and print remote XSS payloads from PortSwigger\n  - uri-scheme: print scheme-based XSS payloads (javascript:, data:, etc.)"
    )]
    pub selector: Option<String>,
}
fn uri_scheme_payloads() -> &'static [&'static str] {
    panic!("STUB: not implemented");
}
fn print_summary() {
    panic!("STUB: not implemented");
}
/// Fetch payloads from a remote provider and print one per line.
/// Returns `true` when initialization (and any printing) finished without an
/// error path being taken; `false` on runtime build failure, fetch failure,
/// or an uninitialized cache. Callers translate this into the CLI exit code.
fn fetch_and_print_remote(provider: &str) -> bool {
    panic!("STUB: not implemented");
}
pub fn run_payload(args: PayloadArgs) -> ScanOutcome {
    panic!("STUB: not implemented");
}
#[cfg(test)]
mod tests;
