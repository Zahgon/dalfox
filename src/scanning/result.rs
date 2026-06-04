use serde::{Deserialize, Serialize};
use std::fmt;
/// Classification of an XSS finding.
///
/// Internal code uses descriptive variant names; serialization produces the
/// single-letter abbreviation for compact user-facing output and backward-
/// compatible JSON (`"V"`, `"A"`, `"R"`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FindingType {
    /// DOM-verified XSS — payload confirmed in parsed DOM structure.
    #[serde(rename = "V")]
    Verified,
    /// AST-detected DOM XSS — identified via static JavaScript analysis,
    /// not yet confirmed at runtime.
    #[serde(rename = "A")]
    AstDetected,
    /// Reflected XSS — payload appears in HTTP response but DOM evidence
    /// was not confirmed.
    #[serde(rename = "R")]
    Reflected,
    /// Informational — a non-exploitable observation, e.g. an outdated or
    /// known-vulnerable JavaScript library (CWE-1104). Not an XSS finding;
    /// excluded from XSS-only dedup/collapse logic.
    #[serde(rename = "I")]
    Informational,
}
impl FindingType {
    /// Short single-letter label used in compact output (POC lines, etc.).
    pub fn short(&self) -> &'static str {
        panic!("STUB: not implemented");
    }
    /// Human-readable descriptive name for logs and verbose output.
    pub fn description(&self) -> &'static str {
        panic!("STUB: not implemented");
    }
    /// Detailed description suitable for agents and structured output.
    pub fn long_description(&self) -> &'static str {
        panic!("STUB: not implemented");
    }
}
impl fmt::Display for FindingType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        panic!("STUB: not implemented");
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Result {
    #[serde(rename = "type")]
    pub result_type: FindingType,
    pub inject_type: String,
    pub method: String,
    pub data: String,
    pub param: String,
    pub payload: String,
    pub evidence: String,
    pub cwe: String,
    pub severity: String,
    pub message_id: u32,
    pub message_str: String,
    /// Where the parameter lives on the wire: `"Query"`, `"Header"`,
    /// `"Body"`, `"JsonBody"`, `"MultipartBody"`, `"Path"`, or `"Fragment"`.
    /// Empty when the producer didn't set it (older call sites). Consumed
    /// by `generate_poc` to avoid synthesizing a misleading `?name=payload`
    /// query for header/cookie/body findings, and to tag the plain POC
    /// line with a short location hint.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub location: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub response: Option<String>,
}
impl Result {
    /// Start building a finding. `result_type` is the only required field;
    /// every other field starts empty (`""` / `0` / `None`) and is filled in
    /// with the chained setters on [`ResultBuilder`], finishing with
    /// [`ResultBuilder::build`].
    ///
    /// Replaces the former 11-argument `Result::new`, which tripped
    /// `clippy::too_many_arguments`. The `location` / `request` / `response`
    /// fields remain public and are set directly on the built value when a
    /// caller needs them (often conditionally).
    pub fn builder(result_type: FindingType) -> ResultBuilder {
        panic!("STUB: not implemented");
    }
}
/// Fluent builder for [`Result`]. Each setter consumes and returns `self` so
/// calls chain; setters take `impl Into<String>` so both `&str` and `String`
/// work at the call site.
#[derive(Debug, Clone)]
pub struct ResultBuilder {
    inner: Result,
}
impl ResultBuilder {
    /// Injection technique label (e.g. `"inHTML-URL"`, `"DOM-XSS"`).
    pub fn inject_type(mut self, v: impl Into<String>) -> Self {
        panic!("STUB: not implemented");
    }
    /// HTTP method used for the request that produced the finding.
    pub fn method(mut self, v: impl Into<String>) -> Self {
        panic!("STUB: not implemented");
    }
    /// Request data / URL associated with the finding.
    pub fn data(mut self, v: impl Into<String>) -> Self {
        panic!("STUB: not implemented");
    }
    /// Name of the affected parameter.
    pub fn param(mut self, v: impl Into<String>) -> Self {
        panic!("STUB: not implemented");
    }
    /// The payload that triggered the finding.
    pub fn payload(mut self, v: impl Into<String>) -> Self {
        panic!("STUB: not implemented");
    }
    /// Human-readable evidence string.
    pub fn evidence(mut self, v: impl Into<String>) -> Self {
        panic!("STUB: not implemented");
    }
    /// CWE identifier (e.g. `"CWE-79"`).
    pub fn cwe(mut self, v: impl Into<String>) -> Self {
        panic!("STUB: not implemented");
    }
    /// Severity label (e.g. `"High"`, `"Medium"`).
    pub fn severity(mut self, v: impl Into<String>) -> Self {
        panic!("STUB: not implemented");
    }
    /// Numeric message identifier.
    pub fn message_id(mut self, v: u32) -> Self {
        panic!("STUB: not implemented");
    }
    /// Message string shown to the user.
    pub fn message_str(mut self, v: impl Into<String>) -> Self {
        panic!("STUB: not implemented");
    }
    /// Finalize the builder into a [`Result`].
    pub fn build(self) -> Result {
        panic!("STUB: not implemented");
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SanitizedResult {
    #[serde(rename = "type")]
    pub result_type: FindingType,
    pub type_description: String,
    pub inject_type: String,
    pub method: String,
    pub data: String,
    pub param: String,
    pub payload: String,
    pub evidence: String,
    pub cwe: String,
    pub severity: String,
    pub message_id: u32,
    pub message_str: String,
    /// Wire location of the parameter (Query / Header / Body / …). See
    /// [`Result::location`].
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub location: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub response: Option<String>,
}
/// Scan-level metadata envelope, previously only surfaced for JSON/JSONL.
/// Now also threaded into SARIF (run.properties + driver.properties),
/// Markdown (as additional summary tables), and TOML (as `[meta]` table).
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ScanMetadata {
    pub dalfox_version: String,
    pub targets: Vec<String>,
    pub scan_duration_ms: u64,
    pub total_requests: u64,
    pub findings_count: usize,
    pub target_summary: Vec<serde_json::Value>,
}
impl Result {
    pub fn to_sanitized(
        &self,
        include_request: bool,
        include_response: bool,
    ) -> SanitizedResult {
        panic!("STUB: not implemented");
    }
    /// Convert this Result into a serde_json::Value honoring include_request/include_response flags.
    pub fn to_json_value(
        &self,
        include_request: bool,
        include_response: bool,
    ) -> serde_json::Value {
        panic!("STUB: not implemented");
    }
    fn make_scan_meta_value(meta: &ScanMetadata) -> serde_json::Value {
        panic!("STUB: not implemented");
    }
    /// Serialize a slice of Result into JSON array string. Set pretty=true for pretty-printed JSON.
    pub fn results_to_json(
        results: &[Result],
        include_request: bool,
        include_response: bool,
        pretty: bool,
    ) -> String {
        panic!("STUB: not implemented");
    }
    /// Serialize a slice of Result into JSON Lines (JSONL) string.
    pub fn results_to_jsonl(
        results: &[Result],
        include_request: bool,
        include_response: bool,
    ) -> String {
        panic!("STUB: not implemented");
    }
    /// Serialize a slice of Result into TOML string.
    ///
    /// For backward compatibility (public API surface under `dalfox::scanning::result`),
    /// the 3-argument form omits the scan metadata envelope (equivalent to `meta=None`).
    /// Use the `_with_meta` variant to carry `ScanMetadata` (targets, duration, WAF in
    /// `target_summary`, etc.) for parity with the JSON/JSONL render path.
    pub fn results_to_toml(
        results: &[Result],
        include_request: bool,
        include_response: bool,
    ) -> String {
        panic!("STUB: not implemented");
    }
    /// Serialize ... with optional scan metadata (see `results_to_toml`).
    pub fn results_to_toml_with_meta(
        results: &[Result],
        include_request: bool,
        include_response: bool,
        meta: Option<&ScanMetadata>,
    ) -> String {
        panic!("STUB: not implemented");
    }
    /// Serialize a slice of Result into Markdown string.
    ///
    /// For backward compatibility (public API surface under `dalfox::scanning::result`),
    /// the 3-argument form omits the scan metadata envelope (equivalent to `meta=None`).
    /// Use the `_with_meta` variant to include `## Scan Metadata` + target summary tables.
    pub fn results_to_markdown(
        results: &[Result],
        include_request: bool,
        include_response: bool,
    ) -> String {
        panic!("STUB: not implemented");
    }
    /// Serialize ... with optional scan metadata (see `results_to_markdown`).
    pub fn results_to_markdown_with_meta(
        results: &[Result],
        include_request: bool,
        include_response: bool,
        meta: Option<&ScanMetadata>,
    ) -> String {
        panic!("STUB: not implemented");
    }
    /// Serialize a slice of Result into SARIF v2.1.0 format string.
    /// SARIF (Static Analysis Results Interchange Format) is a standard format for static analysis tools.
    ///
    /// For backward compatibility (public API surface under `dalfox::scanning::result`),
    /// the 3-argument form omits the scan metadata envelope. Use the `_with_meta` variant
    /// to populate `run.properties` + `tool.driver.properties` (recommended for CI/code-scanning).
    pub fn results_to_sarif(
        results: &[Result],
        include_request: bool,
        include_response: bool,
    ) -> String {
        panic!("STUB: not implemented");
    }
    /// Serialize ... with optional scan metadata (see `results_to_sarif`).
    pub fn results_to_sarif_with_meta(
        results: &[Result],
        include_request: bool,
        include_response: bool,
        meta: Option<&ScanMetadata>,
    ) -> String {
        panic!("STUB: not implemented");
    }
}
#[cfg(test)]
mod tests;
