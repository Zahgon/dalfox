//! WAF (Web Application Firewall) fingerprinting and bypass module.
//!
//! Detects WAF presence from HTTP response headers, status codes, and body patterns.
//! Provides per-WAF bypass strategies for payload mutation and encoding selection.
pub mod bypass;
use reqwest::header::HeaderMap;
use serde::{Deserialize, Serialize};
use std::sync::OnceLock;
/// Known WAF types that can be fingerprinted.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum WafType {
    Cloudflare,
    AwsWaf,
    Akamai,
    Imperva,
    ModSecurity,
    /// OWASP Core Rule Set — detected when ModSecurity + CRS body patterns are present.
    /// Gets a dedicated bypass strategy tuned to CRS rule IDs 941xxx.
    OwaspCrs,
    Sucuri,
    F5BigIp,
    Barracuda,
    FortiWeb,
    AzureWaf,
    CloudArmor,
    Fastly,
    Wordfence,
    /// Citrix NetScaler (AppFirewall). Fingerprinted by its scrambled
    /// `Connection` header (`nnCoection` / `Cneonction`) and `citrix_ns_id`
    /// / `ns_af` persistence cookies.
    Citrix,
    Unknown(String),
}
impl std::fmt::Display for WafType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        panic!("STUB: not implemented");
    }
}
/// A single WAF detection result with confidence and evidence.
#[derive(Debug, Clone)]
pub struct WafFingerprint {
    pub waf_type: WafType,
    pub confidence: f32,
    pub evidence: String,
}
/// Aggregated WAF detection result for a target.
#[derive(Debug, Clone, Default)]
pub struct WafDetectionResult {
    pub detected: Vec<WafFingerprint>,
}
impl WafDetectionResult {
    pub fn is_empty(&self) -> bool {
        panic!("STUB: not implemented");
    }
    /// Return the highest-confidence WAF detected, if any.
    pub fn primary(&self) -> Option<&WafFingerprint> {
        panic!("STUB: not implemented");
    }
    /// Return all detected WAF types.
    pub fn waf_types(&self) -> Vec<&WafType> {
        panic!("STUB: not implemented");
    }
}
/// Header-based fingerprint rule. Loaded from `rules.toml` at first use.
#[derive(Debug, Deserialize)]
struct HeaderRule {
    /// Header name to check (case-insensitive).
    header: String,
    /// Optional case-insensitive substring on the header value;
    /// omit to match on header presence alone.
    #[serde(default)]
    value_contains: Option<String>,
    /// WafType variant name (parsed via `parse_waf_type`).
    waf_type: String,
    confidence: f32,
    evidence_label: String,
}
/// Body-based fingerprint rule. Loaded from `rules.toml` at first use.
#[derive(Debug, Deserialize)]
struct BodyRule {
    /// Case-insensitive substring on the lowercased response body.
    pattern: String,
    /// WafType variant name (parsed via `parse_waf_type`).
    waf_type: String,
    confidence: f32,
    evidence_label: String,
}
/// Top-level shape of the embedded `rules.toml` file.
#[derive(Debug, Deserialize, Default)]
struct RulesData {
    #[serde(default, rename = "header")]
    headers: Vec<HeaderRule>,
    #[serde(default, rename = "body")]
    bodies: Vec<BodyRule>,
}
/// Parse a WafType variant name into the enum. Unknown names fall
/// through to `WafType::Unknown(name)` with the original string
/// preserved as the hint, so adding a new rule with an unrecognized
/// `waf_type` doesn't crash — it lands as Unknown and the bypass
/// strategy still picks a sensible default.
fn parse_waf_type_from_rule(name: &str) -> WafType {
    panic!("STUB: not implemented");
}
/// Embedded rule set. Parsed once on first access.
fn rules() -> &'static RulesData {
    panic!("STUB: not implemented");
}
/// Fingerprint WAFs from response headers and body content.
///
/// This runs during preflight with zero extra requests — it only analyzes the
/// headers and body already fetched for content-type / CSP checks.
pub fn fingerprint_from_response(
    headers: &HeaderMap,
    body: Option<&str>,
    status_code: u16,
) -> WafDetectionResult {
    panic!("STUB: not implemented");
}
/// Fingerprint WAFs using a provocation probe: send a blatantly malicious
/// payload and analyze the blocking response. This costs one extra request.
///
/// The probe **mirrors the target's request shape** — same method, same
/// body, same auth context — so it triggers the same WAF rules that
/// actual scan requests would. Sending a GET probe to a POST-only
/// endpoint historically caused two failure modes: (1) a 405 from the
/// origin getting misread as `WafType::Unknown(HTTP 405)`, and (2)
/// missing WAFs that only inspect POST bodies. Auth (headers, UA,
/// cookies) is preserved via `apply_headers_ua_cookies`.
pub async fn fingerprint_with_probe(
    target: &crate::target_parser::Target,
    client: &reqwest::Client,
) -> WafDetectionResult {
    panic!("STUB: not implemented");
}
/// Merge a new fingerprint into the result, taking the max confidence per WAF type.
fn merge_fingerprint(result: &mut WafDetectionResult, fp: WafFingerprint) {
    panic!("STUB: not implemented");
}
/// Merge two detection results together, keeping highest confidence per WAF.
pub fn merge_results(a: &mut WafDetectionResult, b: WafDetectionResult) {
    panic!("STUB: not implemented");
}
#[cfg(test)]
mod tests;
