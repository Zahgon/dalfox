//! Preflight probing: the HEAD/GET content-type + CSP + WAF + tech-detect
//! pass that runs before the attack phase, plus reqwest failure
//! classification and the `--force-waf` parser. Split out of `scan.rs`.
use super::args::ScanArgs;
use crate::scanning::selectors;
use reqwest::header::CONTENT_TYPE;
use scraper::Html;
use std::time::Duration;
pub(crate) fn is_allowed_content_type(ct: &str) -> bool {
    panic!("STUB: not implemented");
}
/// Preflight result containing content-type, CSP, body, WAF, and tech detection info.
pub(crate) struct PreflightResult {
    pub(crate) content_type: String,
    pub(crate) csp_header: Option<(String, String)>,
    pub(crate) response_body: Option<String>,
    pub(crate) waf_result: crate::waf::WafDetectionResult,
    pub(crate) tech_result: crate::scanning::tech_detect::TechDetectionResult,
}
/// Outcome of the `preflight_content_type` probe. We split out the
/// "couldn't get a response" case from the "got a response but no usable
/// Content-Type" case so callers can promote a hard reachability failure
/// to a skipped-target outcome (and ultimately `ScanOutcome::Error`)
/// without also skipping legitimate POST-only endpoints whose GET probe
/// returns no Content-Type.
pub(crate) enum PreflightOutcome {
    /// HEAD/GET preflight returned a response with a usable Content-Type.
    WithContentType(PreflightResult),
    /// Response was received (e.g. 405 from a POST-only endpoint) but
    /// no Content-Type header — keep scanning, just without preflight
    /// metadata (CSP, WAF, tech).
    NoContentType,
    /// Hard reachability failure — the `&'static str` carries the
    /// specific error_code (`DNS_RESOLUTION_FAILED`,
    /// `TLS_HANDSHAKE_FAILED`, `REQUEST_TIMEOUT`, or
    /// `CONNECTION_FAILED`) so target_summary surfaces *which* layer
    /// failed instead of lumping DNS / refused / handshake together.
    Unreachable(&'static str),
}
/// Compact, user-facing summary of a reqwest network failure. Keeps the
/// preflight banner single-line (e.g. "TLS timeout", "connection refused",
/// "DNS error") instead of dumping the full reqwest::Error chain.
fn describe_reqwest_failure(err: &reqwest::Error) -> &'static str {
    panic!("STUB: not implemented");
}
/// Pick the right error code for a reqwest failure so target_summary
/// surfaces DNS / TLS / timeout / refused separately. reqwest doesn't
/// expose a structured "kind" enum publicly; sniff the chained source
/// for `hyper_util::client::legacy::Error` / `hickory_resolver` /
/// `rustls`-style messages. Falls back to CONNECTION_FAILED when we
/// can't classify, which preserves prior behavior.
fn classify_reqwest_error_code(err: &reqwest::Error) -> &'static str {
    panic!("STUB: not implemented");
}
pub(crate) async fn preflight_content_type(
    target: &crate::target_parser::Target,
    args: &ScanArgs,
) -> PreflightOutcome {
    panic!("STUB: not implemented");
}
/// Parse a WAF type string (from --force-waf) into a WafType enum.
fn parse_waf_type(s: &str) -> crate::waf::WafType {
    panic!("STUB: not implemented");
}
#[cfg(test)]
mod waf_type_tests {
    use super::parse_waf_type;
    use crate::waf::WafType;
    #[test]
    fn parses_known_waf_aliases_case_insensitively() {
        assert_eq!(parse_waf_type("CloudFlare"), WafType::Cloudflare);
        assert_eq!(parse_waf_type("cf"), WafType::Cloudflare);
        assert_eq!(parse_waf_type("aws-waf"), WafType::AwsWaf);
        assert_eq!(parse_waf_type("incapsula"), WafType::Imperva);
        assert_eq!(parse_waf_type("modsec"), WafType::ModSecurity);
        assert_eq!(parse_waf_type("crs"), WafType::OwaspCrs);
        assert_eq!(parse_waf_type("f5-bigip"), WafType::F5BigIp);
        assert_eq!(parse_waf_type("forti"), WafType::FortiWeb);
        assert_eq!(parse_waf_type("cloud-armor"), WafType::CloudArmor);
        assert_eq!(parse_waf_type("wordfence"), WafType::Wordfence);
        assert_eq!(parse_waf_type("netscaler"), WafType::Citrix);
        assert_eq!(parse_waf_type("Citrix"), WafType::Citrix);
    }
    #[test]
    fn parses_unknown_waf_as_unknown_variant() {
        assert_eq!(
            parse_waf_type("SomethingElse"), WafType::Unknown("somethingelse"
            .to_string())
        );
    }
}
