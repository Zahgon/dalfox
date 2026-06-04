use crate::parameter_analysis::Param;
use reqwest::{Client, redirect::Policy};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use url::Url;
/// Cache key capturing the inputs that affect Client construction:
/// timeout, optional proxy URL, and follow-redirects policy. The
/// scheme/host are NOT part of the key because reqwest::Client manages
/// per-host connection pools internally — one Client safely serves any
/// number of hosts.
type ClientCacheKey = (u64, Option<String>, bool);
/// Process-wide cache of reqwest::Clients keyed by ClientCacheKey. Each
/// cached entry is cheap to clone (reqwest::Client is internally Arc'd).
/// This collapses what was previously one fresh Client per call site
/// (10+ sites, called per-target and per-payload) into a small fixed
/// number of pooled clients, which prevents the connection storm that
/// otherwise turned localhost requests into spurious ECONNREFUSED at
/// high worker counts.
fn client_cache() -> &'static Mutex<HashMap<ClientCacheKey, Client>> {
    panic!("STUB: not implemented");
}
#[derive(Debug, Clone)]
pub struct Target {
    pub url: Url,
    pub method: String,
    pub data: Option<String>,
    pub headers: Vec<(String, String)>,
    pub cookies: Vec<(String, String)>,
    pub user_agent: Option<String>,
    pub reflection_params: Vec<Param>,
    pub timeout: u64,
    pub delay: u64,
    pub proxy: Option<String>,
    pub workers: usize,
    pub follow_redirects: bool,
    pub ignore_return: Vec<u16>,
    pub waf_info: Option<crate::waf::WafDetectionResult>,
    pub csp_analysis: Option<crate::payload::xss_csp_bypass::CspAnalysis>,
    pub tech_info: Option<crate::scanning::tech_detect::TechDetectionResult>,
    /// Per-target WAF-bypass telemetry. Populated during preflight when a
    /// WAF is detected and bypass is enabled; left `None` otherwise so
    /// the no-WAF path pays no overhead.
    pub mutation_stats: Option<Arc<crate::waf::bypass::MutationStats>>,
}
impl Target {
    /// Parse the method string into a `reqwest::Method`, defaulting to GET on failure.
    /// This avoids repeating `.method.parse().unwrap_or(reqwest::Method::GET)` everywhere.
    pub fn parse_method(&self) -> reqwest::Method {
        panic!("STUB: not implemented");
    }
    /// Cache key derived from the Target fields that affect Client construction.
    fn client_cache_key(&self) -> ClientCacheKey {
        panic!("STUB: not implemented");
    }
    /// Build a reqwest Client, falling back to a default Client on error.
    /// Logs a warning in debug mode if the build fails.
    ///
    /// Returns a clone of a cached Client when one already exists for the
    /// (timeout, proxy, follow_redirects) tuple, so call sites that previously
    /// allocated a fresh Client per invocation (parameter mining, reflection
    /// checks, blind callbacks, etc.) now share a pooled connection set.
    pub fn build_client_or_default(&self) -> Client {
        panic!("STUB: not implemented");
    }
    pub fn build_client(&self) -> Result<Client, Box<dyn std::error::Error>> {
        panic!("STUB: not implemented");
    }
}
pub fn parse_target(s: &str) -> Result<Target, Box<dyn std::error::Error>> {
    panic!("STUB: not implemented");
}
/// Parse a target string that may be in "METHOD URL [BODY]" format.
/// Returns (method, url, optional_body).
/// If the string doesn't start with a known HTTP method, it returns ("GET", original_string, None).
pub fn parse_method_url_body(s: &str) -> (String, String, Option<String>) {
    panic!("STUB: not implemented");
}
/// Parse a target string that may be in "METHOD URL [BODY]" format or a plain URL.
/// This is a wrapper around parse_target that handles the METHOD URL [BODY] format.
pub fn parse_target_with_method(s: &str) -> Result<Target, Box<dyn std::error::Error>> {
    panic!("STUB: not implemented");
}
/// Detect if the provided text looks like a raw HTTP request (starts with METHOD SP URI SP HTTP/x.y)
pub fn is_raw_http_request(s: &str) -> bool {
    panic!("STUB: not implemented");
}
/// Parse a raw HTTP request into a Target.
/// Supports:
/// - Request line with absolute-form URI: GET http://example.com/path HTTP/1.1
/// - Origin-form + Host header:         GET /path HTTP/1.1 + Host: example.com[:port]
/// - Cookies collected from Cookie header
/// - Body captured after the first blank line
pub fn parse_raw_http_request(raw: &str) -> Result<Target, Box<dyn std::error::Error>> {
    panic!("STUB: not implemented");
}
#[cfg(test)]
mod tests {
    use super::*;
    const REUSE_TIMEOUT: u64 = 60_001;
    const DISTINCT_TIMEOUT_A: u64 = 60_002;
    const DISTINCT_TIMEOUT_B: u64 = 60_003;
    /// Count cached Clients whose key carries `timeout`. Scoping by a
    /// per-test-unique timeout isolates the measurement from any other test
    /// that builds a Client into the same process-global cache.
    fn cache_entries_with_timeout(timeout: u64) -> usize {
        client_cache()
            .lock()
            .map(|g| g.keys().filter(|(t, _, _)| *t == timeout).count())
            .unwrap_or(0)
    }
    /// Building twice with the same key reuses the cached Client instead of
    /// creating a second entry.
    #[test]
    fn test_client_cache_reuses_for_same_key() {
        let mut t = parse_target("http://example.com").unwrap();
        t.timeout = REUSE_TIMEOUT;
        t.follow_redirects = false;
        t.proxy = None;
        let _ = t.build_client().unwrap();
        let after_first = cache_entries_with_timeout(t.timeout);
        let _ = t.build_client().unwrap();
        let after_second = cache_entries_with_timeout(t.timeout);
        assert_eq!(after_first, after_second, "same key must reuse");
        assert_eq!(after_first, 1, "exactly one entry for the shared key");
    }
    /// Two targets differing only in an input that affects Client
    /// construction (here, timeout) occupy two distinct cache entries.
    #[test]
    fn test_client_cache_separates_distinct_keys() {
        let mut a = parse_target("http://example.com").unwrap();
        a.timeout = DISTINCT_TIMEOUT_A;
        let mut b = parse_target("http://example.com").unwrap();
        b.timeout = DISTINCT_TIMEOUT_B;
        let _ = a.build_client().unwrap();
        let _ = b.build_client().unwrap();
        let _ = a.build_client().unwrap();
        assert_eq!(cache_entries_with_timeout(a.timeout), 1);
        assert_eq!(cache_entries_with_timeout(b.timeout), 1);
    }
    #[test]
    fn test_parse_target_with_scheme() {
        let target = parse_target("https://example.com").unwrap();
        assert_eq!(target.url.as_str(), "https://example.com/");
        assert_eq!(target.method, "GET");
        assert!(target.data.is_none());
        assert!(target.headers.is_empty());
        assert!(target.cookies.is_empty());
        assert!(target.user_agent.is_none());
        assert!(target.reflection_params.is_empty());
        assert_eq!(target.timeout, 10);
        assert_eq!(target.delay, 0);
        assert!(target.proxy.is_none());
        assert_eq!(target.workers, 10);
        assert!(! target.follow_redirects);
    }
    #[test]
    fn test_parse_target_without_scheme() {
        let target = parse_target("example.com").unwrap();
        assert_eq!(target.url.as_str(), "http://example.com/");
        assert_eq!(target.method, "GET");
    }
    #[test]
    fn test_parse_target_invalid_url() {
        assert!(parse_target("invalid url").is_err());
    }
    #[test]
    fn test_parse_target_with_path() {
        let target = parse_target("https://example.com/path/to/resource").unwrap();
        assert_eq!(target.url.as_str(), "https://example.com/path/to/resource");
        assert_eq!(target.method, "GET");
    }
    #[test]
    fn test_parse_target_with_query() {
        let target = parse_target("https://example.com?param=value").unwrap();
        assert_eq!(target.url.as_str(), "https://example.com/?param=value");
        assert_eq!(target.method, "GET");
    }
    #[test]
    fn test_parse_target_with_fragment() {
        let target = parse_target("https://example.com#section").unwrap();
        assert_eq!(target.url.as_str(), "https://example.com/#section");
        assert_eq!(target.method, "GET");
    }
    #[test]
    fn test_parse_target_with_port() {
        let target = parse_target("https://example.com:8080").unwrap();
        assert_eq!(target.url.as_str(), "https://example.com:8080/");
        assert_eq!(target.method, "GET");
    }
    #[test]
    fn test_parse_target_ip_address() {
        let target = parse_target("http://192.168.1.1").unwrap();
        assert_eq!(target.url.as_str(), "http://192.168.1.1/");
        assert_eq!(target.method, "GET");
    }
    #[test]
    fn test_parse_target_localhost() {
        let target = parse_target("localhost:3000").unwrap();
        assert_eq!(target.url.as_str(), "http://localhost:3000/");
        assert_eq!(target.method, "GET");
    }
    #[test]
    fn test_parse_target_unicode_domain() {
        let target = parse_target("https://例え.テスト").unwrap();
        assert!(target.url.as_str().contains("xn--r8jz45g.xn--zckzah"));
        assert_eq!(target.method, "GET");
    }
    #[test]
    fn test_parse_target_empty_string() {
        assert!(parse_target("").is_err());
    }
    #[test]
    fn test_parse_target_only_spaces() {
        assert!(parse_target("   ").is_err());
    }
    #[test]
    fn test_parse_target_invalid_scheme() {
        assert!(parse_target("://example.com").is_err());
    }
    #[test]
    fn test_parse_method_url_body_post_with_body() {
        let (method, url, body) = parse_method_url_body(
            "POST https://example.com/test a=b",
        );
        assert_eq!(method, "POST");
        assert_eq!(url, "https://example.com/test");
        assert_eq!(body, Some("a=b".to_string()));
    }
    #[test]
    fn test_parse_method_url_body_get_without_body() {
        let (method, url, body) = parse_method_url_body("GET https://example.com/path");
        assert_eq!(method, "GET");
        assert_eq!(url, "https://example.com/path");
        assert_eq!(body, None);
    }
    #[test]
    fn test_parse_method_url_body_put_with_json() {
        let (method, url, body) = parse_method_url_body(
            "PUT https://api.example.com {\"key\":\"value\"}",
        );
        assert_eq!(method, "PUT");
        assert_eq!(url, "https://api.example.com");
        assert_eq!(body, Some("{\"key\":\"value\"}".to_string()));
    }
    #[test]
    fn test_parse_method_url_body_plain_url() {
        let (method, url, body) = parse_method_url_body("https://example.com");
        assert_eq!(method, "GET");
        assert_eq!(url, "https://example.com");
        assert_eq!(body, None);
    }
    #[test]
    fn test_parse_method_url_body_lowercase_method() {
        let (method, url, body) = parse_method_url_body(
            "post https://example.com data=test",
        );
        assert_eq!(method, "POST");
        assert_eq!(url, "https://example.com");
        assert_eq!(body, Some("data=test".to_string()));
    }
    #[test]
    fn test_parse_method_url_body_delete() {
        let (method, url, body) = parse_method_url_body(
            "DELETE https://api.example.com/resource/123",
        );
        assert_eq!(method, "DELETE");
        assert_eq!(url, "https://api.example.com/resource/123");
        assert_eq!(body, None);
    }
    #[test]
    fn test_parse_method_url_body_options() {
        let (method, url, body) = parse_method_url_body(
            "OPTIONS https://example.com/api",
        );
        assert_eq!(method, "OPTIONS");
        assert_eq!(url, "https://example.com/api");
        assert_eq!(body, None);
    }
    #[test]
    fn test_parse_target_with_method_post() {
        let target = parse_target_with_method(
                "POST https://www.hahwul.com/post-test a=b",
            )
            .unwrap();
        assert_eq!(target.method, "POST");
        assert_eq!(target.url.as_str(), "https://www.hahwul.com/post-test");
        assert_eq!(target.data, Some("a=b".to_string()));
    }
    #[test]
    fn test_parse_target_with_method_get() {
        let target = parse_target_with_method("GET https://example.com/path").unwrap();
        assert_eq!(target.method, "GET");
        assert_eq!(target.url.as_str(), "https://example.com/path");
        assert_eq!(target.data, None);
    }
    #[test]
    fn test_parse_target_with_method_plain_url() {
        let target = parse_target_with_method("https://example.com").unwrap();
        assert_eq!(target.method, "GET");
        assert_eq!(target.url.as_str(), "https://example.com/");
        assert_eq!(target.data, None);
    }
    #[test]
    fn test_parse_target_with_method_body_with_spaces() {
        let target = parse_target_with_method(
                "POST https://example.com/api name=John Doe",
            )
            .unwrap();
        assert_eq!(target.method, "POST");
        assert_eq!(target.url.as_str(), "https://example.com/api");
        assert_eq!(target.data, Some("name=John Doe".to_string()));
    }
}
#[cfg(test)]
mod raw_http_tests {
    use super::*;
    #[test]
    fn test_is_raw_http_request_true() {
        let raw = "GET /path HTTP/1.1\r\nHost: example.com\r\n\r\n";
        assert!(is_raw_http_request(raw));
    }
    #[test]
    fn test_is_raw_http_request_false() {
        let not_raw = "https://example.com/path";
        assert!(! is_raw_http_request(not_raw));
    }
    #[test]
    fn test_parse_raw_http_absolute_form() {
        let raw = "GET http://example.com/level1/frame HTTP/1.1\r\nUser-Agent: Dalfox\r\nCookie: sid=abc; a=b\r\n\r\n";
        let t = parse_raw_http_request(raw).expect("should parse absolute-form request");
        assert_eq!(t.method, "GET");
        assert_eq!(t.url.as_str(), "http://example.com/level1/frame");
        assert_eq!(t.user_agent.as_deref(), Some("Dalfox"));
        assert!(t.cookies.iter().any(| (k, v) | k == "sid" && v == "abc"));
        assert!(t.cookies.iter().any(| (k, v) | k == "a" && v == "b"));
    }
    #[test]
    fn test_parse_raw_http_origin_form() {
        let raw = "GET /level1/frame HTTP/1.1\r\nHost: vulnerable.com\r\n\r\n";
        let t = parse_raw_http_request(raw).expect("should parse origin-form with Host");
        assert_eq!(t.url.as_str(), "http://vulnerable.com/level1/frame");
        assert_eq!(t.method, "GET");
    }
    #[test]
    fn test_parse_raw_http_https_host_port() {
        let raw = "GET /p HTTP/1.1\r\nHost: secure.example.com:443\r\n\r\n";
        let t = parse_raw_http_request(raw).expect("should infer https from :443");
        let u = &t.url;
        assert_eq!(u.scheme(), "https");
        assert_eq!(u.host_str(), Some("secure.example.com"));
        assert_eq!(u.port_or_known_default(), Some(443));
    }
    #[test]
    fn test_parse_raw_http_missing_host_errors() {
        let raw = "GET /only-path HTTP/1.1\r\nUser-Agent: X\r\n\r\n";
        assert!(parse_raw_http_request(raw).is_err());
    }
    #[test]
    fn test_parse_raw_http_with_body() {
        let raw = "POST /submit HTTP/1.1\r\nHost: example.com\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\na=1&b=2";
        let t = parse_raw_http_request(raw).expect("should parse with body");
        assert_eq!(t.method, "POST");
        assert_eq!(t.url.as_str(), "http://example.com/submit");
        assert_eq!(t.data.as_deref(), Some("a=1&b=2"));
    }
}
