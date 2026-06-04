pub mod pipeline;
pub mod pre_encoding;
use base64::{Engine, engine::general_purpose::STANDARD};
/// Apply encoder policy to a list of base payloads and return expanded, de-duplicated variants.
/// Policy:
/// - If encoders contains "none", return only the original payloads (deduplicated), no variants.
/// - Otherwise, include original payload and, for each encoder present, append its variant(s).
/// - Encoder application order is fixed to: url, html, 2url, 3url, 4url, base64
/// - Results are de-duplicated while preserving the first occurrence order.
pub fn apply_encoders_to_payloads(
    base_payloads: &[String],
    encoders: &[String],
) -> Vec<String> {
    panic!("STUB: not implemented");
}
/// Convenience helper to expand a single payload with encoders using the same policy.
pub fn expand_payload_with_encoders(payload: &str, encoders: &[String]) -> Vec<String> {
    panic!("STUB: not implemented");
}
#[cfg(test)]
mod encoder_policy_tests {
    use super::*;
    #[test]
    fn test_apply_encoders_none_only() {
        let bases = vec!["<x>".to_string(), "<x>".to_string()];
        let encs = vec!["none".to_string()];
        let out = apply_encoders_to_payloads(&bases, &encs);
        assert_eq!(out, vec!["<x>".to_string()]);
    }
    #[test]
    fn test_apply_encoders_order_and_dedup() {
        let bases = vec!["<x>".to_string()];
        let encs = vec!["url".to_string(), "html".to_string()];
        let out = apply_encoders_to_payloads(&bases, &encs);
        assert!(out.contains(& "<x>".to_string()));
        assert!(out.contains(& url_encode("<x>")));
        assert!(out.contains(& html_entity_encode("<x>")));
        let mut set = std::collections::HashSet::new();
        assert!(out.iter().all(| p | set.insert(p)));
    }
    #[test]
    fn test_expand_single_payload() {
        let out = expand_payload_with_encoders(
            "<",
            &["2url".to_string(), "3url".to_string(), "base64".to_string()],
        );
        assert!(out.contains(& "<".to_string()));
        assert!(out.contains(& double_url_encode("<")));
        assert!(out.contains(& triple_url_encode("<")));
        assert!(out.contains(& base64_encode("<")));
    }
}
/// URL-encodes the given payload string.
/// Example: "<" becomes "%3C"
pub fn url_encode(payload: &str) -> String {
    panic!("STUB: not implemented");
}
fn repeat_url_encode(payload: &str, rounds: usize) -> String {
    panic!("STUB: not implemented");
}
/// Base64-encodes the given payload string.
/// Example: "<" becomes "PA=="
pub fn base64_encode(payload: &str) -> String {
    panic!("STUB: not implemented");
}
/// HTML entity-encodes the given payload string using hex entities.
/// Example: "<" becomes "&#x003c;"
pub fn html_entity_encode(payload: &str) -> String {
    panic!("STUB: not implemented");
}
/// Double URL-encodes the given payload string.
/// First encodes, then encodes the result again.
/// Example: "<" becomes "%253C"
pub fn double_url_encode(payload: &str) -> String {
    panic!("STUB: not implemented");
}
/// Triple URL-encodes the given payload string.
/// Useful when the target or framework decodes percent-encoding more than twice.
pub fn triple_url_encode(payload: &str) -> String {
    panic!("STUB: not implemented");
}
/// Quadruple URL-encodes the given payload string.
/// Useful when one decode happens in request parsing before application logic.
pub fn quadruple_url_encode(payload: &str) -> String {
    panic!("STUB: not implemented");
}
/// Unicode fullwidth encoding: maps ASCII 0x21-0x7E to fullwidth equivalents
/// (U+FF01-U+FF5E). Useful for bypassing WAFs that only check ASCII characters.
/// Example: "<" (0x3C) becomes "＜" (U+FF1C)
pub fn unicode_fullwidth_encode(payload: &str) -> String {
    panic!("STUB: not implemented");
}
/// HTML entity encoding with zero-padded hex codes.
/// Bypasses WAF regex patterns that expect exactly `&#xNN;` format.
/// Example: "<" becomes "&#x0000003c;" (with extra leading zeros)
pub fn html_entity_zero_padded_encode(payload: &str) -> String {
    panic!("STUB: not implemented");
}
/// Zero-width space encoding: inserts U+200B after key characters commonly
/// filtered by WAFs (<, >, ", ', (, ), /, ;). The zero-width space is invisible
/// but may bypass simple string matching.
pub fn zero_width_encode(payload: &str) -> String {
    panic!("STUB: not implemented");
}
/// Selectively HTML-entity-encode only the specified characters in a payload.
fn selective_html_encode(payload: &str, chars_to_encode: &[char]) -> String {
    panic!("STUB: not implemented");
}
/// Generate adaptive encoding variants based on which special characters are
/// filtered vs. allowed by the target.  Returns a list of encoding function names
/// that should be applied to payloads.
///
/// * `invalid_specials` – characters that the server filters/blocks (e.g. `<`, `>`)
/// * `valid_specials`   – characters that pass through unmodified
pub fn generate_adaptive_encodings(
    invalid_specials: &[char],
    _valid_specials: &[char],
) -> Vec<String> {
    panic!("STUB: not implemented");
}
/// Apply adaptive encoding to a single payload based on which chars are blocked.
pub fn apply_adaptive_encoding(payload: &str, invalid_specials: &[char]) -> Vec<String> {
    panic!("STUB: not implemented");
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn test_url_encode() {
        assert_eq!(url_encode("<"), "%3C");
        assert_eq!(url_encode(">"), "%3E");
        assert_eq!(url_encode("&"), "%26");
        assert_eq!(url_encode("\""), "%22");
        assert_eq!(url_encode("'"), "%27");
        assert_eq!(url_encode("hello world"), "hello%20world");
        assert_eq!(
            url_encode("<script>alert(1)</script>"),
            "%3Cscript%3Ealert%281%29%3C%2Fscript%3E"
        );
    }
    #[test]
    fn test_html_entity_encode() {
        assert_eq!(html_entity_encode("<"), "&#x003c;");
        assert_eq!(html_entity_encode(">"), "&#x003e;");
        assert_eq!(html_entity_encode("&"), "&#x0026;");
        assert_eq!(html_entity_encode("\""), "&#x0022;");
        assert_eq!(html_entity_encode("'"), "&#x0027;");
        assert_eq!(
            html_entity_encode("hello world"),
            "&#x0068;&#x0065;&#x006c;&#x006c;&#x006f;&#x0020;&#x0077;&#x006f;&#x0072;&#x006c;&#x0064;"
        );
        assert_eq!(
            html_entity_encode("<script>alert(1)</script>"),
            "&#x003c;&#x0073;&#x0063;&#x0072;&#x0069;&#x0070;&#x0074;&#x003e;&#x0061;&#x006c;&#x0065;&#x0072;&#x0074;&#x0028;&#x0031;&#x0029;&#x003c;&#x002f;&#x0073;&#x0063;&#x0072;&#x0069;&#x0070;&#x0074;&#x003e;"
        );
    }
    #[test]
    fn test_double_url_encode() {
        assert_eq!(double_url_encode("<"), "%253C");
        assert_eq!(double_url_encode(">"), "%253E");
        assert_eq!(double_url_encode("&"), "%2526");
        assert_eq!(double_url_encode("\""), "%2522");
        assert_eq!(double_url_encode("'"), "%2527");
        assert_eq!(double_url_encode("hello world"), "hello%2520world");
        assert_eq!(double_url_encode("a<b"), "a%253Cb");
        assert_eq!(
            double_url_encode("<script>alert(1)</script>"),
            "%253Cscript%253Ealert%25281%2529%253C%252Fscript%253E"
        );
    }
    #[test]
    fn test_deep_url_encode() {
        assert_eq!(triple_url_encode("<"), "%25253C");
        assert_eq!(quadruple_url_encode("<"), "%2525253C");
        assert_eq!(triple_url_encode("<"), url_encode(& double_url_encode("<")));
        assert_eq!(quadruple_url_encode("<"), url_encode(& triple_url_encode("<")));
    }
    #[test]
    fn test_encoding_round_trip() {
        let payload = "<script>alert('XSS')</script>";
        let url_encoded = url_encode(payload);
        let double_encoded = double_url_encode(payload);
        let html_encoded = html_entity_encode(payload);
        assert_ne!(payload, url_encoded);
        assert_ne!(payload, double_encoded);
        assert_ne!(payload, html_encoded);
        assert_ne!(url_encoded, double_encoded);
        assert_eq!(double_encoded, url_encode(& url_encoded));
    }
    #[test]
    fn test_empty_string() {
        assert_eq!(url_encode(""), "");
        assert_eq!(html_entity_encode(""), "");
        assert_eq!(double_url_encode(""), "");
    }
    #[test]
    fn test_base64_encode() {
        assert_eq!(base64_encode("<"), "PA==");
        assert_eq!(base64_encode(">"), "Pg==");
        assert_eq!(base64_encode("&"), "Jg==");
        assert_eq!(base64_encode("\""), "Ig==");
        assert_eq!(base64_encode("'"), "Jw==");
        assert_eq!(base64_encode("hello world"), "aGVsbG8gd29ybGQ=");
        assert_eq!(
            base64_encode("<script>alert(1)</script>"),
            "PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg=="
        );
    }
    #[test]
    fn test_special_characters() {
        let payload = "!@#$%^&*()_+{}|:<>?[]\\;',./";
        let url_encoded = url_encode(payload);
        let html_encoded = html_entity_encode(payload);
        let double_encoded = double_url_encode(payload);
        assert!(url_encoded.contains("%"));
        assert!(html_encoded.contains("&#x"));
        assert!(double_encoded.contains("%25"));
    }
    #[test]
    fn test_unicode_fullwidth_encode() {
        assert_eq!(unicode_fullwidth_encode("<"), "\u{FF1C}");
        assert_eq!(unicode_fullwidth_encode(">"), "\u{FF1E}");
        assert_eq!(unicode_fullwidth_encode("a"), "\u{FF41}");
        assert_eq!(unicode_fullwidth_encode(" "), " ");
        let encoded = unicode_fullwidth_encode("<script>");
        assert!(! encoded.contains('<'));
        assert!(! encoded.contains('>'));
    }
    #[test]
    fn test_zero_width_encode() {
        let encoded = zero_width_encode("<img>");
        assert!(encoded.contains('\u{200B}'));
        assert_eq!(encoded, "<\u{200B}img>\u{200B}");
    }
    #[test]
    fn test_zero_width_encode_preserves_non_special() {
        let encoded = zero_width_encode("abc");
        assert_eq!(encoded, "abc");
    }
    #[test]
    fn test_html_entity_zero_padded_encode() {
        let result = html_entity_zero_padded_encode("<");
        assert!(result.contains("&#x000003c;"));
        assert!(! result.contains('<'));
        let result2 = html_entity_zero_padded_encode("<script>");
        assert!(result2.contains("&#x000003c;"));
        assert!(result2.contains("script"));
        assert!(result2.contains("&#x000003e;"));
    }
    #[test]
    fn test_htmlpad_in_apply_encoders() {
        let bases = vec!["<x>".to_string()];
        let encs = vec!["htmlpad".to_string()];
        let out = apply_encoders_to_payloads(&bases, &encs);
        assert!(out.len() >= 2);
        assert!(out.iter().any(| p | p.contains("&#x")));
    }
    #[test]
    fn test_generate_adaptive_encodings_angle_blocked() {
        let encoders = generate_adaptive_encodings(&['<', '>'], &['"', '\'']);
        assert!(encoders.contains(& "html".to_string()));
        assert!(encoders.contains(& "url".to_string()));
        assert!(encoders.contains(& "2url".to_string()));
        assert!(encoders.contains(& "3url".to_string()));
        assert!(encoders.contains(& "4url".to_string()));
        assert!(encoders.contains(& "unicode".to_string()));
    }
    #[test]
    fn test_generate_adaptive_encodings_quote_blocked() {
        let encoders = generate_adaptive_encodings(&['"'], &['<', '>']);
        assert!(encoders.contains(& "html".to_string()));
        assert!(encoders.contains(& "url".to_string()));
    }
    #[test]
    fn test_generate_adaptive_encodings_nothing_blocked() {
        let encoders = generate_adaptive_encodings(&[], &['<', '>', '"']);
        assert!(encoders.contains(& "url".to_string()));
    }
    #[test]
    fn test_apply_adaptive_encoding_angle_blocked() {
        let variants = apply_adaptive_encoding("<img src=x>", &['<', '>']);
        assert!(variants.len() > 1, "should produce multiple variants");
        assert_eq!(variants[0], "<img src=x>");
        assert!(variants.iter().any(| v | ! v.contains('<')));
        assert!(variants.iter().any(| v | v == & triple_url_encode("<img src=x>")));
        assert!(variants.iter().any(| v | v == & quadruple_url_encode("<img src=x>")));
    }
    #[test]
    fn test_apply_adaptive_encoding_no_block() {
        let variants = apply_adaptive_encoding("<img>", &[]);
        assert_eq!(variants.len(), 1, "no blocked chars = no extra variants");
        assert_eq!(variants[0], "<img>");
    }
    #[test]
    fn test_selective_html_encode() {
        let result = selective_html_encode("<img src='x'>", &['<', '>']);
        assert!(! result.contains('<'));
        assert!(! result.contains('>'));
        assert!(result.contains("src='x'"));
    }
}
