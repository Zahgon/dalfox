/// Dynamically build HTML payloads by combining base templates with JavaScript execution
/// primitives from XSS_JAVASCRIPT_PAYLOADS.
/// This replaces the previous static XSS_HTML_PAYLOADS constant to ensure automatic synchronization
/// when JavaScript payload list changes.
/// Expose useful HTML tag names commonly leveraged in XSS contexts
pub fn useful_html_tag_names() -> &'static [&'static str] {
    panic!("STUB: not implemented");
}
pub fn get_dynamic_xss_html_payloads() -> Vec<String> {
    panic!("STUB: not implemented");
}
/// Generate mXSS (mutation XSS) payloads that exploit browser HTML parser quirks
/// such as namespace confusion, innerHTML re-parsing, and DOMPurify bypass patterns.
pub fn get_mxss_payloads() -> Vec<String> {
    panic!("STUB: not implemented");
}
/// Generate protocol-based injection payloads for src/href attributes
/// (iframe, embed, object, a href, etc.)
/// These target contexts where a parameter value is placed directly into a `src` or `href`
/// attribute, allowing `javascript:` or `data:` URI execution.
pub fn get_protocol_injection_payloads() -> Vec<String> {
    panic!("STUB: not implemented");
}
#[cfg(test)]
mod tests;
