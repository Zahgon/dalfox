use crate::target_parser::Target;
/// Build the blind-XSS payload(s) for a callback URL.
///
/// When `custom_template_path` is provided, every non-empty,
/// non-`#`-comment line that contains `{callback}` is treated as a
/// template and `{callback}` is substituted with `callback_url`. Lines
/// without `{callback}` are reported via stderr and dropped — that's
/// the contract advertised by `--custom-blind-xss-payload`. If no
/// usable lines exist in the file (or it can't be read), fall back to
/// the built-in template.
fn build_blind_payloads(
    callback_url: &str,
    custom_template_path: Option<&str>,
) -> Vec<String> {
    panic!("STUB: not implemented");
}
pub async fn blind_scanning(
    target: &Target,
    callback_url: &str,
    custom_template_path: Option<&str>,
) {
    panic!("STUB: not implemented");
}
async fn send_blind_request(
    target: &Target,
    param_name: &str,
    payload: &str,
    param_type: &str,
) {
    panic!("STUB: not implemented");
}
/// Discover HTML `<form>` elements on the target page and submit the Blind XSS
/// payload to each same-origin POST form, one request per injectable text-like
/// field. Non-text inputs (hidden, file, submit, button, image, reset,
/// checkbox, radio) and `<select>` keep their original value so CSRF tokens
/// and similar state survive the injection.
///
/// GET forms are skipped because their fields overlap with the existing
/// query-param blind injection in [`blind_scanning`]. Cross-origin form
/// actions are skipped to avoid unintended outbound requests. Multipart
/// forms are also skipped in this first pass.
pub async fn blind_scan_forms(
    target: &Target,
    callback_url: &str,
    custom_template_path: Option<&str>,
) {
    panic!("STUB: not implemented");
}
/// Build a `Cookie:` header value once, returning None if the target has no
/// cookies configured.
fn build_cookie_header(cookies: &[(String, String)]) -> Option<String> {
    panic!("STUB: not implemented");
}
/// Returns true when an `input`/`textarea`/`select` node accepts free-form
/// user-controlled text, so substituting the Blind XSS payload there makes
/// sense. Non-text-bearing inputs (hidden, file, submit, button, image,
/// reset, checkbox, radio) and `<select>` keep their original value so CSRF
/// tokens and option choices survive.
fn is_injectable_input(el: &scraper::element_ref::ElementRef<'_>) -> bool {
    panic!("STUB: not implemented");
}
/// Same-origin check: scheme + host + port must match.
fn is_same_origin(a: &url::Url, b: &url::Url) -> bool {
    panic!("STUB: not implemented");
}
#[cfg(test)]
mod tests;
