use std::sync::OnceLock;
static OPEN_MARKER: OnceLock<String> = OnceLock::new();
static INNER_MARKER: OnceLock<String> = OnceLock::new();
static CLOSE_MARKER: OnceLock<String> = OnceLock::new();
static CLASS_MARKER: OnceLock<String> = OnceLock::new();
static ID_MARKER: OnceLock<String> = OnceLock::new();
static BRACKETED_MARKER: OnceLock<String> = OnceLock::new();
static OPEN_INNER: OnceLock<String> = OnceLock::new();
static INNER_CLOSE: OnceLock<String> = OnceLock::new();
fn short_id(seed: &str) -> String {
    panic!("STUB: not implemented");
}
pub fn open_marker() -> &'static str {
    panic!("STUB: not implemented");
}
/// Middle segment of the sandwich probe. Distinct prefix (`dlxmid`) so
/// `classify_probe_reflection` can identify it without colliding with
/// `open_marker()` or `close_marker()`.
pub fn inner_marker() -> &'static str {
    panic!("STUB: not implemented");
}
pub fn close_marker() -> &'static str {
    panic!("STUB: not implemented");
}
pub fn class_marker() -> &'static str {
    panic!("STUB: not implemented");
}
pub fn id_marker() -> &'static str {
    panic!("STUB: not implemented");
}
/// Sandwich probe value: `OPEN + INNER + CLOSE`. Used by Stage 0/1/2
/// (discovery + mining + sentinel) so that response analysis can tell
/// apart a full reflection from a prefix-/suffix-stripped variant. The
/// substring `open_marker()` is preserved within this value, so legacy
/// callers that still do `text.contains(open_marker())` keep working.
pub fn bracketed_marker() -> &'static str {
    panic!("STUB: not implemented");
}
fn open_inner() -> &'static str {
    panic!("STUB: not implemented");
}
fn inner_close() -> &'static str {
    panic!("STUB: not implemented");
}
/// How the bracketed probe value reflected back. Captures the cases
/// where a server-side filter strips a prefix or suffix off the input
/// before echoing — those would be missed by a single-token
/// `text.contains(open_marker())` check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeReflection {
    /// `OPEN + INNER + CLOSE` intact in the response.
    Full,
    /// `OPEN + INNER` present but `CLOSE` was stripped (suffix-strip filter).
    PrefixOnly,
    /// `INNER + CLOSE` present but `OPEN` was stripped (prefix-strip filter).
    SuffixOnly,
    /// Only `INNER` is in the response — both wraps were stripped or the
    /// server extracted a regex capture from the value.
    InnerOnly,
    /// Nothing matched.
    None,
}
impl ProbeReflection {
    /// Whether any of the four reflected forms was detected.
    pub fn detected(self) -> bool {
        panic!("STUB: not implemented");
    }
}
/// Layered substring check: cheap `contains(inner)` first; only escalate
/// to the longer composite checks when the inner anchor is present.
pub fn classify_probe_reflection(text: &str) -> ProbeReflection {
    panic!("STUB: not implemented");
}
#[cfg(test)]
mod tests;
