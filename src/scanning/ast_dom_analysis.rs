//! AST-based DOM XSS detection
//!
//! This module provides JavaScript AST parsing and taint analysis to detect
//! potential DOM-based XSS vulnerabilities by tracking data flow from untrusted
//! sources to dangerous sinks.
use oxc_allocator::Allocator;
use oxc_ast::ast::*;
use oxc_parser::Parser;
use oxc_span::{GetSpan, SourceType};
use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;
/// Represents a potential DOM XSS vulnerability found via AST analysis
#[derive(Debug, Clone)]
pub struct DomXssVulnerability {
    /// Line number where the vulnerability was detected
    pub line: u32,
    /// Column number where the vulnerability was detected
    pub column: u32,
    /// The source of tainted data (e.g., "location.search")
    pub source: String,
    /// The sink where tainted data is used (e.g., "innerHTML")
    pub sink: String,
    /// Code snippet showing the vulnerable operation
    pub snippet: String,
    /// Description of the vulnerability
    pub description: String,
}
/// Lightweight summary for a function declaration.
/// Maps parameter index to a sink reached when that parameter is tainted.
struct FunctionSummary {
    tainted_param_sinks: HashMap<usize, String>,
    tainted_param_returns: HashMap<usize, String>,
    return_without_tainted_params: Option<String>,
}
#[derive(Clone)]
struct BoundArgInfo {
    tainted: bool,
    source: Option<String>,
}
#[derive(Clone)]
struct BoundCallableAlias {
    target: String,
    bound_args: Vec<BoundArgInfo>,
}
/// What a Promise in a `fetch().then(…).then(…)` chain resolves to, threaded
/// from one `.then` callback's return value to the next callback's parameter.
#[derive(Clone)]
enum PromiseValueKind {
    /// The value is a `fetch()` `Response` object — its `.text()`/`.json()`
    /// reads are tainted network data.
    Response,
    /// The value is tainted, carrying the given source label.
    Tainted(String),
    /// The value is not (known to be) tainted.
    Unknown,
}
/// AST visitor for DOM XSS analysis
struct DomXssVisitor<'a> {
    /// Set of tainted variable names
    tainted_vars: HashSet<String>,
    /// Map of variable aliases (e.g., var x = location.search)
    var_aliases: HashMap<String, String>,
    /// List of detected vulnerabilities
    vulnerabilities: Vec<DomXssVulnerability>,
    /// Known DOM sources (untrusted input sources)
    sources: &'static HashSet<&'static str>,
    /// Known DOM sinks (dangerous operations)
    sinks: &'static HashSet<&'static str>,
    /// Known sanitizers
    sanitizers: &'static HashSet<&'static str>,
    /// Function summaries used for lightweight inter-procedural taint tracking
    function_summaries: HashMap<String, FunctionSummary>,
    /// Track `instanceVar -> ClassName` for class instance method summary resolution.
    instance_classes: HashMap<String, String>,
    /// Track aliases produced by `.bind()` calls.
    bound_function_aliases: HashMap<String, BoundCallableAlias>,
    /// Internal flag for summary collection of tainted return values
    collecting_tainted_returns: bool,
    /// Internal buffer for tainted return sources while collecting summaries
    tainted_return_sources: Vec<String>,
    /// Source code for line/column calculation
    source_code: &'a str,
    /// Precomputed byte offsets of line starts for O(log n) span → line/column lookup
    line_starts: Vec<usize>,
    /// Field-level taint tracking: "obj.field" -> source
    field_taints: HashMap<String, String>,
    /// Top-level global variable taint tracking
    global_taints: HashSet<String>,
    /// Track `urlVar -> base source` for `new URL(tainted)` instances.
    url_object_sources: HashMap<String, String>,
    /// Track `paramsVar -> base source` for `url.searchParams` aliases.
    url_search_params_sources: HashMap<String, String>,
    /// Track variables known to hold URLSearchParams objects.
    url_search_params_objects: HashSet<String>,
    /// Track `paramsVar.key -> upstream source` for URLSearchParams set/get reparses.
    url_search_params_field_sources: HashMap<String, String>,
    /// Variables that hold a `<script>` element created via
    /// `document.createElement('script')`. Assigning a tainted value to
    /// `.text` / `.textContent` / `.innerText` / `.innerHTML` on these
    /// variables runs the value as JS once the element is appended, which
    /// is otherwise indistinguishable from a harmless text assignment.
    script_element_vars: HashSet<String>,
    /// IDs of `<script>` elements observed in the surrounding HTML.
    /// When `document.getElementById('id')` resolves to one of these,
    /// the returned element is a real `<script>` and text-property
    /// assignments execute as JS, even though the call is inline and
    /// never bound to a variable. Populated by the HTML pre-scan in
    /// `ast_integration::extract_script_element_ids`.
    script_element_ids: HashSet<String>,
    /// Callback parameters currently bound to a `fetch()` `Response`
    /// object — the first `.then(resp => …)` of a fetch chain. While such
    /// a parameter is in scope, `resp.text()` / `resp.json()` read the
    /// network response body, which is an untrusted DOM-XSS source. The
    /// set is pushed/popped as the promise-chain driver enters and leaves
    /// each callback so the binding never leaks past its callback.
    response_object_vars: HashSet<String>,
    /// Nesting depth of conditional/loop/switch/try branch bodies currently
    /// being walked. The analysis is flow-insensitive, so taint is a *union*
    /// over paths: it is always added, but only *cleared* on an unconditional
    /// reassignment (`branch_depth == 0`). Clearing inside a branch would
    /// wrongly drop taint set on a sibling path — e.g.
    /// `if (c) out = taint; else out = 'x'; sink(out)`.
    branch_depth: u32,
}
const DOM_SOURCES: &[&str] = &[
    "location.search",
    "location.hash",
    "location.href",
    "location.pathname",
    "document.URL",
    "document.documentURI",
    "document.URLUnencoded",
    "document.baseURI",
    "document.cookie",
    "document.referrer",
    "window.name",
    "window.location",
    "window.location.hash",
    "window.location.search",
    "window.location.href",
    "window.location.pathname",
    "self.location",
    "self.location.hash",
    "self.location.search",
    "self.location.href",
    "self.location.pathname",
    "top.location",
    "parent.location",
    "localStorage",
    "sessionStorage",
    "localStorage.getItem",
    "sessionStorage.getItem",
    "event.data",
    "e.data",
    "event.newValue",
    "e.newValue",
    "event.oldValue",
    "e.oldValue",
    "e.target.value",
    "event.target.value",
    "window.opener",
    "URLSearchParams",
    "import.meta.url",
    "location.origin",
    "location.host",
    "history.state",
    "document.domain",
    "Response.text",
    "Response.json",
    "XMLHttpRequest.responseText",
    "XMLHttpRequest.response",
    "event.clipboardData.getData",
    "e.clipboardData.getData",
    "navigator.clipboard.readText",
    "event.key",
    "e.key",
    "event.code",
    "e.code",
    "event.target.innerText",
    "e.target.innerText",
    "event.target.textContent",
    "e.target.textContent",
    "event.target.innerHTML",
    "e.target.innerHTML",
];
const DOM_SINKS: &[&str] = &[
    "innerHTML",
    "outerHTML",
    "insertAdjacentHTML",
    "createContextualFragment",
    "document.write",
    "document.writeln",
    "eval",
    "setTimeout",
    "setInterval",
    "Function",
    "execScript",
    "location.href",
    "location.assign",
    "location.replace",
    "src",
    "srcdoc",
    "href",
    "xlink:href",
    "setAttribute",
    "html",
    "append",
    "prepend",
    "after",
    "before",
    "execCommand",
    "setHTMLUnsafe",
];
const DOM_SANITIZERS: &[&str] = &[
    "DOMPurify.sanitize",
    "encodeURIComponent",
    "encodeURI",
    "encodeHTML",
    "escapeHTML",
    "document.createTextNode",
    "createTextNode",
    "sanitizeHtml",
    "xss",
    "filterXSS",
    "he.encode",
    "he.escape",
    "_.escape",
    "escapeHtml",
    "htmlEscape",
    "htmlEncode",
    "sanitizeHTML",
    "validator.escape",
];
static STATIC_SOURCES: LazyLock<HashSet<&'static str>> = LazyLock::new(|| {
    let mut set = HashSet::with_capacity(DOM_SOURCES.len());
    set.extend(DOM_SOURCES.iter().copied());
    set
});
static STATIC_SINKS: LazyLock<HashSet<&'static str>> = LazyLock::new(|| {
    let mut set = HashSet::with_capacity(DOM_SINKS.len());
    set.extend(DOM_SINKS.iter().copied());
    set
});
static STATIC_SANITIZERS: LazyLock<HashSet<&'static str>> = LazyLock::new(|| {
    let mut set = HashSet::with_capacity(DOM_SANITIZERS.len());
    set.extend(DOM_SANITIZERS.iter().copied());
    set
});
impl<'a> DomXssVisitor<'a> {
    fn extract_static_string_argument(
        call: &CallExpression<'a>,
        idx: usize,
    ) -> Option<String> {
        panic!("STUB: not implemented");
    }
    fn normalize_search_param_source(&self, source: &str) -> String {
        panic!("STUB: not implemented");
    }
    fn compose_search_param_source(
        &self,
        base_source: &str,
        param_name: &str,
    ) -> String {
        panic!("STUB: not implemented");
    }
    fn storage_get_source(
        &self,
        call: &CallExpression<'a>,
        callee_str: &str,
    ) -> Option<String> {
        panic!("STUB: not implemented");
    }
    fn url_source_from_argument(&self, arg: &Argument<'a>) -> Option<String> {
        panic!("STUB: not implemented");
    }
    fn url_object_source_from_new_expression(
        &self,
        new_expr: &NewExpression<'a>,
    ) -> Option<String> {
        panic!("STUB: not implemented");
    }
    fn url_object_source_for_expr(&self, expr: &Expression<'a>) -> Option<String> {
        panic!("STUB: not implemented");
    }
    fn url_search_params_source_for_member(
        &self,
        member: &StaticMemberExpression<'a>,
    ) -> Option<String> {
        panic!("STUB: not implemented");
    }
    fn url_search_params_source_for_expr(
        &self,
        expr: &Expression<'a>,
    ) -> Option<String> {
        panic!("STUB: not implemented");
    }
    fn url_search_params_get_source(
        &self,
        call: &CallExpression<'a>,
        object: &Expression<'a>,
    ) -> Option<String> {
        panic!("STUB: not implemented");
    }
    fn url_search_params_field_key(var_name: &str, param_name: &str) -> String {
        panic!("STUB: not implemented");
    }
    fn url_search_params_field_source_for_expr(
        &self,
        expr: &Expression<'a>,
        param_name: &str,
    ) -> Option<String> {
        panic!("STUB: not implemented");
    }
    fn clear_url_search_params_field_sources(&mut self, var_name: &str) {
        panic!("STUB: not implemented");
    }
    fn clone_url_search_params_field_sources(&mut self, from: &str, to: &str) {
        panic!("STUB: not implemented");
    }
    fn clone_url_search_params_field_sources_from_expr(
        &mut self,
        expr: &Expression<'a>,
        target: &str,
    ) {
        panic!("STUB: not implemented");
    }
    fn new(source_code: &'a str) -> Self {
        panic!("STUB: not implemented");
    }
    fn with_script_element_ids(mut self, ids: HashSet<String>) -> Self {
        panic!("STUB: not implemented");
    }
    /// Recognise `document.createElement('script')` (and the spelling variants
    /// the AST gives us) so the caller can remember which JS variables hold a
    /// script element. We accept the call with a case-insensitive `script`
    /// argument because HTML element tag names are case-insensitive.
    fn expr_creates_script_element(&self, expr: &Expression<'a>) -> bool {
        panic!("STUB: not implemented");
    }
    /// Property names that, when assigned on a `<script>` element variable,
    /// turn the assigned value into executable JavaScript once the element
    /// is inserted into the document. `text` / `textContent` / `innerText`
    /// all set the script body; `innerHTML` does the same and additionally
    /// re-parses tag soup inside. We do *not* include `src` here because
    /// `src` is already covered by the generic URL-attribute sink path.
    fn is_script_element_text_sink_prop(prop: &str) -> bool {
        panic!("STUB: not implemented");
    }
    /// Decide whether an expression resolves to a `<script>` DOM element.
    /// Covers:
    ///   * identifiers previously assigned a script element
    ///     (`document.createElement('script')` or a script lookup);
    ///   * inline `document.getElementById('id')` when `id` matches a
    ///     `<script id="...">` observed in the surrounding HTML;
    ///   * inline `document.querySelector(...)` / `querySelectorAll(...)[N]`
    ///     when the selector statically picks a script element;
    ///   * `document.getElementsByTagName('script')[N]` /
    ///     `document.scripts[N]`.
    ///
    /// The selector parsing is intentionally conservative — only fully
    /// static literal arguments resolve, so a dynamic selector never
    /// false-positives on a non-script element.
    fn expr_resolves_to_script_element(&self, expr: &Expression<'a>) -> bool {
        panic!("STUB: not implemented");
    }
    fn call_resolves_to_script_element(&self, call: &CallExpression<'a>) -> bool {
        panic!("STUB: not implemented");
    }
    fn computed_member_resolves_to_script_element(
        &self,
        member: &ComputedMemberExpression<'a>,
    ) -> bool {
        panic!("STUB: not implemented");
    }
    fn call_first_arg_eq_ignore_case(call: &CallExpression<'a>, expected: &str) -> bool {
        panic!("STUB: not implemented");
    }
    /// Static-selector matcher for "this picks a `<script>`."
    /// Accepts the conservative shapes that appear in real bundles —
    /// `script`, `script#id`, `script[id="x"]`, `script.cls`, `script[*]`.
    /// Combinators (`,`, ` `, `>`, `+`, `~`) are rejected so we never
    /// claim a selector resolves to script when the rightmost element
    /// could be anything.
    fn selector_targets_script(selector: &str) -> bool {
        panic!("STUB: not implemented");
    }
    /// Get a string representation of an expression if it's an identifier or member expression
    fn get_expr_string(&self, expr: &Expression) -> Option<String> {
        panic!("STUB: not implemented");
    }
    /// Get string representation of static member expression
    fn get_member_string(&self, member: &StaticMemberExpression) -> Option<String> {
        panic!("STUB: not implemented");
    }
    /// Get string representation of computed member property if statically resolvable.
    fn get_computed_property_string(
        &self,
        member: &ComputedMemberExpression<'a>,
    ) -> Option<String> {
        panic!("STUB: not implemented");
    }
    /// Get string representation of computed member expression when property is literal.
    fn get_computed_member_string(
        &self,
        member: &ComputedMemberExpression<'a>,
    ) -> Option<String> {
        panic!("STUB: not implemented");
    }
    /// Property names that are dangerous when assigned as member properties.
    fn is_assignment_sink_property(&self, prop_name: &str) -> bool {
        panic!("STUB: not implemented");
    }
    /// Pattern-based sanitizer name detection for names not in the explicit allowlist.
    /// Matches specific combinations: "sanitize"+"html"/"xss", "escape"+"html"/"xss",
    /// "encode"+"html".
    fn is_likely_sanitizer_name(name: &str) -> bool {
        panic!("STUB: not implemented");
    }
    /// Evaluate an expression to a static string when possible.
    fn eval_static_string_expr(&self, expr: &Expression<'a>) -> Option<String> {
        panic!("STUB: not implemented");
    }
    fn eval_static_string_arg(&self, arg: &Argument<'a>) -> Option<String> {
        panic!("STUB: not implemented");
    }
    fn get_property_key_name(&self, key: &PropertyKey<'a>) -> Option<String> {
        panic!("STUB: not implemented");
    }
    fn get_summary_object_prefix(&self, expr: &Expression<'a>) -> Option<String> {
        panic!("STUB: not implemented");
    }
    /// Resolve a callable summary key from an expression.
    /// Examples:
    /// - `render` -> `render`
    /// - `helper.render` -> `helper.render`
    /// - `inst.render` where `inst` is `new Renderer()` -> `Renderer.render`
    fn get_summary_key_for_callee_expr(&self, expr: &Expression<'a>) -> Option<String> {
        panic!("STUB: not implemented");
    }
    fn get_callee_property_name(&self, callee: &Expression<'a>) -> Option<String> {
        panic!("STUB: not implemented");
    }
    fn get_callee_object_expr<'b>(
        &self,
        callee: &'b Expression<'a>,
    ) -> Option<&'b Expression<'a>> {
        panic!("STUB: not implemented");
    }
    /// Walk the object chain of a member-expression callee and return true
    /// when the chain terminates in a `$(...)` or `jQuery(...)` call.
    ///
    /// Used to gate native-vs-jQuery DOM insertion methods (`append`,
    /// `prepend`, `after`, `before`). On a native `Element` these methods
    /// insert string arguments as text nodes — no HTML parsing, no script
    /// execution — so they are NOT XSS sinks. They only behave as sinks
    /// when called on a jQuery selector chain, where `.append(html)`
    /// invokes `innerHTML` semantics under the hood.
    ///
    /// Handles chains like `$('#x').append(...)` and
    /// `$('#x').find('.y').append(...)` by following the `object` link of
    /// each intermediate `StaticMemberExpression` / `CallExpression`.
    fn callee_receiver_is_jquery_chain(callee: &Expression<'a>) -> bool {
        panic!("STUB: not implemented");
    }
    /// The non-empty constant string that must appear at the *start* of
    /// `expr`'s value, when statically determinable. Used to decide whether a
    /// jQuery `$()` argument is forced into selector mode (a leading
    /// `#`/`.`/tag char) or can be parsed as HTML (no static prefix, or a
    /// leading `<`).
    ///
    /// Returns `None` when no non-empty static leading text can be determined
    /// — including a template literal that opens with `${expr}` (empty first
    /// quasi), where the runtime prefix is dynamic.
    fn static_leading_string(&self, expr: &Expression<'a>) -> Option<String> {
        panic!("STUB: not implemented");
    }
    /// True when a jQuery `$()` / `jQuery()` argument is pinned into *selector*
    /// mode by a constant leading character (`#id`, `.class`, `tag`, `[attr]`,
    /// …). jQuery only builds DOM nodes (the XSS-relevant path) when the first
    /// non-whitespace character of the string is `<`, so a constant non-`<`
    /// prefix means the tainted tail can never start an HTML tag — suppress.
    ///
    /// No static prefix (`$(taint)`, `$(decodeURIComponent(...))`) or a
    /// leading `<` (`$('<div>' + taint)`) does NOT force selector mode, so the
    /// constructor can create elements and we keep the finding.
    fn jquery_arg_forces_selector(&self, expr: &Expression<'a>) -> bool {
        panic!("STUB: not implemented");
    }
    /// Recognise the `fetch(...)` global call (bare, or via `window`/`self`/
    /// `globalThis`). Its returned Promise resolves to a `Response`.
    fn is_fetch_call(&self, call: &CallExpression<'a>) -> bool {
        panic!("STUB: not implemented");
    }
    /// True when `expr` is `await fetch(...)` (through parentheses) — the
    /// awaited value is a `Response`, so a variable bound to it has
    /// `.text()`/`.json()` reads that are tainted network data (issue #1024).
    fn awaited_fetch_var(&self, expr: &Expression<'a>) -> bool {
        panic!("STUB: not implemented");
    }
    /// If `call` invokes a Promise combinator (`.then` / `.catch` / `.finally`),
    /// return the method name.
    fn promise_method_name(call: &CallExpression<'a>) -> Option<&'static str> {
        panic!("STUB: not implemented");
    }
    /// True when this `.then`/`.catch`/`.finally` call sits on a Promise chain
    /// whose root is a `fetch(...)` call. Walks the receiver chain down through
    /// nested combinators.
    fn promise_chain_roots_at_fetch(&self, call: &CallExpression<'a>) -> bool {
        panic!("STUB: not implemented");
    }
    /// First `return <expr>;` argument in a callback's block body, used to
    /// thread the resolved value of one `.then` callback into the next.
    fn first_return_expr<'b>(stmts: &'b [Statement<'a>]) -> Option<&'b Expression<'a>> {
        panic!("STUB: not implemented");
    }
    fn build_bound_alias_from_bind_call(
        &self,
        bind_call: &CallExpression<'a>,
    ) -> Option<BoundCallableAlias> {
        panic!("STUB: not implemented");
    }
    fn resolve_param_argument_taint(
        &self,
        call: &CallExpression<'a>,
        alias: Option<&BoundCallableAlias>,
        param_idx: usize,
    ) -> (bool, Option<String>) {
        panic!("STUB: not implemented");
    }
    fn resolve_apply_argument_taint_at(
        &self,
        arg_array: &Argument<'a>,
        param_idx: usize,
    ) -> (bool, Option<String>) {
        panic!("STUB: not implemented");
    }
    fn resolve_apply_static_string_at(
        &self,
        arg_array: &Argument<'a>,
        param_idx: usize,
    ) -> Option<String> {
        panic!("STUB: not implemented");
    }
    fn resolve_wrapper_param_argument_taint(
        &self,
        call: &CallExpression<'a>,
        wrapper_name: &str,
        alias: Option<&BoundCallableAlias>,
        param_idx: usize,
    ) -> (bool, Option<String>) {
        panic!("STUB: not implemented");
    }
    fn resolve_reflect_apply_param_argument_taint(
        &self,
        call: &CallExpression<'a>,
        alias: Option<&BoundCallableAlias>,
        param_idx: usize,
    ) -> (bool, Option<String>) {
        panic!("STUB: not implemented");
    }
    fn get_alias_for_expr(&self, expr: &Expression<'a>) -> Option<&BoundCallableAlias> {
        panic!("STUB: not implemented");
    }
    fn get_callable_target_alias_from_argument(
        &self,
        arg: &Argument<'a>,
    ) -> Option<&BoundCallableAlias> {
        panic!("STUB: not implemented");
    }
    fn get_callable_target_key_from_argument(
        &self,
        arg: &Argument<'a>,
    ) -> Option<String> {
        panic!("STUB: not implemented");
    }
    fn get_sink_name_for_callable_expr(&self, expr: &Expression<'a>) -> Option<String> {
        panic!("STUB: not implemented");
    }
    fn get_alias_for_callee_identifier(
        &self,
        call: &CallExpression<'a>,
    ) -> Option<&BoundCallableAlias> {
        panic!("STUB: not implemented");
    }
    /// Check taint/source hint for a call argument
    fn argument_taint_and_source(&self, arg: &Argument<'a>) -> (bool, Option<String>) {
        panic!("STUB: not implemented");
    }
    /// Determine whether a call expression yields tainted data and provide source hint.
    fn call_taint_and_source(
        &self,
        call: &CallExpression<'a>,
    ) -> (bool, Option<String>) {
        panic!("STUB: not implemented");
    }
    /// Source label when `member` reads an `XMLHttpRequest` response body
    /// (`xhr.responseText` / `xhr.response`) on a variable known to hold a
    /// `new XMLHttpRequest()` instance (issue #1024). The Ajax response is
    /// server/network-controlled and routinely echoes a reflected/stored
    /// param, so reading it is an untrusted DOM-XSS source.
    fn xhr_response_source_for_member(
        &self,
        member: &StaticMemberExpression<'a>,
    ) -> Option<String> {
        panic!("STUB: not implemented");
    }
    /// Check if expression is tainted
    fn is_tainted(&self, expr: &Expression) -> bool {
        panic!("STUB: not implemented");
    }
    /// Report a vulnerability with an optional explicit source
    fn report_vulnerability_with_source(
        &mut self,
        span: oxc_span::Span,
        sink: &str,
        description: &str,
        explicit_source: Option<String>,
    ) {
        panic!("STUB: not implemented");
    }
    /// Walk through statements
    fn walk_statements(&mut self, stmts: &[Statement<'a>]) {
        panic!("STUB: not implemented");
    }
    /// Collect function declarations before statement traversal so hoisted calls are recognized.
    fn collect_function_declarations(&mut self, stmts: &[Statement<'a>]) {
        panic!("STUB: not implemented");
    }
    fn extract_param_names(&self, params: &FormalParameters<'a>) -> Vec<String> {
        panic!("STUB: not implemented");
    }
    fn register_function_summary(
        &mut self,
        function_name: String,
        params: Vec<String>,
        body_stmts: &[Statement<'a>],
    ) {
        panic!("STUB: not implemented");
    }
    fn register_function_declaration(&mut self, func_decl: &Function<'a>) {
        panic!("STUB: not implemented");
    }
    fn register_object_literal_method_summaries(
        &mut self,
        object_name: &str,
        obj: &ObjectExpression<'a>,
    ) {
        panic!("STUB: not implemented");
    }
    fn register_class_method_summaries_for_name(
        &mut self,
        class_name: &str,
        class_decl: &Class<'a>,
    ) {
        panic!("STUB: not implemented");
    }
    /// Walk through a single statement
    fn walk_statement(&mut self, stmt: &Statement<'a>) {
        panic!("STUB: not implemented");
    }
    /// Walk through a variable declarator
    fn walk_variable_declarator(&mut self, decl: &VariableDeclarator<'a>) {
        panic!("STUB: not implemented");
    }
    /// Find a source in an expression (for alias tracking)
    fn find_source_in_expr(&self, expr: &Expression<'a>) -> Option<String> {
        panic!("STUB: not implemented");
    }
    /// Walk through an expression
    fn walk_expression(&mut self, expr: &Expression<'a>) {
        panic!("STUB: not implemented");
    }
    /// Report `import(tainted)` as a code-execution sink and walk the
    /// specifier for any nested sinks. A tainted module specifier (a
    /// `data:text/javascript,…` URL or a remote/`//host` URL derived from
    /// `location.*`, `URLSearchParams`, `name`, `document.referrer`, …) loads
    /// and runs an attacker-controlled ES module — a real DOM XSS.
    fn walk_import_expression(&mut self, import_expr: &ImportExpression<'a>) {
        panic!("STUB: not implemented");
    }
    /// Drive a `fetch().then(...)…` Promise chain (issue #1024): walk each
    /// callback body so nested sinks fire, threading the resolved value
    /// (`Response`, then the awaited text/json) from one callback's return
    /// into the next callback's parameter. Returns the kind the chain
    /// ultimately resolves to (unused at the top level).
    fn promise_kind_of_call(&mut self, call: &CallExpression<'a>) -> PromiseValueKind {
        panic!("STUB: not implemented");
    }
    fn promise_kind_of_expr(&mut self, expr: &Expression<'a>) -> PromiseValueKind {
        panic!("STUB: not implemented");
    }
    /// Walk a `.then`/`.catch`/`.finally` callback with its first parameter
    /// bound to the incoming Promise value, then report the value its body
    /// returns so the next `.then` in the chain sees it.
    fn process_promise_callback(
        &mut self,
        cb_arg: &Argument<'a>,
        incoming: PromiseValueKind,
    ) -> PromiseValueKind {
        panic!("STUB: not implemented");
    }
    /// Handle a named `.then(namedFn)` callback against the resolved promise
    /// value. When the incoming value is tainted and the callback's summary
    /// says its first parameter reaches a sink (e.g.
    /// `fetch().then(r => r.text()).then(render)` with
    /// `function render(t){ el.innerHTML = t; }`), report it — the
    /// fetch-chain driver consumed the call, so the normal function-summary
    /// call-site path never runs for this reference. Also propagate the
    /// callback's tainted return so the next `.then` sees it.
    fn named_promise_callback_kind(
        &mut self,
        fn_name: &str,
        span: oxc_span::Span,
        incoming: &PromiseValueKind,
    ) -> PromiseValueKind {
        panic!("STUB: not implemented");
    }
    fn first_param_name(params: &FormalParameters<'a>) -> Option<String> {
        panic!("STUB: not implemented");
    }
    fn walk_event_handler_body(
        &mut self,
        param_name: &str,
        event_source: &str,
        statements: &oxc_allocator::Vec<'a, Statement<'a>>,
    ) {
        panic!("STUB: not implemented");
    }
    fn message_event_source_for_receiver(&self, receiver: &Expression<'a>) -> String {
        panic!("STUB: not implemented");
    }
    fn event_listener_source(
        &self,
        receiver: &Expression<'a>,
        arg: Option<&Argument<'a>>,
    ) -> Option<String> {
        panic!("STUB: not implemented");
    }
    fn analyze_onmessage_assignment(
        &mut self,
        span: oxc_span::Span,
        receiver: &Expression<'a>,
        property_name: &str,
        right: &Expression<'a>,
    ) {
        panic!("STUB: not implemented");
    }
    /// Walk through an assignment expression
    fn walk_assignment_expression(&mut self, assign: &AssignmentExpression<'a>) {
        panic!("STUB: not implemented");
    }
    /// Walk through a call expression
    fn walk_call_expression(&mut self, call: &CallExpression<'a>) {
        panic!("STUB: not implemented");
    }
}
/// AST-based DOM XSS analyzer
#[derive(Default)]
pub struct AstDomAnalyzer {
    /// IDs of `<script>` elements gathered from the surrounding HTML
    /// (see `ast_integration::extract_script_element_ids`). Empty when
    /// the caller has no HTML context.
    script_element_ids: HashSet<String>,
}
impl AstDomAnalyzer {
    /// Create a new AST DOM analyzer
    pub fn new() -> Self {
        panic!("STUB: not implemented");
    }
    /// Attach the set of `<script>` element IDs from the surrounding HTML
    /// so `document.getElementById('id').innerText = tainted` can be
    /// recognised as a JS-eval sink even when the lookup is inline.
    pub fn with_script_element_ids(mut self, ids: HashSet<String>) -> Self {
        panic!("STUB: not implemented");
    }
    /// Analyze JavaScript source code for DOM XSS vulnerabilities
    pub fn analyze(
        &self,
        source_code: &str,
    ) -> Result<Vec<DomXssVulnerability>, String> {
        panic!("STUB: not implemented");
    }
}
#[cfg(test)]
mod tests;
