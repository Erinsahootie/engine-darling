//! diag: structured capture of Darling / dyld stderr (Lane 3).
//!
//! Std-only, self-contained (not yet wired into `lib.rs` — integration
//! is a separate lane; verify standalone with `rustc --test diag.rs`).
//!
//! Real macOS/Darling failures are multi-line dyld blocks:
//!
//! ```text
//! dyld[4242]: Library not loaded: /System/Library/Frameworks/AppKit.framework/Versions/C/AppKit
//!   Referenced from: <...> /Users/alice/Apps/Foo.app/Contents/MacOS/Foo
//!   Reason: image not found
//! dyld: Symbol not found: _OBJC_CLASS_$_NSWindow
//!   Referenced from: /home/alice/Foo
//!   Expected in: /System/Library/Frameworks/AppKit.framework/Versions/C/AppKit
//! ```
//!
//! [`parse_stderr`] folds each block into one [`Diag`], classifies it
//! (missing library/framework, missing symbol, AppKit / Swift-overlay
//! gaps, trap/abort, Metal / WebKit unavailability), redacts home
//! paths and credentials, dedupes repeats (counting them), and caps
//! the result so a spewing child cannot flood a report.
//!
//! Nothing here executes, fetches, or guesses a fix: `upstream_hint`
//! says where the gap belongs (Darling upstream vs. the app bundle),
//! `user_message` is the plain-language version safe to show.

/// Default maximum diagnostics returned by [`parse_stderr`].
pub const DEFAULT_CAP: usize = 32;
/// Hard cap on any single extracted field, in chars.
pub const MAX_FIELD_CHARS: usize = 512;
/// Hard cap on lines scanned, so pathological stderr stays cheap.
pub const MAX_LINES_SCANNED: usize = 20_000;

/// What kind of failure a diagnostic describes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DiagKind {
    /// `Library not loaded: …` for a plain `.dylib` (no framework).
    LibraryNotLoaded,
    /// `Symbol not found: …` (incl. lazy/weak symbol variants).
    SymbolNotFound,
    /// `Library not loaded: …/X.framework/…` for a non-AppKit framework.
    MissingFramework,
    /// AppKit framework/symbol gap — Darling's AppKit is partial, so
    /// this is called out separately from generic frameworks.
    AppKitUnavailable,
    /// Swift runtime/overlay dylib gap (`libswift*.dylib`, SwiftUI /
    /// AppKit Swift overlays, unresolved Swift symbols).
    SwiftOverlayMissing,
    /// Process died by trap/abort/illegal instruction, no dyld cause.
    TrapAbort,
    /// Metal device/layer creation failed (no GPU passthrough).
    MetalUnavailable,
    /// WebKit framework/process failure.
    WebKitUnavailable,
    /// SIGSEGV / exit 139, no dyld cause (KeePassXC 2.8 proof).
    Segfault,
}

impl DiagKind {
    /// Stable machine-readable name for JSON / routing.
    pub fn as_str(self) -> &'static str {
        match self {
            DiagKind::LibraryNotLoaded => "library-not-loaded",
            DiagKind::SymbolNotFound => "symbol-not-found",
            DiagKind::MissingFramework => "missing-framework",
            DiagKind::AppKitUnavailable => "appkit-unavailable",
            DiagKind::SwiftOverlayMissing => "swift-overlay-missing",
            DiagKind::TrapAbort => "trap-abort",
            DiagKind::MetalUnavailable => "metal-unavailable",
            DiagKind::WebKitUnavailable => "webkit-unavailable",
            DiagKind::Segfault => "segfault",
        }
    }
}

/// One structured, redacted diagnostic.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Diag {
    pub kind: DiagKind,
    /// Library/dylib path dyld wanted (redacted), when known.
    pub library: Option<String>,
    /// Missing symbol name (mangled names kept verbatim), when known.
    pub symbol: Option<String>,
    /// Framework name (`AppKit`, `WebKit`, `SwiftUI`, …), when known
    /// or confidently inferred from the library/symbol.
    pub framework: Option<String>,
    /// Where the gap belongs / what to check upstream. Advisory only.
    pub upstream_hint: String,
    /// Plain-language message safe to show the user (redacted).
    pub user_message: String,
    /// How many identical diagnostics were folded into this one (>= 1).
    pub count: usize,
}

impl Diag {
    /// JSON object for this diagnostic (std-only escaping).
    pub fn to_json(&self) -> String {
        format!(
            "{{\"kind\":{},\"library\":{},\"symbol\":{},\"framework\":{},\"upstream_hint\":{},\"user_message\":{},\"count\":{}}}",
            json_str(self.kind.as_str()),
            opt_json(&self.library),
            opt_json(&self.symbol),
            opt_json(&self.framework),
            json_str(&self.upstream_hint),
            json_str(&self.user_message),
            self.count,
        )
    }
}

/// JSON array for a diagnostic list.
pub fn diags_to_json(diags: &[Diag]) -> String {
    let items: Vec<String> = diags.iter().map(Diag::to_json).collect();
    format!("[{}]", items.join(","))
}

/// Parse Darling/dyld stderr into deduped diagnostics, capped at
/// [`DEFAULT_CAP`]. Unrecognised lines are ignored (not guessed at).
pub fn parse_stderr(stderr: &str) -> Vec<Diag> {
    parse_stderr_capped(stderr, DEFAULT_CAP)
}

/// [`parse_stderr`] with an explicit cap (`0` returns nothing).
pub fn parse_stderr_capped(stderr: &str, cap: usize) -> Vec<Diag> {
    if cap == 0 {
        return Vec::new();
    }
    let mut out: Vec<Diag> = Vec::new();
    // A dyld header line, awaiting its Referenced/Expected/Reason lines.
    let mut pending: Option<Pending> = None;

    for line in stderr.lines().take(MAX_LINES_SCANNED) {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        // Continuation lines belong to the pending dyld block.
        if let Some(p) = pending.as_mut() {
            if absorb_continuation(p, line) {
                continue;
            }
        }
        // A new recognisable line flushes any pending block first.
        if let Some(found) = classify_line(line) {
            flush(&mut pending, &mut out, cap);
            match found {
                Found::Block(p) => pending = Some(p),
                Found::Complete(d) => push_dedup(&mut out, d, cap),
            }
        }
        // Unrecognised lines neither flush nor extend a block: dyld
        // interleaves warnings between header and Reason sometimes.
    }
    flush(&mut pending, &mut out, cap);
    out
}

fn flush(pending: &mut Option<Pending>, out: &mut Vec<Diag>, cap: usize) {
    if let Some(p) = pending.take() {
        push_dedup(out, p.finish(), cap);
    }
}

fn push_dedup(out: &mut Vec<Diag>, diag: Diag, cap: usize) {
    if let Some(existing) = out.iter_mut().find(|d| {
        d.kind == diag.kind
            && d.library == diag.library
            && d.symbol == diag.symbol
            && d.framework == diag.framework
    }) {
        existing.count += diag.count;
        return;
    }
    if out.len() < cap {
        out.push(diag);
    }
    // Over cap: drop new distinct diags (first-seen order is kept;
    // repeats of kept diags above still count).
}

// --- classification ---------------------------------------------------

enum Found {
    /// dyld header; continuation lines may follow.
    Block(Pending),
    /// Self-contained diagnostic (trap, Metal, WebKit, …).
    Complete(Diag),
}

struct Pending {
    library: Option<String>,
    symbol: Option<String>,
    /// `Expected in:` path for symbol blocks.
    expected_in: Option<String>,
    reason: Option<String>,
}

impl Pending {
    fn finish(self) -> Diag {
        let library = self
            .library
            .or_else(|| self.expected_in.clone())
            .map(|s| truncate(&redact(&s)));
        let symbol = self.symbol.map(|s| truncate(&redact(&s)));
        let framework = library
            .as_deref()
            .and_then(framework_of_path)
            .or_else(|| symbol.as_deref().and_then(framework_of_symbol));
        let kind = classify_block(&library, &symbol, &framework);
        build(kind, library, symbol, framework, self.reason.as_deref())
    }
}

fn classify_block(
    library: &Option<String>,
    symbol: &Option<String>,
    framework: &Option<String>,
) -> DiagKind {
    let lib = library.as_deref().unwrap_or("");
    let sym = symbol.as_deref().unwrap_or("");
    // Swift overlays first: libswiftAppKit.dylib is a Swift gap, not
    // an AppKit-framework gap, and the fix/upstream differs.
    if is_swift_library(lib) || is_swift_symbol(sym) {
        return DiagKind::SwiftOverlayMissing;
    }
    if framework.as_deref() == Some("AppKit") {
        return DiagKind::AppKitUnavailable;
    }
    if framework.as_deref() == Some("WebKit") {
        return DiagKind::WebKitUnavailable;
    }
    if framework.as_deref() == Some("Metal") || framework.as_deref() == Some("MetalKit") {
        return DiagKind::MetalUnavailable;
    }
    if symbol.is_some() {
        return DiagKind::SymbolNotFound;
    }
    if framework.is_some() {
        return DiagKind::MissingFramework;
    }
    DiagKind::LibraryNotLoaded
}

fn classify_line(line: &str) -> Option<Found> {
    let lower = line.to_ascii_lowercase();

    // dyld headers (with or without `dyld:` / `dyld[pid]:` prefix).
    if let Some(rest) = after_marker(line, &lower, "library not loaded:") {
        return Some(Found::Block(Pending {
            library: Some(clean_path(rest)),
            symbol: None,
            expected_in: None,
            reason: None,
        }));
    }
    for marker in [
        "symbol not found:",
        "lazy symbol binding failed: symbol not found:",
        "undefined symbol:",
        "dyld: symbol not found:",
    ] {
        if let Some(rest) = after_marker(line, &lower, marker) {
            // `Symbol not found: _foo` — symbol is the first token;
            // trailing `(expected in …)` is handled as continuation
            // or inline below.
            let symbol = rest.split_whitespace().next().unwrap_or("").to_string();
            if symbol.is_empty() {
                continue;
            }
            let expected = inline_expected_in(rest);
            return Some(Found::Block(Pending {
                library: None,
                symbol: Some(symbol),
                expected_in: expected,
                reason: None,
            }));
        }
    }
    // `dyld: missing symbol called` / flat-namespace variants.
    if lower.contains("missing symbol") || lower.contains("symbol missing") {
        let symbol = line
            .split_whitespace()
            .find(|t| t.starts_with('_') && t.len() > 1)
            .map(|t| {
                t.trim_matches(|c| c == '\'' || c == '"' || c == ',')
                    .to_string()
            });
        return Some(Found::Block(Pending {
            library: None,
            symbol,
            expected_in: None,
            reason: None,
        }));
    }

    // Metal before trap: apps often abort *after* Metal fails, and
    // the Metal line is the actionable cause.
    if is_metal_line(&lower) {
        return Some(Found::Complete(build(
            DiagKind::MetalUnavailable,
            None,
            None,
            Some("Metal".to_string()),
            Some(line),
        )));
    }
    if is_webkit_line(&lower) {
        return Some(Found::Complete(build(
            DiagKind::WebKitUnavailable,
            extract_framework_path(line),
            None,
            Some("WebKit".to_string()),
            Some(line),
        )));
    }
    if is_segfault_line(&lower) {
        return Some(Found::Complete(build(
            DiagKind::Segfault,
            None,
            None,
            None,
            Some(line),
        )));
    }
    if is_trap_line(&lower) {
        return Some(Found::Complete(build(
            DiagKind::TrapAbort,
            None,
            None,
            None,
            Some(line),
        )));
    }
    None
}

/// Continuation lines of a dyld block. Returns true if absorbed.
fn absorb_continuation(p: &mut Pending, line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    if let Some(rest) = after_marker(line, &lower, "expected in:") {
        p.expected_in = Some(clean_path(rest));
        return true;
    }
    if let Some(rest) = after_marker(line, &lower, "reason:") {
        p.reason = Some(truncate(&redact(rest.trim())));
        return true;
    }
    if lower.starts_with("referenced from:") {
        // The referencing binary is the user's own app path — never
        // surfaced (privacy + noise), just absorbed.
        return true;
    }
    false
}

fn is_metal_line(lower: &str) -> bool {
    (lower.contains("metal") || lower.contains("mtldevice") || lower.contains("cametallayer"))
        && (lower.contains("nil")
            || lower.contains("not available")
            || lower.contains("unavailable")
            || lower.contains("failed")
            || lower.contains("could not")
            || lower.contains("no metal")
            || lower.contains("unsupported"))
}

fn is_webkit_line(lower: &str) -> bool {
    (lower.contains("webkit") || lower.contains("wkwebview") || lower.contains("webcontent"))
        && (lower.contains("not loaded")
            || lower.contains("not found")
            || lower.contains("failed")
            || lower.contains("crash")
            || lower.contains("unavailable")
            || lower.contains("could not")
            || lower.contains("missing")
            || lower.contains("terminated"))
}

fn is_segfault_line(lower: &str) -> bool {
    lower.contains("segmentation fault")
        || lower.contains("sigsegv")
        || lower.contains("signal 11")
        || lower.contains("exit:139")
        || lower.contains("exit 139")
        || lower.contains("exit code 139")
}
fn is_trap_line(lower: &str) -> bool {
    lower.contains("abort trap")
        || lower.contains("trace/bpt trap")
        || lower.contains("illegal instruction")
        || lower.contains("bus error")
        || lower.ends_with(": abort")
        || lower.contains(": abort ")
        || lower.contains("uncaught exception")
        || lower.contains("fatal error:")
        || lower.contains("precondition failed")
        || lower.contains("assertion failed")
}

// --- extraction helpers -----------------------------------------------

/// Text after `marker` (case-insensitive), from the original line.
fn after_marker<'a>(line: &'a str, lower: &str, marker: &str) -> Option<&'a str> {
    let idx = lower.find(marker)?;
    // Marker is ASCII, so byte offsets line up with `line`.
    Some(line[idx + marker.len()..].trim_start())
}

/// A dyld path token: strip quotes and trailing punctuation/prose.
fn clean_path(rest: &str) -> String {
    let rest = rest.trim().trim_start_matches(['\'', '"']);
    // Paths may contain spaces (app bundles); dyld prints the path
    // alone on the header/Expected line, so keep the whole rest
    // minus a trailing parenthetical.
    let end = rest.find(" (").unwrap_or(rest.len());
    rest[..end]
        .trim_end()
        .trim_end_matches(['\'', '"', ','])
        .to_string()
}

fn inline_expected_in(rest: &str) -> Option<String> {
    let lower = rest.to_ascii_lowercase();
    let idx = lower.find("expected in")?;
    let after = rest[idx + "expected in".len()..].trim_start_matches([':', ' ']);
    Some(clean_path(after.trim_end_matches(')')))
}

fn extract_framework_path(line: &str) -> Option<String> {
    line.split_whitespace()
        .find(|t| t.contains(".framework/"))
        .map(|t| truncate(&redact(clean_path(t).as_str())))
}

/// `…/AppKit.framework/Versions/C/AppKit` -> `AppKit`;
/// `libswiftCore.dylib` -> `Swift` is handled by kind, not here.
fn framework_of_path(path: &str) -> Option<String> {
    let idx = path.find(".framework")?;
    let before = &path[..idx];
    let name = before.rsplit('/').next()?;
    if name.is_empty() || name.len() > 64 {
        return None;
    }
    Some(name.to_string())
}

fn framework_of_symbol(symbol: &str) -> Option<String> {
    // ObjC class symbols carry no framework; only infer the safe ones.
    if is_swift_symbol(symbol) {
        return Some("Swift".to_string());
    }
    if symbol.contains("WKWebView") || symbol.contains("WebKit") {
        return Some("WebKit".to_string());
    }
    if symbol.contains("MTL") && symbol.contains("Metal") {
        return Some("Metal".to_string());
    }
    None
}

fn is_swift_library(path: &str) -> bool {
    let base = path.rsplit('/').next().unwrap_or(path);
    base.starts_with("libswift")
        || path.contains("/usr/lib/swift/")
        || base == "lib_Concurrency.dylib"
}

fn is_swift_symbol(symbol: &str) -> bool {
    // Swift mangling: $s… / _$s… / $S…; runtime entry points _swift_*.
    let s = symbol.trim_start_matches('_');
    s.starts_with("$s") || s.starts_with("$S") || symbol.starts_with("_swift_")
}

// --- messages ----------------------------------------------------------

fn build(
    kind: DiagKind,
    library: Option<String>,
    symbol: Option<String>,
    framework: Option<String>,
    detail: Option<&str>,
) -> Diag {
    let detail = detail.map(|d| truncate(&redact(d.trim())));
    let (upstream_hint, user_message) =
        messages(kind, &library, &symbol, &framework, detail.as_deref());
    Diag {
        kind,
        library,
        symbol,
        framework,
        upstream_hint,
        user_message,
        count: 1,
    }
}

fn messages(
    kind: DiagKind,
    library: &Option<String>,
    symbol: &Option<String>,
    framework: &Option<String>,
    detail: Option<&str>,
) -> (String, String) {
    let lib = library.as_deref().unwrap_or("a required library");
    let sym = symbol.as_deref().unwrap_or("a required symbol");
    let fw = framework.as_deref().unwrap_or("a required framework");
    match kind {
        DiagKind::LibraryNotLoaded => (
            format!("Check whether Darling ships {lib} or the app bundle should embed it (@rpath); if it is a macOS system dylib, this is a Darling upstream gap."),
            format!("The app could not start because a library it needs ({lib}) is not available under Darling."),
        ),
        DiagKind::SymbolNotFound => (
            format!("Symbol {sym} is missing from {} — likely a Darling stub/incomplete framework; note the symbol when reporting upstream.", library.as_deref().unwrap_or("its expected library")),
            format!("The app could not start because it needs {sym}, which Darling does not provide yet."),
        ),
        DiagKind::MissingFramework => (
            format!("Framework {fw} is absent or incomplete in this Darling install; check Darling's framework coverage before assuming the app is at fault."),
            format!("The app needs Apple's {fw} framework, which is not available under Darling."),
        ),
        DiagKind::AppKitUnavailable => (
            "Darling's AppKit is partial: GUI apps commonly hit missing AppKit classes/symbols. Record the exact symbol/library for a Darling upstream report; a CLI/headless mode of the app may still work.".to_string(),
            match symbol {
                Some(s) => format!("This is a graphical Mac app and Darling's AppKit support is incomplete — it is missing {s}."),
                None => "This is a graphical Mac app and Darling's AppKit support is incomplete, so it could not start.".to_string(),
            },
        ),
        DiagKind::SwiftOverlayMissing => (
            "Swift runtime/overlay dylib gap: check the Darling prefix's Swift libraries (libswift*) match the app's Swift version; overlays such as libswiftAppKit/libswiftSwiftUI are frequent gaps.".to_string(),
            format!("The app needs Swift support ({}) that is not available under Darling.", library.as_deref().or(symbol.as_deref()).unwrap_or("Swift runtime")),
        ),
        DiagKind::TrapAbort => (
            format!("Process trapped/aborted{}; look at the diagnostics above it for the root cause — a bare trap with no dyld error usually means an unimplemented Darling call or an app assertion.", detail.map(|d| format!(" ({d})")).unwrap_or_default()),
            "The app crashed (trap/abort) while running under Darling.".to_string(),
        ),
        DiagKind::MetalUnavailable => (
            "Metal has no device under Darling (no GPU/Metal passthrough); apps that require Metal cannot render. Check for a non-Metal/OpenGL fallback in the app.".to_string(),
            "The app needs Apple's Metal graphics, which is not available under Darling.".to_string(),
        ),
        DiagKind::WebKitUnavailable => (
            "WebKit (WKWebView/WebContent) is absent or crashing under Darling; check Darling's WebKit coverage — embedded web views are a known gap.".to_string(),
            "The app needs Apple's WebKit web view, which is not available under Darling.".to_string(),
        ),
        DiagKind::Segfault => (
            "Process segfaulted (SIGSEGV, shell exit 139) with no dyld error; icon may flash then vanish. Record app/version, Darling nightly, direct-vs-Universal repro for upstream; likely unimplemented/stub Darling call.".to_string(),
            "The app crashed with a segmentation fault under Darling.".to_string(),
        ),
    }
}

// --- redaction ----------------------------------------------------------

/// Redact home-directory paths and credential-looking values.
///
/// `/home/<user>/…`, `/Users/<user>/…`, `/root/…` become `~/…`.
/// `Bearer …`, `token=…`/`api_key=…`/`password=…`-style assignments,
/// and well-known token shapes (`ghp_…`, `github_pat_…`, `sk-…`,
/// `AKIA…`) become `[redacted]`. Ordinary symbols/paths are untouched.
pub fn redact(input: &str) -> String {
    let mut s = redact_home_paths(input);
    s = redact_assignments(&s);
    s = redact_token_shapes(&s);
    s
}

fn redact_home_paths(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    loop {
        // Find the earliest home prefix.
        let mut best: Option<(usize, usize)> = None; // (start, prefix_len incl. user)
        for prefix in ["/home/", "/Users/"] {
            if let Some(idx) = rest.find(prefix) {
                let after = &rest[idx + prefix.len()..];
                let user_len = after
                    .find(|c: char| c == '/' || c.is_whitespace() || c == '\'' || c == '"')
                    .unwrap_or(after.len());
                if user_len > 0 && best.is_none_or(|(b, _)| idx < b) {
                    best = Some((idx, prefix.len() + user_len));
                }
            }
        }
        if let Some(idx) = rest.find("/root/") {
            if best.is_none_or(|(b, _)| idx < b) {
                best = Some((idx, "/root".len()));
            }
        }
        match best {
            None => {
                out.push_str(rest);
                return out;
            }
            Some((idx, len)) => {
                out.push_str(&rest[..idx]);
                out.push('~');
                rest = &rest[idx + len..];
            }
        }
    }
}

fn redact_assignments(input: &str) -> String {
    const KEYS: [&str; 10] = [
        "token",
        "api_key",
        "apikey",
        "api-key",
        "secret",
        "password",
        "passwd",
        "authorization",
        "auth",
        "credential",
    ];
    let lower = input.to_ascii_lowercase();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        // `Bearer <value>` (value may follow `Authorization:` too).
        if lower[i..].starts_with("bearer ") {
            out.push_str(&input[i..i + 7]);
            i += 7;
            let vlen = value_len(&input[i..]);
            if vlen > 0 {
                out.push_str("[redacted]");
                i += vlen;
            }
            continue;
        }
        let mut matched = false;
        for key in KEYS {
            if lower[i..].starts_with(key) {
                let after = i + key.len();
                // Key must not be part of a longer identifier, and
                // must be followed by `=` or `:` (optional spaces).
                let prev_ok = i == 0 || !input[..i].chars().last().unwrap().is_ascii_alphanumeric();
                let mut j = after;
                while j < input.len() && input.as_bytes()[j] == b' ' {
                    j += 1;
                }
                if prev_ok
                    && j < input.len()
                    && (input.as_bytes()[j] == b'=' || input.as_bytes()[j] == b':')
                {
                    j += 1;
                    while j < input.len() && input.as_bytes()[j] == b' ' {
                        j += 1;
                    }
                    // `Authorization: Bearer …` — let the Bearer rule
                    // above handle the value on the next pass.
                    if lower[j..].starts_with("bearer ") {
                        break;
                    }
                    let vlen = value_len(&input[j..]);
                    if vlen > 0 {
                        out.push_str(&input[i..j]);
                        out.push_str("[redacted]");
                        i = j + vlen;
                        matched = true;
                    }
                }
                break;
            }
        }
        if matched {
            continue;
        }
        let ch_len = input[i..].chars().next().unwrap().len_utf8();
        out.push_str(&input[i..i + ch_len]);
        i += ch_len;
    }
    out
}

/// Length of a credential value: up to whitespace/quote/comma.
fn value_len(s: &str) -> usize {
    s.find(|c: char| c.is_whitespace() || c == '\'' || c == '"' || c == ',' || c == ';')
        .unwrap_or(s.len())
}

fn redact_token_shapes(input: &str) -> String {
    const PREFIXES: [&str; 6] = ["ghp_", "gho_", "github_pat_", "sk-", "xoxb-", "xoxp-"];
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    loop {
        let mut best: Option<(usize, usize)> = None; // (start, total len)
        for prefix in PREFIXES {
            if let Some(idx) = rest.find(prefix) {
                let vlen = value_len(&rest[idx..]);
                // Require a plausible token length so prose like
                // "sk-" alone survives.
                if vlen >= prefix.len() + 8 && best.is_none_or(|(b, _)| idx < b) {
                    best = Some((idx, vlen));
                }
            }
        }
        // AWS access key id: AKIA + 16 upper/digits.
        if let Some(idx) = rest.find("AKIA") {
            let tail = &rest[idx..];
            if tail.len() >= 20
                && tail[4..20]
                    .chars()
                    .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
                && best.is_none_or(|(b, _)| idx < b)
            {
                best = Some((idx, 20));
            }
        }
        match best {
            None => {
                out.push_str(rest);
                return out;
            }
            Some((idx, len)) => {
                out.push_str(&rest[..idx]);
                out.push_str("[redacted]");
                rest = &rest[idx + len..];
            }
        }
    }
}

// --- small utilities ----------------------------------------------------

fn truncate(s: &str) -> String {
    if s.chars().count() <= MAX_FIELD_CHARS {
        return s.to_string();
    }
    let mut out: String = s.chars().take(MAX_FIELD_CHARS).collect();
    out.push('…');
    out
}

fn opt_json(v: &Option<String>) -> String {
    match v {
        Some(s) => json_str(s),
        None => "null".to_string(),
    }
}

/// Minimal JSON string escaping (std-only, no serde) — mirrors the
/// crate's existing `json_str` so output style matches on wiring.
fn json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn appkit_library_block() {
        let stderr = "dyld[4242]: Library not loaded: /System/Library/Frameworks/AppKit.framework/Versions/C/AppKit\n  Referenced from: <ABC> /Users/alice/Apps/Foo.app/Contents/MacOS/Foo\n  Reason: image not found\n";
        let d = parse_stderr(stderr);
        assert_eq!(d.len(), 1);
        assert_eq!(d[0].kind, DiagKind::AppKitUnavailable);
        assert_eq!(d[0].framework.as_deref(), Some("AppKit"));
        assert!(d[0]
            .library
            .as_deref()
            .unwrap()
            .contains("AppKit.framework"));
        assert!(!d[0].user_message.contains("alice"));
        assert_eq!(d[0].count, 1);
    }

    #[test]
    fn symbol_not_found_with_expected_in() {
        let stderr = "dyld: Symbol not found: _OBJC_CLASS_$_NSWindow\n  Referenced from: /home/bob/Foo\n  Expected in: /System/Library/Frameworks/AppKit.framework/Versions/C/AppKit\n";
        let d = parse_stderr(stderr);
        assert_eq!(d.len(), 1);
        assert_eq!(d[0].symbol.as_deref(), Some("_OBJC_CLASS_$_NSWindow"));
        assert_eq!(d[0].framework.as_deref(), Some("AppKit"));
        // AppKit symbol gap outranks generic symbol-not-found.
        assert_eq!(d[0].kind, DiagKind::AppKitUnavailable);
    }

    #[test]
    fn generic_symbol_and_library() {
        let stderr = "dyld: Symbol not found: _foo_bar\n  Expected in: /usr/lib/libSystem.B.dylib\nLibrary not loaded: @rpath/libhelper.dylib\n  Reason: image not found\n";
        let d = parse_stderr(stderr);
        assert_eq!(d.len(), 2);
        assert_eq!(d[0].kind, DiagKind::SymbolNotFound);
        assert_eq!(d[1].kind, DiagKind::LibraryNotLoaded);
        assert_eq!(d[1].library.as_deref(), Some("@rpath/libhelper.dylib"));
        assert_eq!(d[1].framework, None);
    }

    #[test]
    fn missing_framework_non_appkit() {
        let d = parse_stderr(
            "dyld: Library not loaded: /System/Library/Frameworks/CoreData.framework/Versions/A/CoreData\n  Reason: image not found\n",
        );
        assert_eq!(d[0].kind, DiagKind::MissingFramework);
        assert_eq!(d[0].framework.as_deref(), Some("CoreData"));
    }

    #[test]
    fn swift_overlay_library_and_symbol() {
        let d = parse_stderr(
            "dyld: Library not loaded: /usr/lib/swift/libswiftAppKit.dylib\n  Reason: image not found\ndyld: Symbol not found: $s7SwiftUI4ViewPAAE4bodyQrvg\n  Expected in: /System/Library/Frameworks/SwiftUI.framework/Versions/A/SwiftUI\n",
        );
        assert_eq!(d.len(), 2);
        assert_eq!(d[0].kind, DiagKind::SwiftOverlayMissing);
        assert_eq!(d[1].kind, DiagKind::SwiftOverlayMissing);
        assert_eq!(d[1].framework.as_deref(), Some("SwiftUI"));
    }

    #[test]
    fn segfault_exit_139() {
        for s in [
            "Segmentation fault\n",
            "EXIT:139\n",
            "process died SIGSEGV signal 11\n",
        ] {
            let d = parse_stderr(s);
            assert_eq!(d[0].kind, DiagKind::Segfault, "{s}");
        }
    }
    #[test]
    fn trap_abort_variants() {
        for line in [
            "Abort trap: 6",
            "zsh: abort  ./Foo",
            "Trace/BPT trap: 5",
            "Illegal instruction: 4",
            "*** Terminating app due to uncaught exception 'NSException'",
        ] {
            let d = parse_stderr(line);
            assert_eq!(d.len(), 1, "{line}");
            assert_eq!(d[0].kind, DiagKind::TrapAbort, "{line}");
        }
    }

    #[test]
    fn metal_and_webkit() {
        let d = parse_stderr(
            "MTLCreateSystemDefaultDevice returned nil: Metal device not available\nWebContent process crashed: com.apple.WebKit.WebContent terminated\n",
        );
        assert_eq!(d.len(), 2);
        assert_eq!(d[0].kind, DiagKind::MetalUnavailable);
        assert_eq!(d[0].framework.as_deref(), Some("Metal"));
        assert_eq!(d[1].kind, DiagKind::WebKitUnavailable);
    }

    #[test]
    fn dedupe_counts_and_cap() {
        let mut stderr = String::new();
        for _ in 0..5 {
            stderr.push_str(
                "dyld: Library not loaded: @rpath/liba.dylib\n  Reason: image not found\n",
            );
        }
        for i in 0..50 {
            stderr.push_str(&format!("dyld: Library not loaded: @rpath/lib{i}.dylib\n"));
        }
        let d = parse_stderr_capped(&stderr, 4);
        assert_eq!(d.len(), 4);
        assert_eq!(d[0].count, 5);
        assert_eq!(parse_stderr_capped(&stderr, 0).len(), 0);
        assert!(parse_stderr(&stderr).len() <= DEFAULT_CAP);
    }

    #[test]
    fn redaction_home_and_tokens() {
        assert_eq!(redact("/home/alice/x /Users/bob/y /root/z"), "~/x ~/y ~/z");
        assert_eq!(
            redact("token=abc123 Authorization: Bearer xyz789 api_key: kkk"),
            "token=[redacted] Authorization: Bearer [redacted] api_key: [redacted]"
        );
        assert_eq!(redact("ghp_1234567890abcdef"), "[redacted]");
        assert_eq!(redact("AKIAIOSFODNN7EXAMPLE"), "[redacted]");
        // Symbols and system paths survive untouched.
        assert_eq!(
            redact("_OBJC_CLASS_$_NSWindow /System/Library/Frameworks/AppKit.framework/AppKit"),
            "_OBJC_CLASS_$_NSWindow /System/Library/Frameworks/AppKit.framework/AppKit"
        );
    }

    #[test]
    fn redaction_applies_inside_diags() {
        let d = parse_stderr(
            "dyld: Library not loaded: /home/carol/libsecret.dylib token=supersecretvalue\n",
        );
        let json = diags_to_json(&d);
        assert!(!json.contains("carol"), "{json}");
        assert!(!json.contains("supersecretvalue"), "{json}");
    }

    #[test]
    fn json_shape_and_escaping() {
        let d = parse_stderr("dyld: Symbol not found: _weird\"sym\n");
        let json = d[0].to_json();
        assert!(json.starts_with("{\"kind\":\"symbol-not-found\""), "{json}");
        assert!(json.contains("\\\""), "{json}");
        assert!(json.contains("\"framework\":null"), "{json}");
        assert_eq!(diags_to_json(&[]), "[]");
    }

    #[test]
    fn noise_ignored_and_empty_input() {
        assert!(parse_stderr("").is_empty());
        assert!(parse_stderr("hello\nwarning: something odd\n").is_empty());
        // A pending block still flushes at EOF without Reason.
        let d = parse_stderr("dyld: Library not loaded: /usr/lib/libfoo.dylib");
        assert_eq!(d.len(), 1);
        assert_eq!(d[0].kind, DiagKind::LibraryNotLoaded);
    }

    #[test]
    fn interleaved_warning_does_not_break_block() {
        let stderr = "dyld: Symbol not found: _NSApp\nobjc[1]: warning: duplicate class\n  Expected in: /System/Library/Frameworks/AppKit.framework/Versions/C/AppKit\n";
        let d = parse_stderr(stderr);
        assert_eq!(d.len(), 1);
        assert_eq!(d[0].kind, DiagKind::AppKitUnavailable);
    }
}
