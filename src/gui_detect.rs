// SPDX-License-Identifier: GPL-3.0-or-later
//! GUI detection and plain-language blockers for Mach-O binaries.
//!
//! Std-only, self-contained: the integrator wires it in with
//! `pub mod gui_detect;` and feeds it the dylib load commands (or
//! framework paths) extracted from a Mach-O, plus the display-related
//! environment. It answers three questions:
//!
//! 1. What kind of program is this? ([`GuiKind`])
//! 2. Does it need a display, and is one available?
//! 3. What will stop it running under Darling, in plain language?
//!    ([`Assessment::blockers`], [`Assessment::to_json`])
//!
//! `kind` names the highest-level / hardest-to-support GUI stack found,
//! by precedence Catalyst > SwiftUI > WebKit > Metal > AppKit. Every
//! recognised framework is still listed in
//! [`Classification::frameworks`], so no signal is lost.
//!
//! Default framework support is a Darling-oriented heuristic:
//! SwiftUI, Metal, WebKit, UIKit (Catalyst), Network, Combine and
//! CryptoKit are treated as missing (hard blockers when linked
//! strongly); AppKit/Cocoa as partial (warning only, unless
//! [`Options::strict_appkit`]). Callers whose Darling prefix provides
//! more can override via [`Options::available_frameworks`]. A weakly
//! linked (`LC_LOAD_WEAK_DYLIB`) missing framework is a warning, not a
//! blocker: the app is expected to cope with its absence.
//!
//! ```ignore
//! let env = DisplayEnv::from_env();
//! let a = assess(&["/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit"], &env);
//! assert_eq!(a.classification.kind, GuiKind::AppKit);
//! println!("{}", a.to_json());
//! ```

use std::fmt;

/// What sort of program the linked frameworks say this is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GuiKind {
    /// No GUI frameworks: command-line program.
    Cli,
    /// AppKit/Cocoa/Carbon window toolkit.
    AppKit,
    /// SwiftUI (usually also links AppKit).
    SwiftUi,
    /// Metal/MetalKit GPU rendering (usually also links AppKit).
    Metal,
    /// WebKit web views (usually also links AppKit).
    WebKit,
    /// Mac Catalyst: UIKit app running on macOS.
    Catalyst,
    /// No evidence either way (empty input, or graphics-only links
    /// such as OpenGL/SceneKit with no window toolkit).
    Unknown,
}

impl GuiKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            GuiKind::Cli => "cli",
            GuiKind::AppKit => "appkit",
            GuiKind::SwiftUi => "swiftui",
            GuiKind::Metal => "metal",
            GuiKind::WebKit => "webkit",
            GuiKind::Catalyst => "catalyst",
            GuiKind::Unknown => "unknown",
        }
    }
    /// Kinds that definitely open windows.
    pub fn is_gui(&self) -> bool {
        matches!(
            self,
            GuiKind::AppKit | GuiKind::SwiftUi | GuiKind::WebKit | GuiKind::Catalyst
        )
    }
}

impl fmt::Display for GuiKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A linked Apple framework (or an unrecognised one, kept by name).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Framework {
    AppKit,
    SwiftUi,
    SwiftData,
    Metal,
    MetalKit,
    WebKit,
    UiKit,
    Cocoa,
    Carbon,
    Foundation,
    CoreFoundation,
    CoreGraphics,
    QuartzCore,
    OpenGl,
    JavaScriptCore,
    Network,
    Combine,
    CryptoKit,
    Other(String),
}

impl Framework {
    pub fn as_str(&self) -> &str {
        match self {
            Framework::AppKit => "AppKit",
            Framework::SwiftUi => "SwiftUI",
            Framework::SwiftData => "SwiftData",
            Framework::Metal => "Metal",
            Framework::MetalKit => "MetalKit",
            Framework::WebKit => "WebKit",
            Framework::UiKit => "UIKit",
            Framework::Cocoa => "Cocoa",
            Framework::Carbon => "Carbon",
            Framework::Foundation => "Foundation",
            Framework::CoreFoundation => "CoreFoundation",
            Framework::CoreGraphics => "CoreGraphics",
            Framework::QuartzCore => "QuartzCore",
            Framework::OpenGl => "OpenGL",
            Framework::JavaScriptCore => "JavaScriptCore",
            Framework::Network => "Network",
            Framework::Combine => "Combine",
            Framework::CryptoKit => "CryptoKit",
            Framework::Other(name) => name,
        }
    }

    /// Recognise a bare framework name (`"AppKit"`, `"appkit"`,
    /// `"AppKit.framework"`). Unknown bare names return `None` here;
    /// use [`Framework::from_path`] for paths, which keeps unknown
    /// `*.framework` names as [`Framework::Other`].
    pub fn from_name(name: &str) -> Option<Framework> {
        let stem = name
            .trim()
            .strip_suffix(".framework")
            .unwrap_or(name.trim());
        Some(match stem.to_ascii_lowercase().as_str() {
            "appkit" => Framework::AppKit,
            "swiftui" => Framework::SwiftUi,
            "swiftdata" => Framework::SwiftData,
            "metal" => Framework::Metal,
            "metalkit" => Framework::MetalKit,
            // Metal family: the exact name survives in linked_names.
            "metalperformanceshaders" | "metalperformanceshadersgraph" => Framework::Metal,
            "webkit" => Framework::WebKit,
            "uikit" => Framework::UiKit,
            "cocoa" => Framework::Cocoa,
            "carbon" => Framework::Carbon,
            "foundation" => Framework::Foundation,
            "corefoundation" => Framework::CoreFoundation,
            "coregraphics" => Framework::CoreGraphics,
            "quartzcore" => Framework::QuartzCore,
            "opengl" => Framework::OpenGl,
            "javascriptcore" => Framework::JavaScriptCore,
            "network" => Framework::Network,
            "combine" => Framework::Combine,
            "cryptokit" => Framework::CryptoKit,
            _ => return None,
        })
    }

    /// Recognise a load-command path, e.g.
    /// `/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit`,
    /// `@rpath/Foo.framework/Foo`, or a bare known name. Plain dylibs
    /// (`/usr/lib/libSystem.B.dylib`) return `None`.
    pub fn from_path(path: &str) -> Option<Framework> {
        let name = framework_name(path)?;
        Some(Framework::from_name(&name).unwrap_or(Framework::Other(name)))
    }

    /// Default Darling support for this framework.
    pub fn default_support(&self) -> Support {
        match self {
            Framework::SwiftUi
            | Framework::SwiftData
            | Framework::WebKit
            | Framework::UiKit
            | Framework::Network
            | Framework::Combine
            | Framework::CryptoKit => Support::Missing,
            Framework::AppKit
            | Framework::Cocoa
            | Framework::Carbon
            | Framework::Metal
            | Framework::MetalKit => Support::Partial, // KeePassXC 2.8 proof 2026-12-30: dyld loads, icon flashes, then segfault — partial, not missing
            _ => Support::Available,
        }
    }

    fn is_gui(&self) -> bool {
        match self {
            Framework::AppKit
            | Framework::SwiftUi
            | Framework::WebKit
            | Framework::UiKit
            | Framework::Cocoa
            | Framework::Carbon
            | Framework::OpenGl => true,
            Framework::Other(name) => is_gui_framework_name(name),
            _ => false,
        }
    }

    /// Short plain-language description for error messages.
    fn describe(&self) -> &'static str {
        match self {
            Framework::AppKit | Framework::Cocoa => "AppKit, the Mac window toolkit",
            Framework::SwiftUi => "SwiftUI, Apple's declarative UI framework",
            Framework::SwiftData => "SwiftData, Apple's data-modelling framework",
            Framework::Metal | Framework::MetalKit => "Metal, Apple's GPU graphics framework",
            Framework::WebKit => "WebKit, the Safari web-view engine",
            Framework::UiKit => "UIKit, the iPhone/iPad UI framework (Mac Catalyst)",
            Framework::Carbon => "Carbon, the legacy Mac UI framework",
            Framework::Network => "Network, Apple's networking framework",
            Framework::Combine => "Combine, Apple's reactive-streams framework",
            Framework::CryptoKit => "CryptoKit, Apple's cryptography framework",
            _ => "an Apple framework",
        }
    }
}

impl fmt::Display for Framework {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// How well Darling is assumed to provide a framework.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Support {
    Available,
    /// Present but incomplete: warning, not a hard blocker.
    Partial,
    /// Not provided: hard blocker when linked strongly.
    Missing,
}

/// GUI frameworks outside the named variants (SceneKit, MapKit, ...).
fn is_gui_framework_name(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "scenekit"
            | "spritekit"
            | "mapkit"
            | "realitykit"
            | "arkit"
            | "avkit"
            | "quicklookui"
            | "glkit"
            | "modelio"
            | "gamekit"
            | "contactsui"
            | "eventkitui"
            | "photosui"
            | "pencilkit"
            | "screencapturekit"
    )
}

/// Extract the framework name from a path: the `*.framework` segment's
/// stem, or a bare known framework name. `None` for plain dylibs.
pub fn framework_name(path: &str) -> Option<String> {
    let p = path.trim();
    for segment in p.split('/') {
        if let Some(stem) = segment.strip_suffix(".framework") {
            if !stem.is_empty() {
                return Some(stem.to_string());
            }
        }
    }
    if !p.contains('/') {
        if let Some(fw) = Framework::from_name(p) {
            return Some(fw.as_str().to_string());
        }
    }
    None
}

/// Display name for any linked library: framework stem for
/// `*.framework` paths, otherwise the basename minus `.dylib`.
pub fn linked_name(path: &str) -> String {
    if let Some(name) = framework_name(path) {
        return name;
    }
    let base = path.trim().rsplit('/').next().unwrap_or(path.trim());
    base.strip_suffix(".dylib").unwrap_or(base).to_string()
}

/// One dylib load command (`LC_LOAD_DYLIB`, `LC_LOAD_WEAK_DYLIB`, ...).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct LoadCommand {
    pub path: String,
    /// `LC_LOAD_WEAK_DYLIB`: the app tolerates this library's absence.
    pub weak: bool,
}

impl LoadCommand {
    pub fn new(path: impl Into<String>) -> Self {
        LoadCommand {
            path: path.into(),
            weak: false,
        }
    }
    pub fn weak(path: impl Into<String>) -> Self {
        LoadCommand {
            path: path.into(),
            weak: true,
        }
    }
    pub fn framework(&self) -> Option<Framework> {
        Framework::from_path(&self.path)
    }
}

/// Individual signals found, kept even when `kind` picks a winner.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Signals {
    pub appkit: bool,
    pub swiftui: bool,
    pub metal: bool,
    pub webkit: bool,
    /// UIKit linked, or an iOSSupport/MacCatalyst path.
    pub catalyst: bool,
    /// CoreGraphics/QuartzCore/OpenGL or a GUI `Other` framework.
    pub graphics: bool,
    pub network: bool,
    pub combine: bool,
    pub cryptokit: bool,
    /// `libswift*` runtime dylibs (not itself a blocker).
    pub swift_runtime: bool,
    /// JavaScriptCore without WebKit (can be a headless JS engine).
    pub javascript_core: bool,
}

/// Result of classifying linked libraries, before environment checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Classification {
    pub kind: GuiKind,
    /// Recognised frameworks, first-seen order, deduplicated.
    pub frameworks: Vec<Framework>,
    /// Every linked library's display name, first-seen order.
    pub linked_names: Vec<String>,
    pub signals: Signals,
    /// Definitely opens windows (strong GUI links).
    pub needs_display: bool,
    /// Might open windows (Metal rendering, weak GUI links, unknown).
    pub may_need_display: bool,
    /// GUI frameworks are present but every one is weakly linked.
    pub weak_gui_only: bool,
}

/// Classify plain framework/dylib paths (all treated as strong links).
pub fn classify(paths: &[&str]) -> Classification {
    let loads: Vec<LoadCommand> = paths.iter().map(|p| LoadCommand::new(*p)).collect();
    classify_loads(&loads)
}

/// Classify load commands, honouring weak links.
pub fn classify_loads(loads: &[LoadCommand]) -> Classification {
    // (framework, weak) in first-seen order; a strong sighting upgrades.
    let mut frameworks: Vec<(Framework, bool)> = Vec::new();
    let mut linked_names: Vec<String> = Vec::new();
    let mut signals = Signals::default();
    let mut catalyst_path = false;
    let mut opengl_or_gui_other = false;

    for load in loads {
        let path = load.path.trim();
        if path.is_empty() {
            continue;
        }
        let lower = path.to_ascii_lowercase();
        if lower.contains("iossupport")
            || lower.contains("maccatalyst")
            || lower.contains("uikitformac")
        {
            catalyst_path = true;
        }
        let name = linked_name(path);
        if name.to_ascii_lowercase().starts_with("libswift") {
            signals.swift_runtime = true;
        }
        if !linked_names.contains(&name) {
            linked_names.push(name);
        }
        if let Some(fw) = load.framework() {
            match fw {
                Framework::AppKit | Framework::Cocoa | Framework::Carbon => signals.appkit = true,
                Framework::SwiftUi => signals.swiftui = true,
                Framework::Metal | Framework::MetalKit => signals.metal = true,
                Framework::WebKit => signals.webkit = true,
                Framework::UiKit => signals.catalyst = true,
                Framework::Network => signals.network = true,
                Framework::Combine => signals.combine = true,
                Framework::CryptoKit => signals.cryptokit = true,
                Framework::JavaScriptCore => signals.javascript_core = true,
                Framework::CoreGraphics | Framework::QuartzCore => signals.graphics = true,
                Framework::OpenGl => {
                    signals.graphics = true;
                    opengl_or_gui_other = true;
                }
                Framework::Other(ref n) if is_gui_framework_name(n) => {
                    signals.graphics = true;
                    opengl_or_gui_other = true;
                }
                _ => {}
            }
            match frameworks.iter_mut().find(|(f, _)| *f == fw) {
                Some((_, weak)) => *weak = *weak && load.weak,
                None => frameworks.push((fw, load.weak)),
            }
        }
    }
    if catalyst_path {
        signals.catalyst = true;
    }

    let kind = if signals.catalyst {
        GuiKind::Catalyst
    } else if signals.swiftui {
        GuiKind::SwiftUi
    } else if signals.webkit {
        GuiKind::WebKit
    } else if signals.metal {
        GuiKind::Metal
    } else if signals.appkit {
        GuiKind::AppKit
    } else if opengl_or_gui_other {
        // Graphics with no window toolkit: cannot call it CLI or GUI.
        GuiKind::Unknown
    } else if !linked_names.is_empty() {
        GuiKind::Cli
    } else {
        GuiKind::Unknown
    };

    let gui: Vec<bool> = frameworks
        .iter()
        .filter(|(f, _)| f.is_gui())
        .map(|(_, weak)| *weak)
        .collect();
    let weak_gui_only = !gui.is_empty() && gui.iter().all(|w| *w);

    let definite_gui = kind.is_gui() || (kind == GuiKind::Unknown && opengl_or_gui_other);
    let needs_display = definite_gui && !weak_gui_only;
    let may_need_display =
        needs_display || weak_gui_only || kind == GuiKind::Metal || kind == GuiKind::Unknown;

    Classification {
        kind,
        frameworks: frameworks.into_iter().map(|(f, _)| f).collect(),
        linked_names,
        signals,
        needs_display,
        may_need_display,
        weak_gui_only,
    }
}

/// Display-related environment. Empty strings count as unset.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DisplayEnv {
    pub display: Option<String>,
    pub wayland_display: Option<String>,
    pub xdg_session_type: Option<String>,
}

fn non_empty(v: Option<String>) -> Option<String> {
    v.map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

impl DisplayEnv {
    pub fn new(display: Option<&str>, wayland_display: Option<&str>) -> Self {
        DisplayEnv {
            display: non_empty(display.map(str::to_string)),
            wayland_display: non_empty(wayland_display.map(str::to_string)),
            xdg_session_type: None,
        }
    }
    /// No display at all (headless/SSH without forwarding).
    pub fn none() -> Self {
        DisplayEnv::default()
    }
    pub fn from_pairs(pairs: &[(&str, &str)]) -> Self {
        let mut env = DisplayEnv::default();
        for (k, v) in pairs {
            match *k {
                "DISPLAY" => env.display = non_empty(Some(v.to_string())),
                "WAYLAND_DISPLAY" => env.wayland_display = non_empty(Some(v.to_string())),
                "XDG_SESSION_TYPE" => env.xdg_session_type = non_empty(Some(v.to_string())),
                _ => {}
            }
        }
        env
    }
    /// Read `DISPLAY`, `WAYLAND_DISPLAY`, `XDG_SESSION_TYPE` from the
    /// current process environment.
    pub fn from_env() -> Self {
        DisplayEnv {
            display: non_empty(std::env::var("DISPLAY").ok()),
            wayland_display: non_empty(std::env::var("WAYLAND_DISPLAY").ok()),
            xdg_session_type: non_empty(std::env::var("XDG_SESSION_TYPE").ok()),
        }
    }
    pub fn has_display(&self) -> bool {
        self.display.is_some() || self.wayland_display.is_some()
    }
    /// Wayland present but no X11 `DISPLAY`: Darling GUI apps may need
    /// XWayland to get a `DISPLAY`.
    pub fn wayland_only(&self) -> bool {
        self.display.is_none() && self.wayland_display.is_some()
    }
}

/// Knobs for [`assess_with_options`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Options {
    /// Framework names the caller's Darling prefix actually provides;
    /// these are not reported missing/partial. Case-insensitive;
    /// `"Metal"` also covers MetalKit, `"AppKit"` also covers Cocoa.
    pub available_frameworks: Vec<String>,
    /// Treat partial AppKit/Cocoa support as a hard blocker.
    pub strict_appkit: bool,
}

impl Options {
    fn is_available(&self, fw: &Framework) -> bool {
        self.available_frameworks.iter().any(|name| {
            let n = name.trim().to_ascii_lowercase();
            n == fw.as_str().to_ascii_lowercase()
                || (n == "metal" && *fw == Framework::MetalKit)
                || (n == "appkit" && *fw == Framework::Cocoa)
        })
    }
}

/// Severity of an [`Issue`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Severity {
    Blocker,
    Warning,
}

impl Severity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Severity::Blocker => "blocker",
            Severity::Warning => "warning",
        }
    }
}

/// One plain-language problem (or caution).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Issue {
    /// Stable machine code: `no-display`, `missing-framework`,
    /// `weak-missing-framework`, `partial-framework`,
    /// `wayland-only`, `unknown-kind`, `metal-may-need-display`.
    pub code: &'static str,
    pub severity: Severity,
    pub framework: Option<Framework>,
    pub message: String,
    pub hint: String,
}

/// Classification plus environment/support verdict.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Assessment {
    pub classification: Classification,
    pub display_available: bool,
    /// Strongly linked frameworks Darling does not provide.
    pub missing_frameworks: Vec<Framework>,
    /// Strongly linked frameworks Darling provides only partially.
    pub partial_frameworks: Vec<Framework>,
    /// Hard problems: the app is not expected to run.
    pub blockers: Vec<Issue>,
    /// Cautions: it may run, possibly degraded.
    pub warnings: Vec<Issue>,
}

impl Assessment {
    /// No hard blockers found. (Warnings may still apply; `Unknown`
    /// kind with no blockers means "no known problem", not proof.)
    pub fn ok(&self) -> bool {
        self.blockers.is_empty()
    }
    pub fn kind(&self) -> GuiKind {
        self.classification.kind
    }
    pub fn needs_display(&self) -> bool {
        self.classification.needs_display
    }

    /// One-sentence plain-language summary.
    pub fn summary(&self) -> String {
        if let Some(first) = self.blockers.first() {
            if self.blockers.len() > 1 {
                format!(
                    "{} (and {} more problem{})",
                    first.message,
                    self.blockers.len() - 1,
                    if self.blockers.len() == 2 { "" } else { "s" }
                )
            } else {
                first.message.clone()
            }
        } else if let Some(first) = self.warnings.first() {
            format!("No hard blockers found, but: {}", first.message)
        } else {
            match self.kind() {
                GuiKind::Cli => {
                    "Looks like a command-line program; no GUI blockers found.".to_string()
                }
                GuiKind::Unknown => {
                    "Could not tell what kind of program this is; no known blockers.".to_string()
                }
                kind => format!(
                    "Looks like a {} Mac app; no GUI blockers found.",
                    kind.as_str()
                ),
            }
        }
    }

    /// All blocker messages joined, for a human-facing error line.
    pub fn plain_error(&self) -> String {
        if self.blockers.is_empty() {
            return self.summary();
        }
        self.blockers
            .iter()
            .map(|b| b.message.as_str())
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// Plain-language report as JSON (std-only, hand-escaped).
    /// `ok:false` means at least one blocker; messages/hints are
    /// written for end users, codes/frameworks for machines.
    pub fn to_json(&self) -> String {
        let c = &self.classification;
        let frameworks: Vec<String> = c.frameworks.iter().map(|f| json_str(f.as_str())).collect();
        let missing: Vec<String> = self
            .missing_frameworks
            .iter()
            .map(|f| json_str(f.as_str()))
            .collect();
        let partial: Vec<String> = self
            .partial_frameworks
            .iter()
            .map(|f| json_str(f.as_str()))
            .collect();
        let blockers: Vec<String> = self.blockers.iter().map(issue_json).collect();
        let warnings: Vec<String> = self.warnings.iter().map(issue_json).collect();
        format!(
            "{{\"ok\":{},\"kind\":{},\"needs_display\":{},\"may_need_display\":{},\
             \"display_available\":{},\"frameworks\":[{}],\"missing_frameworks\":[{}],\
             \"partial_frameworks\":[{}],\"summary\":{},\"blockers\":[{}],\"warnings\":[{}]}}",
            self.ok(),
            json_str(c.kind.as_str()),
            c.needs_display,
            c.may_need_display,
            self.display_available,
            frameworks.join(","),
            missing.join(","),
            partial.join(","),
            json_str(&self.summary()),
            blockers.join(","),
            warnings.join(","),
        )
    }

    /// Alias for [`Assessment::to_json`]: the error report, with
    /// `ok` saying whether there is an error at all.
    pub fn error_json(&self) -> String {
        self.to_json()
    }
}

fn issue_json(i: &Issue) -> String {
    format!(
        "{{\"code\":{},\"severity\":{},\"framework\":{},\"message\":{},\"hint\":{}}}",
        json_str(i.code),
        json_str(i.severity.as_str()),
        i.framework
            .as_ref()
            .map(|f| json_str(f.as_str()))
            .unwrap_or_else(|| "null".to_string()),
        json_str(&i.message),
        json_str(&i.hint),
    )
}

/// Minimal JSON string escaping (std-only, no serde).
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

/// Assess plain paths against the display environment, default options.
pub fn assess(paths: &[&str], env: &DisplayEnv) -> Assessment {
    let loads: Vec<LoadCommand> = paths.iter().map(|p| LoadCommand::new(*p)).collect();
    assess_loads(&loads, env)
}

/// Assess owned paths (e.g. straight from a Mach-O parser).
pub fn assess_owned(paths: &[String], env: &DisplayEnv) -> Assessment {
    let loads: Vec<LoadCommand> = paths.iter().map(|p| LoadCommand::new(p.clone())).collect();
    assess_loads(&loads, env)
}

/// Assess load commands, default options.
pub fn assess_loads(loads: &[LoadCommand], env: &DisplayEnv) -> Assessment {
    assess_with_options(loads, env, &Options::default())
}

/// Assess `otool -L` / `otool -l` output directly.
pub fn assess_otool(text: &str, env: &DisplayEnv) -> Assessment {
    assess_loads(&parse_otool(text), env)
}

/// Full assessment with caller overrides.
pub fn assess_with_options(
    loads: &[LoadCommand],
    env: &DisplayEnv,
    options: &Options,
) -> Assessment {
    let classification = classify_loads(loads);
    // Weakness per framework, mirroring classify_loads' upgrade rule.
    let mut weak_of: Vec<(Framework, bool)> = Vec::new();
    for load in loads {
        if let Some(fw) = load.framework() {
            match weak_of.iter_mut().find(|(f, _)| *f == fw) {
                Some((_, weak)) => *weak = *weak && load.weak,
                None => weak_of.push((fw, load.weak)),
            }
        }
    }
    let is_weak = |fw: &Framework| {
        weak_of
            .iter()
            .find(|(f, _)| f == fw)
            .map(|(_, w)| *w)
            .unwrap_or(false)
    };

    let mut missing_frameworks = Vec::new();
    let mut partial_frameworks = Vec::new();
    let mut blockers = Vec::new();
    let mut warnings = Vec::new();

    let check_framework = |fw: &Framework,
                           missing: &mut Vec<Framework>,
                           partial: &mut Vec<Framework>,
                           blockers: &mut Vec<Issue>,
                           warnings: &mut Vec<Issue>| {
        if options.is_available(fw) {
            return;
        }
        let mut support = fw.default_support();
        if options.strict_appkit
            && matches!(fw, Framework::AppKit | Framework::Cocoa)
            && support == Support::Partial
        {
            support = Support::Missing;
        }
        match support {
            Support::Available => {}
            Support::Missing if is_weak(fw) => warnings.push(Issue {
                code: "weak-missing-framework",
                severity: Severity::Warning,
                framework: Some(fw.clone()),
                message: format!(
                    "This app optionally uses {}, which Darling does not provide. \
                     Because the link is weak (optional), the app may still run without it.",
                    fw.describe()
                ),
                hint: "Try running it; features needing this framework will be unavailable."
                    .to_string(),
            }),
            Support::Missing => {
                if !missing.contains(fw) {
                    missing.push(fw.clone());
                }
                blockers.push(Issue {
                    code: "missing-framework",
                    severity: Severity::Blocker,
                    framework: Some(fw.clone()),
                    message: format!(
                        "This app needs {}, which Darling does not provide, \
                         so it cannot start here.",
                        fw.describe()
                    ),
                    hint: format!(
                        "No setting adds {} to Darling. Use a build of the app that \
                         does not need it, or run it on a Mac / in a macOS VM.",
                        fw.as_str()
                    ),
                });
            }
            Support::Partial => {
                if !is_weak(fw) && !partial.contains(fw) {
                    partial.push(fw.clone());
                }
                warnings.push(Issue {
                    code: "partial-framework",
                    severity: Severity::Warning,
                    framework: Some(fw.clone()),
                    message: format!(
                        "This app uses {}. Darling's support for it is partial, \
                         so windows and controls may be missing or broken.",
                        fw.describe()
                    ),
                    hint: "Try running it from a desktop session and expect rough edges."
                        .to_string(),
                });
            }
        }
    };

    for fw in &classification.frameworks {
        check_framework(
            fw,
            &mut missing_frameworks,
            &mut partial_frameworks,
            &mut blockers,
            &mut warnings,
        );
    }
    // Catalyst detected from the path alone (no UIKit framework seen):
    // still report the missing UIKit stack.
    if classification.kind == GuiKind::Catalyst
        && !classification.frameworks.contains(&Framework::UiKit)
    {
        check_framework(
            &Framework::UiKit,
            &mut missing_frameworks,
            &mut partial_frameworks,
            &mut blockers,
            &mut warnings,
        );
    }

    let display_available = env.has_display();
    if classification.needs_display && !display_available {
        blockers.push(Issue {
            code: "no-display",
            severity: Severity::Blocker,
            framework: None,
            message: "This is a graphical Mac app, but no display is available \
                      (DISPLAY and WAYLAND_DISPLAY are both unset), so it has \
                      nowhere to draw its window."
                .to_string(),
            hint: "Run it from a desktop session, or set DISPLAY (for example \
                   DISPLAY=:0, with XWayland on a Wayland desktop), then try again."
                .to_string(),
        });
    } else if classification.needs_display && env.wayland_only() {
        warnings.push(Issue {
            code: "wayland-only",
            severity: Severity::Warning,
            framework: None,
            message: "Only a Wayland display is available (WAYLAND_DISPLAY is set, \
                      DISPLAY is not). Darling GUI apps generally expect an X11 \
                      DISPLAY, usually provided by XWayland."
                .to_string(),
            hint: "If the window does not appear, start XWayland or set DISPLAY \
                   to its display (often :0)."
                .to_string(),
        });
    }

    if classification.kind == GuiKind::Metal
        && !display_available
        && !missing_frameworks.contains(&Framework::Metal)
        && !missing_frameworks.contains(&Framework::MetalKit)
    {
        warnings.push(Issue {
            code: "metal-may-need-display",
            severity: Severity::Warning,
            framework: Some(Framework::Metal),
            message: "This app uses Metal for GPU work. Headless GPU compute can \
                      run without a display, but if it renders to a window it \
                      will need one, and none is available."
                .to_string(),
            hint: "If it fails to open a window, rerun it from a desktop session.".to_string(),
        });
    }

    if classification.kind == GuiKind::Unknown {
        warnings.push(Issue {
            code: "unknown-kind",
            severity: Severity::Warning,
            framework: None,
            message: if classification.linked_names.is_empty() {
                "No linked libraries were provided, so we cannot tell whether \
                 this is a graphical app or a command-line program."
                    .to_string()
            } else {
                "The linked libraries include graphics code but no recognised \
                 Mac window toolkit, so we cannot tell whether this app \
                 opens windows."
                    .to_string()
            },
            hint: "Check the binary's load commands (otool -L) for AppKit, \
                   SwiftUI, Metal, WebKit or UIKit to classify it."
                .to_string(),
        });
    }

    Assessment {
        classification,
        display_available,
        missing_frameworks,
        partial_frameworks,
        blockers,
        warnings,
    }
}

/// Parse `otool -L` or `otool -l` output into load commands.
///
/// Handles `-L` lines (`\t/path (compatibility version ..., current
/// version ...)`), `-l` dumps (`cmd LC_LOAD_WEAK_DYLIB` followed by
/// `name /path (offset 24)`; weak links stay weak, `LC_ID_DYLIB` is
/// skipped), fat-binary headers, and deduplicates by path, upgrading
/// a weak sighting to strong if the path also appears strongly.
pub fn parse_otool(text: &str) -> Vec<LoadCommand> {
    let mut out: Vec<LoadCommand> = Vec::new();
    let push = |out: &mut Vec<LoadCommand>, path: &str, weak: bool| {
        let path = path.trim();
        if path.is_empty() {
            return;
        }
        match out.iter_mut().find(|l| l.path == path) {
            Some(existing) => existing.weak = existing.weak && weak,
            None => out.push(LoadCommand {
                path: path.to_string(),
                weak,
            }),
        }
    };
    // Some(weak) while inside a dylib load command awaiting its name.
    let mut pending: Option<bool> = None;

    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with("Load command") {
            pending = None;
            continue;
        }
        if let Some(rest) = line.strip_prefix("cmd ") {
            let cmd = rest.split_whitespace().next().unwrap_or("");
            pending = match cmd {
                "LC_LOAD_DYLIB"
                | "LC_REEXPORT_DYLIB"
                | "LC_LOAD_UPWARD_DYLIB"
                | "LC_LAZY_LOAD_DYLIB" => Some(false),
                "LC_LOAD_WEAK_DYLIB" => Some(true),
                // LC_ID_DYLIB names the library itself, not a dependency.
                _ => None,
            };
            continue;
        }
        if let Some(rest) = line.strip_prefix("name ") {
            if let Some(weak) = pending.take() {
                let path = rest.split(" (").next().unwrap_or(rest);
                push(&mut out, path, weak);
            }
            continue;
        }
        // Header lines: "/path/to/binary:" or
        // "/path/to/binary (architecture x86_64):".
        if line.ends_with(':') && !line.contains(".dylib") && !line.contains(".framework/") {
            continue;
        }
        // otool -L dependency line, or a bare path/name line.
        let path = line.split(" (").next().unwrap_or(line).trim();
        if path.contains('/')
            || path.ends_with(".dylib")
            || path.contains(".framework")
            || Framework::from_name(path).is_some()
        {
            push(&mut out, path, false);
        }
        // Anything else (cmdsize, versions, segment fields, ...) is
        // not a dependency and is ignored.
    }
    out
}

/// Paths only, from [`parse_otool`].
pub fn parse_otool_paths(text: &str) -> Vec<String> {
    parse_otool(text).into_iter().map(|l| l.path).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const APPKIT: &str = "/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit";
    const SWIFTUI: &str = "/System/Library/Frameworks/SwiftUI.framework/Versions/A/SwiftUI";
    const METAL: &str = "/System/Library/Frameworks/Metal.framework/Versions/A/Metal";
    const WEBKIT: &str = "/System/Library/Frameworks/WebKit.framework/Versions/A/WebKit";
    const UIKIT: &str =
        "/System/iOSSupport/System/Library/Frameworks/UIKit.framework/Versions/A/UIKit";
    const FOUNDATION: &str =
        "/System/Library/Frameworks/Foundation.framework/Versions/C/Foundation";
    const LIBSYSTEM: &str = "/usr/lib/libSystem.B.dylib";

    fn desktop() -> DisplayEnv {
        DisplayEnv::new(Some(":0"), None)
    }
    fn headless() -> DisplayEnv {
        DisplayEnv::none()
    }

    #[test]
    fn cli_needs_no_display() {
        let a = assess(&[LIBSYSTEM, FOUNDATION], &headless());
        assert_eq!(a.kind(), GuiKind::Cli);
        assert!(!a.needs_display());
        assert!(a.ok());
        assert!(a.blockers.is_empty() && a.warnings.is_empty());
    }

    #[test]
    fn empty_is_unknown_with_warning_not_blocker() {
        let a = assess(&[], &headless());
        assert_eq!(a.kind(), GuiKind::Unknown);
        assert!(!a.needs_display() && a.classification.may_need_display);
        assert!(a.ok());
        assert_eq!(a.warnings.len(), 1);
        assert_eq!(a.warnings[0].code, "unknown-kind");
    }

    #[test]
    fn appkit_with_display_warns_partial_only() {
        let a = assess(&[LIBSYSTEM, APPKIT], &desktop());
        assert_eq!(a.kind(), GuiKind::AppKit);
        assert!(a.needs_display() && a.display_available);
        assert!(
            a.ok(),
            "partial AppKit must not hard-block: {:?}",
            a.blockers
        );
        assert_eq!(a.partial_frameworks, vec![Framework::AppKit]);
        assert!(a.missing_frameworks.is_empty());
        assert_eq!(a.warnings[0].code, "partial-framework");
    }

    #[test]
    fn appkit_without_display_is_blocked() {
        let a = assess(&[APPKIT], &headless());
        assert!(!a.ok());
        assert!(a.blockers.iter().any(|b| b.code == "no-display"));
        assert!(a.plain_error().contains("no display is available"));
    }

    #[test]
    fn wayland_only_warns_about_xwayland() {
        let env = DisplayEnv::new(None, Some("wayland-1"));
        let a = assess(&[APPKIT], &env);
        assert!(a.ok() && a.display_available);
        assert!(a.warnings.iter().any(|w| w.code == "wayland-only"));
    }

    #[test]
    fn empty_env_strings_count_as_unset() {
        let env = DisplayEnv::from_pairs(&[("DISPLAY", ""), ("WAYLAND_DISPLAY", "  ")]);
        assert!(!env.has_display());
        let a = assess(&[APPKIT], &env);
        assert!(a.blockers.iter().any(|b| b.code == "no-display"));
    }

    #[test]
    fn swiftui_beats_appkit_and_is_missing() {
        let a = assess(&[APPKIT, SWIFTUI, FOUNDATION], &desktop());
        assert_eq!(a.kind(), GuiKind::SwiftUi);
        assert_eq!(a.missing_frameworks, vec![Framework::SwiftUi]);
        assert!(!a.ok());
        assert!(a
            .blockers
            .iter()
            .any(|b| b.code == "missing-framework" && b.framework == Some(Framework::SwiftUi)));
        // Both frameworks still listed.
        assert!(a.classification.frameworks.contains(&Framework::AppKit));
    }

    #[test]
    fn metal_beats_appkit_and_may_need_display() {
        let a = assess(&[APPKIT, METAL], &desktop());
        assert_eq!(a.kind(), GuiKind::Metal);
        assert!(
            a.missing_frameworks.is_empty() && a.partial_frameworks.contains(&Framework::Metal)
        );
        assert!(
            a.ok(),
            "Carbon/Metal partial must not false-block: {:?}",
            a.blockers
        );
        let b = assess(&[METAL], &headless());
        assert!(!b.needs_display() && b.classification.may_need_display);
        assert!(!b.blockers.iter().any(|x| x.code == "no-display"));
    }

    #[test]
    fn carbon_metal_weak_or_strong_warn_not_block() {
        let carbon = "/System/Library/Frameworks/Carbon.framework/Versions/A/Carbon";
        let a = assess_loads(
            &[
                LoadCommand::new(APPKIT),
                LoadCommand::weak(carbon),
                LoadCommand::weak(METAL),
            ],
            &desktop(),
        );
        assert!(a.ok() && a.missing_frameworks.is_empty());
        let b = assess(&[APPKIT, carbon, METAL], &desktop());
        assert!(b.ok() && b.partial_frameworks.contains(&Framework::Carbon));
    }
    #[test]
    fn webkit_beats_appkit_and_is_missing() {
        let a = assess(&[APPKIT, WEBKIT], &desktop());
        assert_eq!(a.kind(), GuiKind::WebKit);
        assert_eq!(a.missing_frameworks, vec![Framework::WebKit]);
        assert!(a.needs_display());
    }

    #[test]
    fn catalyst_from_uikit_and_iossupport() {
        let a = assess(&[UIKIT, SWIFTUI], &desktop());
        assert_eq!(a.kind(), GuiKind::Catalyst);
        assert!(a.classification.signals.catalyst);
        assert!(a.missing_frameworks.contains(&Framework::UiKit));
        // iOSSupport AppKit path alone still reads as Catalyst.
        let b = assess(
            &["/System/iOSSupport/System/Library/Frameworks/AppKit.framework/AppKit"],
            &desktop(),
        );
        assert_eq!(b.kind(), GuiKind::Catalyst);
        assert!(b.missing_frameworks.contains(&Framework::UiKit));
    }

    #[test]
    fn non_gui_missing_frameworks_still_block_cli() {
        let a = assess(
            &[
                LIBSYSTEM,
                "/System/Library/Frameworks/Network.framework/Network",
                "/System/Library/Frameworks/Combine.framework/Combine",
                "/System/Library/Frameworks/CryptoKit.framework/CryptoKit",
            ],
            &headless(),
        );
        assert_eq!(a.kind(), GuiKind::Cli);
        assert!(!a.needs_display());
        assert_eq!(
            a.missing_frameworks,
            vec![Framework::Network, Framework::Combine, Framework::CryptoKit]
        );
        assert_eq!(a.blockers.len(), 3);
    }

    #[test]
    fn weak_missing_framework_warns_not_blocks() {
        let loads = vec![LoadCommand::new(LIBSYSTEM), LoadCommand::weak(SWIFTUI)];
        let a = assess_loads(&loads, &headless());
        assert_eq!(a.kind(), GuiKind::SwiftUi);
        assert!(a.ok(), "weak SwiftUI must not block: {:?}", a.blockers);
        assert!(a.missing_frameworks.is_empty());
        assert!(a
            .warnings
            .iter()
            .any(|w| w.code == "weak-missing-framework"));
        // Weak GUI only: no definite display requirement.
        assert!(!a.needs_display() && a.classification.weak_gui_only);
        assert!(a.classification.may_need_display);
    }

    #[test]
    fn strong_sighting_upgrades_weak() {
        let loads = vec![LoadCommand::weak(SWIFTUI), LoadCommand::new(SWIFTUI)];
        let a = assess_loads(&loads, &desktop());
        assert!(!a.ok());
        assert_eq!(a.missing_frameworks, vec![Framework::SwiftUi]);
    }

    #[test]
    fn options_override_availability_and_strict_appkit() {
        let loads = vec![LoadCommand::new(APPKIT), LoadCommand::new(SWIFTUI)];
        let opts = Options {
            available_frameworks: vec!["swiftui".into(), "AppKit".into()],
            strict_appkit: false,
        };
        let a = assess_with_options(&loads, &desktop(), &opts);
        assert!(a.ok() && a.warnings.is_empty(), "{:?}", a.warnings);

        let strict = Options {
            available_frameworks: vec![],
            strict_appkit: true,
        };
        let b = assess_with_options(&[LoadCommand::new(APPKIT)], &desktop(), &strict);
        assert!(!b.ok());
        assert_eq!(b.missing_frameworks, vec![Framework::AppKit]);
    }

    #[test]
    fn otool_dash_l_parsing() {
        let text = "\
/Applications/Foo.app/Contents/MacOS/Foo:
\t/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit (compatibility version 45.0.0, current version 2487.0.0)
\t/usr/lib/libSystem.B.dylib (compatibility version 1.0.0, current version 1345.0.0)
\t@rpath/FooKit.framework/Versions/A/FooKit (compatibility version 1.0.0, current version 1.0.0)
\t/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit (compatibility version 45.0.0, current version 2487.0.0)
";
        let loads = parse_otool(text);
        assert_eq!(
            loads.len(),
            3,
            "header skipped, duplicate removed: {loads:?}"
        );
        assert!(loads.iter().all(|l| !l.weak));
        let a = assess_otool(text, &desktop());
        assert_eq!(a.kind(), GuiKind::AppKit);
        assert!(a
            .classification
            .frameworks
            .contains(&Framework::Other("FooKit".to_string())));
    }

    #[test]
    fn otool_dash_l_dump_parsing_keeps_weak() {
        let text = "\
Foo:
Load command 10
          cmd LC_ID_DYLIB
      cmdsize 56
         name /usr/lib/libFoo.dylib (offset 24)
Load command 11
          cmd LC_LOAD_DYLIB
      cmdsize 56
         name /System/Library/Frameworks/Foundation.framework/Versions/C/Foundation (offset 24)
   time stamp 2 Thu Jan  1 00:00:00 1970
      current version 1.0.0
compatibility version 1.0.0
Load command 12
          cmd LC_LOAD_WEAK_DYLIB
      cmdsize 64
         name /System/Library/Frameworks/SwiftUI.framework/Versions/A/SwiftUI (offset 24)
";
        let loads = parse_otool(text);
        assert_eq!(loads.len(), 2, "LC_ID_DYLIB skipped: {loads:?}");
        assert!(!loads[0].weak && loads[1].weak);
        assert_eq!(parse_otool_paths(text).len(), 2);
        let a = assess_otool(text, &headless());
        assert!(a.ok(), "weak SwiftUI via otool -l: {:?}", a.blockers);
    }

    #[test]
    fn bare_names_rpath_and_case_insensitive() {
        let c = classify(&[
            "AppKit",
            "swiftui.framework",
            "@rpath/Metal.framework/Metal",
        ]);
        assert_eq!(c.kind, GuiKind::SwiftUi);
        assert!(c.signals.appkit && c.signals.swiftui && c.signals.metal);
        let c2 = classify(&["/System/Library/Frameworks/appkit.framework/AppKit"]);
        assert_eq!(c2.frameworks, vec![Framework::AppKit]);
    }

    #[test]
    fn swift_runtime_and_javascriptcore_are_not_blockers() {
        let a = assess(
            &[
                "/usr/lib/swift/libswiftCore.dylib",
                "/System/Library/Frameworks/JavaScriptCore.framework/JavaScriptCore",
            ],
            &headless(),
        );
        assert_eq!(a.kind(), GuiKind::Cli);
        assert!(a.classification.signals.swift_runtime);
        assert!(a.classification.signals.javascript_core);
        assert!(a.ok() && a.warnings.is_empty());
    }

    #[test]
    fn graphics_only_is_unknown_and_needs_display() {
        let a = assess(
            &["/System/Library/Frameworks/OpenGL.framework/Versions/A/OpenGL"],
            &headless(),
        );
        assert_eq!(a.kind(), GuiKind::Unknown);
        assert!(a.needs_display());
        assert!(a.blockers.iter().any(|b| b.code == "no-display"));
        assert!(a.warnings.iter().any(|w| w.code == "unknown-kind"));
        // CoreGraphics alone is plausible headless image work: CLI.
        let b = assess(
            &["/System/Library/Frameworks/CoreGraphics.framework/CoreGraphics"],
            &headless(),
        );
        assert_eq!(b.kind(), GuiKind::Cli);
        assert!(b.ok());
    }

    #[test]
    fn json_shape_and_escaping() {
        let a = assess(&[APPKIT, SWIFTUI], &headless());
        let json = a.error_json();
        assert!(
            json.starts_with("{\"ok\":false,\"kind\":\"swiftui\""),
            "{json}"
        );
        assert!(json.contains("\"needs_display\":true"));
        assert!(json.contains("\"display_available\":false"));
        assert!(json.contains("\"missing_frameworks\":[\"SwiftUI\"]"));
        assert!(json.contains("\"partial_frameworks\":[\"AppKit\"]"));
        assert!(json.contains("\"code\":\"no-display\""));
        assert!(json.contains("\"framework\":null"));
        assert!(json.contains("nowhere to draw its window"));
        // Escaping: quote/backslash in an Other framework name.
        let weird = assess(&["@rpath/We\"ird\\Kit.framework/Weird"], &desktop());
        let wj = weird.to_json();
        assert!(wj.contains("We\\\"ird\\\\Kit"), "{wj}");
    }

    #[test]
    fn framework_name_and_linked_name() {
        assert_eq!(framework_name(APPKIT).as_deref(), Some("AppKit"));
        assert_eq!(framework_name(LIBSYSTEM), None);
        assert_eq!(framework_name("Metal").as_deref(), Some("Metal"));
        assert_eq!(linked_name(LIBSYSTEM), "libSystem.B");
        assert_eq!(linked_name(APPKIT), "AppKit");
    }
}
