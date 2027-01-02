//! app_matrix: curated OSS macOS GUI candidates for Darling, honest
//! status/evidence labels, a try-order ranking, result records, and
//! an upstream-issue *draft* generator (Lane C).
//!
//! Std-only, self-contained (not yet wired into `lib.rs` — integration
//! is a separate lane; verify with `cargo test --test app_matrix`,
//! which includes this file by `#[path]`).
//!
//! Honesty rules, enforced by [`validate_matrix`] where checkable:
//!
//! * `verified-here` means run by us on the reference system (VLC 3.0.24
//!   window, 2026-12-30; playback/audio not yet checked).
//!   `partial` means tested here but only part-way (Audacity 4.0.2
//!   splash/top bar only, 2026-12-30; main window not reached).
//!   `reported-upstream` means Darling's own Dec 2026 reporting
//!   said it ran (Steam, Cuphead, Age of Empires II — see
//!   [`DARLING_BLOG_DEC_2026_URL`]); `unknown`/`try-first` rows
//!   are untested here.
//! * Xcode is `blocked` for this matrix: a welcome window was
//!   reported with native macOS library-cache libraries on ARM64,
//!   which is not a usable-GUI proof for this x86_64 engine on
//!   Darling's own implementations. It is not counted as reported.
//! * Architecture is per-release: this engine routes x86_64/i386
//!   Mach-O only, so a candidate needs an x86_64 or universal build
//!   of the exact release being tried. Verify the slice before
//!   believing any row; arm64-only releases are `wrong-arch`, full
//!   stop. No row asserts a current release ships such a slice.
//! * Non-OSS rows (Steam/Cuphead/AoE2/Xcode) are reference anchors
//!   only, labelled `oss: false`, and excluded from the OSS
//!   try-order. They calibrate what Darling can do; they are not
//!   candidates we can ship or redistribute.
//! * The issue generator only drafts text. It never files, posts,
//!   or fetches anything.

#![allow(clippy::wrong_self_convention)]
/// Darling source / README.
pub const DARLING_REPO_URL: &str = "https://github.com/darlinghq/darling";
/// Darling documentation.
pub const DARLING_DOCS_URL: &str = "https://docs.darlinghq.org/";
/// Darling application compatibility database (AppDB).
pub const DARLING_APPDB_URL: &str = "https://appdb.darlinghq.org";
/// AppDB reports repository (open, versioned, PR-reviewed).
pub const DARLING_APPDB_REPO_URL: &str = "https://github.com/darlinghq/darling-appdb-database";
/// Darling issue tracker (file manually, after review — never auto).
pub const DARLING_ISSUES_URL: &str = "https://github.com/darlinghq/darling/issues";
/// 2026-12-03 Darling post reporting Steam/VLC/Cuphead/AoE2 running.
pub const DARLING_BLOG_DEC_2026_URL: &str =
    "https://blog.darlinghq.org/2026/12/03/steam-webkit-and-the-road-to-mac-os-9";
/// 2026-11-16 Darling post introducing the AppDB.
pub const DARLING_BLOG_APPDB_URL: &str =
    "https://blog.darlinghq.org/2026/11/16/appdb-and-old-games";

/// Arch caution attached to every row, verbatim in JSON/docs so no
/// consumer can mistake a row for an arch guarantee.
pub const ARCH_CAUTION: &str = "needs an x86_64 or universal build of the exact release tried; \
verify the Mach-O slice per release (arm64-only = wrong-arch for this engine)";

/// Where a row's status claim comes from. `ReportedDec2026` is the
/// only evidence stronger than "untested", and it is upstream's
/// report, not our run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Evidence {
    /// Darling reported it running in Dec 2026 (blog/AppDB).
    ReportedDec2026,
    /// No run by us and no upstream report we are citing.
    Untested,
    /// A known structural blocker (driver/TCC/Apple services/…).
    KnownBlocker,
    /// Run by us on the reference system; see evidence_note.
    TestedHere,
}

impl Evidence {
    pub fn as_str(self) -> &'static str {
        match self {
            Evidence::ReportedDec2026 => "reported-dec-2026",
            Evidence::Untested => "untested",
            Evidence::KnownBlocker => "known-blocker",
            Evidence::TestedHere => "tested-here",
        }
    }
}

/// Honest status of a candidate for *this* engine/host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Status {
    /// Untested; no reason to try it before better-shaped rows.
    Unknown,
    /// Untested, but shape (toolkit/size/no account) says try early.
    TryFirst,
    /// GUI verified by us on the reference system; see evidence_note limits.
    VerifiedHere,
    /// Tested here, got part-way only (e.g. splash, no main window).
    Partial,
    /// Reported running by Darling upstream (Dec 2026), not by us.
    ReportedUpstream,
    /// Structurally blocked for now; do not spend a try on it.
    Blocked,
}

impl Status {
    pub fn as_str(self) -> &'static str {
        match self {
            Status::Unknown => "unknown",
            Status::TryFirst => "try-first",
            Status::VerifiedHere => "verified-here",
            Status::Partial => "partial",
            Status::ReportedUpstream => "reported-upstream",
            Status::Blocked => "blocked",
        }
    }
    pub fn parse(s: &str) -> Option<Status> {
        match s.trim().to_ascii_lowercase().as_str() {
            "unknown" => Some(Status::Unknown),
            "try-first" | "try_first" => Some(Status::TryFirst),
            "verified-here" | "verified_here" | "verified" => Some(Status::VerifiedHere),
            "partial" => Some(Status::Partial),
            "reported-upstream" | "reported_upstream" | "reported" => {
                Some(Status::ReportedUpstream)
            }
            "blocked" => Some(Status::Blocked),
            _ => None,
        }
    }
}

/// Framework / platform-service risk tags. A tag means "this surface
/// is exercised and may gap", not "this surface is broken".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[allow(dead_code)] // Carbon/Java kept for future rows; unused in today's matrix
pub enum RiskTag {
    AppKit,
    Carbon,
    SwiftUi,
    SwiftRuntime,
    Metal,
    OpenGl,
    Vulkan,
    WebKit,
    ElectronCef,
    Qt,
    Gtk,
    WxWidgets,
    Gecko,
    Java,
    CoreAudio,
    CoreGraphics,
    TccPermissions,
    Accessibility,
    ScreenCapture,
    XpcServices,
    Keychain,
    SparkleUpdater,
    NetworkAccount,
    KernelDriver,
    GameController,
    SeparateArchDownloads,
}

impl RiskTag {
    pub fn as_str(self) -> &'static str {
        match self {
            RiskTag::AppKit => "appkit",
            RiskTag::Carbon => "carbon",
            RiskTag::SwiftUi => "swiftui",
            RiskTag::SwiftRuntime => "swift-runtime",
            RiskTag::Metal => "metal",
            RiskTag::OpenGl => "opengl",
            RiskTag::Vulkan => "vulkan",
            RiskTag::WebKit => "webkit",
            RiskTag::ElectronCef => "electron-cef",
            RiskTag::Qt => "qt",
            RiskTag::Gtk => "gtk",
            RiskTag::WxWidgets => "wxwidgets",
            RiskTag::Gecko => "gecko",
            RiskTag::Java => "java",
            RiskTag::CoreAudio => "coreaudio",
            RiskTag::CoreGraphics => "coregraphics",
            RiskTag::TccPermissions => "tcc-permissions",
            RiskTag::Accessibility => "accessibility",
            RiskTag::ScreenCapture => "screen-capture",
            RiskTag::XpcServices => "xpc-services",
            RiskTag::Keychain => "keychain",
            RiskTag::SparkleUpdater => "sparkle-updater",
            RiskTag::NetworkAccount => "network-account",
            RiskTag::KernelDriver => "kernel-driver",
            RiskTag::GameController => "game-controller",
            RiskTag::SeparateArchDownloads => "separate-arch-downloads",
        }
    }
    /// Try-order penalty: structural blockers cost most, bundled
    /// cross-platform toolkits least (they carry much of their stack).
    pub fn penalty(self) -> i32 {
        match self {
            RiskTag::KernelDriver => 60,
            RiskTag::TccPermissions | RiskTag::Accessibility | RiskTag::ScreenCapture => 25,
            RiskTag::SwiftUi | RiskTag::XpcServices => 20,
            RiskTag::Metal | RiskTag::ElectronCef => 15,
            RiskTag::WebKit | RiskTag::Keychain | RiskTag::Carbon => 12,
            RiskTag::AppKit | RiskTag::SwiftRuntime | RiskTag::Vulkan => 10,
            RiskTag::Java | RiskTag::NetworkAccount => 8,
            RiskTag::CoreAudio | RiskTag::CoreGraphics | RiskTag::Gecko => 6,
            RiskTag::OpenGl | RiskTag::SparkleUpdater | RiskTag::GameController => 5,
            RiskTag::SeparateArchDownloads => 4,
            RiskTag::Qt | RiskTag::Gtk | RiskTag::WxWidgets => 2,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Complexity {
    Low,
    Medium,
    High,
    VeryHigh,
}

impl Complexity {
    pub fn as_str(self) -> &'static str {
        match self {
            Complexity::Low => "low",
            Complexity::Medium => "medium",
            Complexity::High => "high",
            Complexity::VeryHigh => "very-high",
        }
    }
    fn score(self) -> i32 {
        match self {
            Complexity::Low => 15,
            Complexity::Medium => 5,
            Complexity::High => -10,
            Complexity::VeryHigh => -25,
        }
    }
}

/// One matrix row. All `&'static str`: the matrix is curated data,
/// not user input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Candidate {
    pub id: &'static str,
    pub name: &'static str,
    pub category: &'static str,
    /// Licence label as commonly stated by the project; re-verify
    /// before any redistribution decision.
    pub license: &'static str,
    pub oss: bool,
    pub status: Status,
    pub evidence: Evidence,
    /// What the evidence actually says, with its limits.
    pub evidence_note: &'static str,
    pub project_url: &'static str,
    pub risk_tags: &'static [RiskTag],
    pub complexity: Complexity,
    pub needs_account: bool,
    pub needs_network: bool,
    /// Why this row is in the matrix / what a try would teach us.
    pub rationale: &'static str,
    /// First observable to check on a real try.
    pub first_check: &'static str,
}

impl Candidate {
    pub fn arch_caution(&self) -> &'static str {
        ARCH_CAUTION
    }
    pub fn to_json(&self) -> String {
        let tags: Vec<String> = self
            .risk_tags
            .iter()
            .map(|t| json_str(t.as_str()))
            .collect();
        format!(
            "{{\"id\":{},\"name\":{},\"category\":{},\"license\":{},\"oss\":{},\"status\":{},\"evidence\":{},\"evidence_note\":{},\"project_url\":{},\"risk_tags\":[{}],\"complexity\":{},\"needs_account\":{},\"needs_network\":{},\"arch_caution\":{},\"rationale\":{},\"first_check\":{}}}",
            json_str(self.id),
            json_str(self.name),
            json_str(self.category),
            json_str(self.license),
            self.oss,
            json_str(self.status.as_str()),
            json_str(self.evidence.as_str()),
            json_str(self.evidence_note),
            json_str(self.project_url),
            tags.join(","),
            json_str(self.complexity.as_str()),
            self.needs_account,
            self.needs_network,
            json_str(ARCH_CAUTION),
            json_str(self.rationale),
            json_str(self.first_check),
        )
    }
}

use Complexity::{High, Low, Medium, VeryHigh};
use Evidence::{KnownBlocker, ReportedDec2026, TestedHere, Untested};
use RiskTag as R;
use Status::{Blocked, Partial, ReportedUpstream, TryFirst, Unknown, VerifiedHere};

const UNTESTED_NOTE: &str = "untested here; no upstream run cited for this row";
const REPORTED_NOTE: &str =
    "reported running by Darling upstream Dec 2026 (blog/AppDB); not run or verified by us";

/// The curated matrix. Order is editorial (reported anchor, then
/// try-first, unknown, blocked, non-OSS references); use
/// [`ranked_try_order`] for the scored order.
pub const CANDIDATES: &[Candidate] = &[
    Candidate {
        id: "vlc", name: "VLC", category: "media player", license: "GPL-2.0-or-later",
        oss: true, status: VerifiedHere, evidence: TestedHere,
        evidence_note: "verified here 2026-12-30 on the reference Debian system: VLC 3.0.24 intel64 macOS .app under Darling nightly 20261228; GUI window, menus, playlist/library sidebar and transport controls rendered (screenshot); local-file playback/audio not yet checked",
        project_url: "https://www.videolan.org/vlc/",
        risk_tags: &[R::AppKit, R::CoreAudio, R::OpenGl, R::SeparateArchDownloads],
        complexity: Medium, needs_account: false, needs_network: false,
        rationale: "first GUI verified here; the calibration anchor (also reported upstream Dec 2026)",
        first_check: "local file plays with audio (window verified 2026-12-30)",
    },
    Candidate {
        id: "keepassxc", name: "KeePassXC", category: "password manager", license: "GPL-2.0-or-later",
        oss: true, status: Blocked, evidence: TestedHere,
        evidence_note: "tested here 2026-12-30 on the reference Debian system: KeePassXC 2.8.0 x86_64 .app, Darling nightly 20261228; dock icon flashed then segfault exit 139, direct darling shell and Universal plan --execute identical, no dyld error; QT_DEBUG_PLUGINS rerun: libqcocoa + libqmacstyle load, then 139 even with QSG_RHI_BACKEND=opengl QT_OPENGL=software, QT_QPA_PLATFORM=cocoa, and -style Fusion; backtrace blocked: host gdb strips Darling setuid, Darling lldb is broken xcrun shim ignoring DEVELOPER_DIR, coredumpctl core none",
        project_url: "https://keepassxc.org/",
        risk_tags: &[R::Qt, R::AppKit, R::Carbon, R::Metal, R::SeparateArchDownloads],
        complexity: Low, needs_account: false, needs_network: false,
        rationale: "small Qt app; segfaulted after cocoa/style plugins load, OpenGL forcing no help; Carbon TIS (0003) + AppKit titlebar (0005) now ranked above Metal (0004), see docs/keepassxc-qt6-crash.md",
        first_check: "wire patch 0003 only + rebuild Darling to side prefix (docs/keepassxc-qt6-crash.md), KeePassXC main window + throwaway database; backtrace via self-built tree if still 139",
    },
    Candidate {
        id: "qbittorrent", name: "qBittorrent", category: "file sharing", license: "GPL-2.0-or-later",
        oss: true, status: TryFirst, evidence: Untested, evidence_note: UNTESTED_NOTE,
        project_url: "https://www.qbittorrent.org/",
        risk_tags: &[R::Qt, R::SeparateArchDownloads],
        complexity: Low, needs_account: false, needs_network: true,
        rationale: "Qt UI with a clear idle state; network only after window proof",
        first_check: "main window reaches idle without adding a torrent",
    },
    Candidate {
        id: "transmission", name: "Transmission", category: "file sharing", license: "GPL-2.0-or-later",
        oss: true, status: VerifiedHere, evidence: TestedHere,
        evidence_note: "verified here 2026-12-30 on the reference Debian system: Transmission 4.1.5 universal .app under Darling nightly 20261228; GUI window seen on the reference display; console warnings 'Could not find image named arrow.up/arrow.down' (SF Symbols missing, cosmetic); preferences/torrent transfer not yet checked",
        project_url: "https://transmissionbt.com/",
        risk_tags: &[R::AppKit],
        complexity: Low, needs_account: false, needs_network: true,
        rationale: "small native AppKit UI verified here; clean AppKit-coverage probe, SF Symbol images missing",
        first_check: "preferences pane renders; add a local .torrent file (window verified 2026-12-30)",
    },
    Candidate {
        id: "handbrake", name: "HandBrake", category: "video transcoder", license: "GPL-2.0-or-later",
        oss: true, status: TryFirst, evidence: Untested, evidence_note: UNTESTED_NOTE,
        project_url: "https://handbrake.fr/",
        risk_tags: &[R::AppKit, R::SparkleUpdater],
        complexity: Medium, needs_account: false, needs_network: false,
        rationale: "native UI over bundled encoder libs; offline and deterministic",
        first_check: "window opens and a short local file scans as a source",
    },
    Candidate {
        id: "audacity", name: "Audacity", category: "audio editor", license: "GPL-3.0-or-later",
        oss: true, status: Partial, evidence: TestedHere,
        evidence_note: "partial here 2026-12-30 on the reference Debian system: Audacity 4.0.2 x86_64 .app (Qt/QML in v4, not wxWidgets) under Darling nightly 20261228; 7z dmg extraction dropped 'dangerous link' symlinks (QML plugin links under Contents/Resources/qml and framework soname links), first run failed to load main QML (QtQuick.Controls plugin qtquickcontrols2plugin not found, failed to map to memory); after manually recreating some QML links only the loading splash and window top bar appeared, main window not reached within timeout; ffmpeg libavformat dylibs not found (non-fatal probing), graphics api vulkan on cocoa; not verified usable",
        project_url: "https://www.audacityteam.org/",
        risk_tags: &[R::Qt, R::CoreAudio, R::SeparateArchDownloads],
        complexity: Medium, needs_account: false, needs_network: false,
        rationale: "Qt/QML surface plus CoreAudio; splash-only so far, and the dmg extraction symlink loss must be fixed before the result says anything clean about Darling",
        first_check: "re-extract dmg preserving/recreating ALL in-bundle symlinks (QML + framework soname links; 7z drops them), then main window + WAV import before record/playback",
    },
    Candidate {
        id: "calibre", name: "calibre", category: "e-book manager", license: "GPL-3.0-or-later",
        oss: true, status: TryFirst, evidence: Untested, evidence_note: UNTESTED_NOTE,
        project_url: "https://calibre-ebook.com/",
        risk_tags: &[R::Qt, R::WebKit],
        complexity: Medium, needs_account: false, needs_network: false,
        rationale: "Qt with embedded web views: tests both in one offline app",
        first_check: "library window opens on an empty library",
    },
    Candidate {
        id: "musescore", name: "MuseScore", category: "music notation", license: "GPL-3.0-or-later",
        oss: true, status: Unknown, evidence: Untested, evidence_note: UNTESTED_NOTE,
        project_url: "https://musescore.org/",
        risk_tags: &[R::Qt, R::CoreAudio],
        complexity: High, needs_account: false, needs_network: false,
        rationale: "large Qt app with audio; try after smaller Qt rows",
        first_check: "home/score window renders without audio output",
    },
    Candidate {
        id: "inkscape", name: "Inkscape", category: "vector graphics", license: "GPL-2.0-or-later",
        oss: true, status: Unknown, evidence: Untested, evidence_note: UNTESTED_NOTE,
        project_url: "https://inkscape.org/",
        risk_tags: &[R::Gtk],
        complexity: High, needs_account: false, needs_network: false,
        rationale: "flagship GTK row; bundled GTK stack is the question",
        first_check: "canvas window + one rectangle drawn and saved",
    },
    Candidate {
        id: "gimp", name: "GIMP", category: "image editor", license: "GPL-3.0-or-later",
        oss: true, status: Unknown, evidence: Untested, evidence_note: UNTESTED_NOTE,
        project_url: "https://www.gimp.org/",
        risk_tags: &[R::Gtk],
        complexity: High, needs_account: false, needs_network: false,
        rationale: "second GTK data point; plug-in processes come later",
        first_check: "main window + new empty image",
    },
    Candidate {
        id: "krita", name: "Krita", category: "digital painting", license: "GPL-3.0-or-later",
        oss: true, status: Unknown, evidence: Untested, evidence_note: UNTESTED_NOTE,
        project_url: "https://krita.org/",
        risk_tags: &[R::Qt, R::OpenGl],
        complexity: High, needs_account: false, needs_network: false,
        rationale: "Qt plus GPU canvas paths",
        first_check: "window opens with canvas acceleration off first",
    },
    Candidate {
        id: "darktable", name: "darktable", category: "photo workflow", license: "GPL-3.0-or-later",
        oss: true, status: Unknown, evidence: Untested, evidence_note: UNTESTED_NOTE,
        project_url: "https://www.darktable.org/",
        risk_tags: &[R::Gtk, R::OpenGl],
        complexity: High, needs_account: false, needs_network: false,
        rationale: "GTK photo pipeline; OpenCL/GPU paths are a later question",
        first_check: "lighttable opens on an empty library, GPU off",
    },
    Candidate {
        id: "shotcut", name: "Shotcut", category: "video editor", license: "GPL-3.0-or-later",
        oss: true, status: Unknown, evidence: Untested, evidence_note: UNTESTED_NOTE,
        project_url: "https://shotcut.org/",
        risk_tags: &[R::Qt, R::OpenGl, R::CoreAudio],
        complexity: High, needs_account: false, needs_network: false,
        rationale: "Qt/MLT editor; media engine gaps will show early",
        first_check: "window opens and a local clip previews",
    },
    Candidate {
        id: "lmms", name: "LMMS", category: "music production", license: "GPL-2.0-or-later",
        oss: true, status: Unknown, evidence: Untested, evidence_note: UNTESTED_NOTE,
        project_url: "https://lmms.io/",
        risk_tags: &[R::Qt, R::CoreAudio],
        complexity: Medium, needs_account: false, needs_network: false,
        rationale: "Qt DAW; audio backend choice is the risk",
        first_check: "window opens with a dummy/no audio backend if offered",
    },
    Candidate {
        id: "godot", name: "Godot", category: "game engine editor", license: "MIT",
        oss: true, status: Unknown, evidence: Untested, evidence_note: UNTESTED_NOTE,
        project_url: "https://godotengine.org/",
        risk_tags: &[R::AppKit, R::Metal, R::Vulkan, R::OpenGl],
        complexity: High, needs_account: false, needs_network: false,
        rationale: "own UI over Metal/Vulkan/OpenGL: graphics-stack probe",
        first_check: "project manager opens before any 3D viewport",
    },
    Candidate {
        id: "libreoffice", name: "LibreOffice", category: "office suite", license: "MPL-2.0",
        oss: true, status: Unknown, evidence: Untested, evidence_note: UNTESTED_NOTE,
        project_url: "https://www.libreoffice.org/",
        risk_tags: &[R::AppKit, R::CoreGraphics],
        complexity: VeryHigh, needs_account: false, needs_network: false,
        rationale: "huge VCL/AppKit surface; high value, late try",
        first_check: "Start Center opens; Writer document after that",
    },
    Candidate {
        id: "firefox", name: "Firefox", category: "web browser", license: "MPL-2.0",
        oss: true, status: Unknown, evidence: Untested, evidence_note: UNTESTED_NOTE,
        project_url: "https://www.mozilla.org/firefox/",
        risk_tags: &[R::Gecko, R::CoreAudio, R::Keychain, R::SeparateArchDownloads],
        complexity: VeryHigh, needs_account: false, needs_network: true,
        rationale: "multi-process Gecko; a stress test, not an early try",
        first_check: "window opens to a local about: page, no profile sync",
    },
    Candidate {
        id: "thunderbird", name: "Thunderbird", category: "mail client", license: "MPL-2.0",
        oss: true, status: Unknown, evidence: Untested, evidence_note: UNTESTED_NOTE,
        project_url: "https://www.thunderbird.net/",
        risk_tags: &[R::Gecko, R::Keychain],
        complexity: High, needs_account: true, needs_network: true,
        rationale: "Gecko plus credential storage; account setup is out of scope",
        first_check: "window opens to account setup without entering credentials",
    },
    Candidate {
        id: "blender", name: "Blender", category: "3D suite", license: "GPL-3.0-or-later",
        oss: true, status: Unknown, evidence: Untested, evidence_note: UNTESTED_NOTE,
        project_url: "https://www.blender.org/",
        risk_tags: &[R::AppKit, R::Metal, R::OpenGl],
        complexity: VeryHigh, needs_account: false, needs_network: false,
        rationale: "GPU-first UI; Metal/OpenGL translation decides everything",
        first_check: "splash/main window renders the default scene",
    },
    Candidate {
        id: "obs-studio", name: "OBS Studio", category: "streaming/recording", license: "GPL-2.0-or-later",
        oss: true, status: Unknown, evidence: Untested, evidence_note: UNTESTED_NOTE,
        project_url: "https://obsproject.com/",
        risk_tags: &[R::Qt, R::OpenGl, R::ScreenCapture, R::TccPermissions, R::CoreAudio],
        complexity: High, needs_account: false, needs_network: false,
        rationale: "Qt window may work while capture stays TCC-blocked; score apart",
        first_check: "main window opens; do not judge by capture sources",
    },
    Candidate {
        id: "vscodium", name: "VSCodium", category: "code editor", license: "MIT",
        oss: true, status: Unknown, evidence: Untested, evidence_note: UNTESTED_NOTE,
        project_url: "https://vscodium.com/",
        risk_tags: &[R::ElectronCef, R::Keychain, R::SeparateArchDownloads],
        complexity: High, needs_account: false, needs_network: false,
        rationale: "Electron data point without Microsoft telemetry/build bits",
        first_check: "window opens and a local folder lists",
    },
    Candidate {
        id: "element", name: "Element", category: "chat client", license: "AGPL-3.0-or-later",
        oss: true, status: Unknown, evidence: Untested, evidence_note: UNTESTED_NOTE,
        project_url: "https://element.io/",
        risk_tags: &[R::ElectronCef, R::Keychain, R::NetworkAccount],
        complexity: High, needs_account: true, needs_network: true,
        rationale: "Electron plus account/keychain; login screen is the first gate",
        first_check: "login window renders; no real credentials in a probe",
    },
    Candidate {
        id: "nextcloud-desktop", name: "Nextcloud Desktop", category: "file sync", license: "GPL-2.0-or-later",
        oss: true, status: Unknown, evidence: Untested, evidence_note: UNTESTED_NOTE,
        project_url: "https://nextcloud.com/install/",
        risk_tags: &[R::Qt, R::Keychain, R::NetworkAccount],
        complexity: Medium, needs_account: true, needs_network: true,
        rationale: "Qt tray/sync app; Finder integration will not exist here",
        first_check: "setup window opens; no server credentials in a probe",
    },
    Candidate {
        id: "wireshark", name: "Wireshark", category: "packet analyser", license: "GPL-2.0-or-later",
        oss: true, status: Unknown, evidence: Untested, evidence_note: UNTESTED_NOTE,
        project_url: "https://www.wireshark.org/",
        risk_tags: &[R::Qt, R::XpcServices],
        complexity: Medium, needs_account: false, needs_network: false,
        rationale: "Qt UI is separable from the privileged capture helper",
        first_check: "main window opens and a saved capture file loads",
    },
    Candidate {
        id: "anki", name: "Anki", category: "flashcards", license: "AGPL-3.0-or-later",
        oss: true, status: Unknown, evidence: Untested, evidence_note: UNTESTED_NOTE,
        project_url: "https://apps.ankiweb.net/",
        risk_tags: &[R::Qt, R::WebKit, R::SeparateArchDownloads],
        complexity: Medium, needs_account: false, needs_network: false,
        rationale: "Qt plus embedded web views, offline-first",
        first_check: "deck window opens on a fresh profile",
    },
    Candidate {
        id: "zotero", name: "Zotero", category: "reference manager", license: "AGPL-3.0-or-later",
        oss: true, status: Unknown, evidence: Untested, evidence_note: UNTESTED_NOTE,
        project_url: "https://www.zotero.org/",
        risk_tags: &[R::Gecko],
        complexity: Medium, needs_account: false, needs_network: false,
        rationale: "smaller Gecko surface than a full browser",
        first_check: "library window opens on an empty library",
    },
    Candidate {
        id: "iina", name: "IINA", category: "media player", license: "GPL-3.0-or-later",
        oss: true, status: Unknown, evidence: Untested, evidence_note: UNTESTED_NOTE,
        project_url: "https://iina.io/",
        risk_tags: &[R::AppKit, R::SwiftRuntime, R::CoreAudio, R::OpenGl],
        complexity: Medium, needs_account: false, needs_network: false,
        rationale: "macOS-native Swift/AppKit player: the native-stack contrast to VLC",
        first_check: "window opens before judging playback",
    },
    Candidate {
        id: "alttab", name: "AltTab", category: "window switcher", license: "GPL-3.0-or-later",
        oss: true, status: Blocked, evidence: KnownBlocker,
        evidence_note: "known blocker: needs Accessibility + Screen Recording (TCC) and window-server access Darling does not provide",
        project_url: "https://alt-tab-macos.netlify.app/",
        risk_tags: &[R::AppKit, R::Accessibility, R::ScreenCapture, R::TccPermissions],
        complexity: Medium, needs_account: false, needs_network: false,
        rationale: "kept as the TCC/window-server blocked example",
        first_check: "none until TCC/window-server story exists upstream",
    },
    Candidate {
        id: "karabiner-elements", name: "Karabiner-Elements", category: "keyboard remapper", license: "Unlicense",
        oss: true, status: Blocked, evidence: KnownBlocker,
        evidence_note: "known blocker: kernel/driver-extension and HID interception are outside Darling's user-space emulation",
        project_url: "https://karabiner-elements.pqrs.org/",
        risk_tags: &[R::AppKit, R::KernelDriver, R::TccPermissions, R::XpcServices],
        complexity: High, needs_account: false, needs_network: false,
        rationale: "kept as the driver-class blocked example",
        first_check: "none; a window opening would not mean remapping works",
    },
    // --- Non-OSS reference anchors: reported upstream, never candidates.
    Candidate {
        id: "steam", name: "Steam", category: "game store/client (reference)", license: "proprietary",
        oss: false, status: ReportedUpstream, evidence: ReportedDec2026,
        evidence_note: REPORTED_NOTE, project_url: "https://store.steampowered.com/",
        risk_tags: &[R::ElectronCef, R::OpenGl, R::Vulkan, R::NetworkAccount],
        complexity: VeryHigh, needs_account: true, needs_network: true,
        rationale: "reference only: CEF-class apps were reported running Dec 2026",
        first_check: "n/a (reference row, not an OSS candidate)",
    },
    Candidate {
        id: "cuphead", name: "Cuphead", category: "game (reference)", license: "proprietary",
        oss: false, status: ReportedUpstream, evidence: ReportedDec2026,
        evidence_note: REPORTED_NOTE, project_url: "https://cupheadgame.com/",
        risk_tags: &[R::Metal, R::GameController, R::CoreAudio],
        complexity: High, needs_account: false, needs_network: false,
        rationale: "reference only: game + controller support reported Dec 2026",
        first_check: "n/a (reference row, not an OSS candidate)",
    },
    Candidate {
        id: "age-of-empires-ii", name: "Age of Empires II", category: "game (reference)", license: "proprietary",
        oss: false, status: ReportedUpstream, evidence: ReportedDec2026,
        evidence_note: REPORTED_NOTE, project_url: "https://www.ageofempires.com/",
        risk_tags: &[R::Metal, R::CoreAudio, R::NetworkAccount],
        complexity: High, needs_account: false, needs_network: false,
        rationale: "reference only: reported playable Dec 2026 via Metal shader work",
        first_check: "n/a (reference row, not an OSS candidate)",
    },
    Candidate {
        id: "xcode", name: "Xcode", category: "IDE (reference)", license: "proprietary (Apple)",
        oss: false, status: Blocked, evidence: KnownBlocker,
        evidence_note: "known blocker for this matrix: welcome window reported Dec 2026 only with native macOS library-cache libraries on ARM64; not a usable-GUI proof on Darling's own implementations for this x86_64 engine",
        project_url: "https://developer.apple.com/xcode/",
        risk_tags: &[R::AppKit, R::SwiftUi, R::SwiftRuntime, R::XpcServices, R::Metal],
        complexity: VeryHigh, needs_account: false, needs_network: false,
        rationale: "reference only: do not count Xcode GUI as reported-working here",
        first_check: "none until upstream reports it on Darling's own libraries",
    },
];

pub fn candidates() -> &'static [Candidate] {
    CANDIDATES
}

pub fn find_candidate(id_or_name: &str) -> Option<&'static Candidate> {
    let want = id_or_name.trim().to_ascii_lowercase();
    CANDIDATES
        .iter()
        .find(|c| c.id == want || c.name.to_ascii_lowercase() == want)
}

pub fn candidates_by_status(status: Status) -> Vec<&'static Candidate> {
    CANDIDATES.iter().filter(|c| c.status == status).collect()
}

pub fn oss_candidates() -> Vec<&'static Candidate> {
    CANDIDATES.iter().filter(|c| c.oss).collect()
}

/// Structural self-check of the curated data. Empty = consistent.
/// This checks our labelling discipline, never app behaviour.
pub fn validate_matrix() -> Vec<String> {
    let mut problems = Vec::new();
    for (i, c) in CANDIDATES.iter().enumerate() {
        if CANDIDATES[..i].iter().any(|o| o.id == c.id) {
            problems.push(format!("duplicate id {}", c.id));
        }
        if c.id.is_empty() || c.name.is_empty() || c.rationale.is_empty() {
            problems.push(format!("{}: empty id/name/rationale", c.id));
        }
        if !c.project_url.starts_with("https://") {
            problems.push(format!("{}: project_url is not https", c.id));
        }
        match c.status {
            Status::VerifiedHere if c.evidence != TestedHere => problems.push(format!(
                "{}: verified-here without tested-here evidence",
                c.id
            )),
            Status::Partial if c.evidence != TestedHere => {
                problems.push(format!("{}: partial without tested-here evidence", c.id))
            }
            Status::ReportedUpstream if c.evidence != ReportedDec2026 => problems.push(format!(
                "{}: reported-upstream without Dec 2026 evidence",
                c.id
            )),
            Status::Blocked if !matches!(c.evidence, KnownBlocker | TestedHere) => {
                problems.push(format!("{}: blocked without known-blocker evidence", c.id))
            }
            Status::Unknown | Status::TryFirst if c.evidence != Untested => problems.push(format!(
                "{}: untested status with non-untested evidence",
                c.id
            )),
            _ => {}
        }
        if c.evidence == ReportedDec2026 && !c.evidence_note.contains("not run or verified by us") {
            problems.push(format!(
                "{}: reported note must disclaim our verification",
                c.id
            ));
        }
        if c.oss && c.license.contains("proprietary") {
            problems.push(format!("{}: oss row with proprietary licence", c.id));
        }
        if !c.oss && matches!(c.status, TryFirst | Partial) {
            problems.push(format!("{}: non-OSS row must not be try-first", c.id));
        }
    }
    problems
}

// ---------------------------------------------------------------- scoring

/// Try-order score with auditable reasons. Higher = try earlier.
/// This ranks *information per effort*, not probability of success:
/// a reported anchor and small offline toolkit apps go first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Score {
    pub candidate_id: &'static str,
    pub total: i32,
    pub reasons: Vec<String>,
}

impl Score {
    pub fn to_json(&self) -> String {
        let reasons: Vec<String> = self.reasons.iter().map(|r| json_str(r)).collect();
        format!(
            "{{\"candidate_id\":{},\"score\":{},\"reasons\":[{}]}}",
            json_str(self.candidate_id),
            self.total,
            reasons.join(",")
        )
    }
}

pub fn score_candidate(c: &Candidate) -> Score {
    let mut total = 50;
    let mut reasons = vec!["base 50".to_string()];
    let status_pts = match c.status {
        // +55 so the reported anchor outranks every untested row:
        // verify the host against a reported run before unknowns.
        VerifiedHere => 65,
        ReportedUpstream => 55,
        Partial => 40,
        TryFirst => 20,
        Unknown => 0,
        Blocked => -100,
    };
    total += status_pts;
    reasons.push(format!("status {} {status_pts:+}", c.status.as_str()));
    if c.oss {
        total += 5;
        reasons.push("oss +5".to_string());
    } else {
        total -= 15;
        reasons.push("non-oss reference -15".to_string());
    }
    let cx = c.complexity.score();
    total += cx;
    reasons.push(format!("complexity {} {cx:+}", c.complexity.as_str()));
    if c.needs_account {
        total -= 10;
        reasons.push("needs account -10".to_string());
    }
    if c.needs_network {
        total -= 5;
        reasons.push("needs network -5".to_string());
    }
    for tag in c.risk_tags {
        let p = tag.penalty();
        total -= p;
        reasons.push(format!("risk {} -{p}", tag.as_str()));
    }
    Score {
        candidate_id: c.id,
        total,
        reasons,
    }
}

/// Scored ranking of the given rows: score desc, then name asc for
/// determinism.
pub fn ranked<'a>(rows: &[&'a Candidate]) -> Vec<(&'a Candidate, Score)> {
    let mut scored: Vec<(&Candidate, Score)> =
        rows.iter().map(|c| (*c, score_candidate(c))).collect();
    scored.sort_by(|a, b| {
        b.1.total
            .cmp(&a.1.total)
            .then_with(|| a.0.name.cmp(b.0.name))
    });
    scored
}

/// The OSS try order: OSS rows only, blocked excluded.
pub fn ranked_try_order() -> Vec<(&'static Candidate, Score)> {
    let rows: Vec<&Candidate> = CANDIDATES
        .iter()
        .filter(|c| c.oss && c.status != Blocked)
        .collect();
    ranked(&rows)
}

/// Every row ranked, references and blocked included (for reporting).
pub fn ranked_all() -> Vec<(&'static Candidate, Score)> {
    ranked(&CANDIDATES.iter().collect::<Vec<_>>())
}

// ---------------------------------------------------------------- summary / JSON

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MatrixSummary {
    pub total: usize,
    pub oss: usize,
    pub non_oss_reference: usize,
    pub verified_here: usize,
    pub partial: usize,
    pub reported_upstream: usize,
    pub try_first: usize,
    pub unknown: usize,
    pub blocked: usize,
}

pub fn summary() -> MatrixSummary {
    let count = |f: &dyn Fn(&Candidate) -> bool| CANDIDATES.iter().filter(|c| f(c)).count();
    MatrixSummary {
        total: CANDIDATES.len(),
        oss: count(&|c| c.oss),
        non_oss_reference: count(&|c| !c.oss),
        verified_here: count(&|c| c.status == VerifiedHere),
        partial: count(&|c| c.status == Partial),
        reported_upstream: count(&|c| c.status == ReportedUpstream),
        try_first: count(&|c| c.status == TryFirst),
        unknown: count(&|c| c.status == Unknown),
        blocked: count(&|c| c.status == Blocked),
    }
}

impl MatrixSummary {
    pub fn to_json(&self) -> String {
        format!(
            "{{\"total\":{},\"oss\":{},\"non_oss_reference\":{},\"verified_here\":{},\"partial\":{},\"reported_upstream\":{},\"try_first\":{},\"unknown\":{},\"blocked\":{}}}",
            self.total, self.oss, self.non_oss_reference, self.verified_here, self.partial,
            self.reported_upstream,
            self.try_first, self.unknown, self.blocked
        )
    }
}

/// Whole matrix as one JSON object: summary, arch caution, upstream
/// URLs, candidates (declared order), and the OSS try-order ids.
pub fn matrix_json() -> String {
    let rows: Vec<String> = CANDIDATES.iter().map(Candidate::to_json).collect();
    let order: Vec<String> = ranked_try_order()
        .iter()
        .map(|(c, s)| format!("{{\"id\":{},\"score\":{}}}", json_str(c.id), s.total))
        .collect();
    format!(
        "{{\"schema\":1,\"summary\":{},\"arch_caution\":{},\"upstream\":{{\"repo\":{},\"docs\":{},\"appdb\":{},\"appdb_repo\":{},\"issues\":{},\"blog_dec_2026\":{}}},\"candidates\":[{}],\"try_order\":[{}]}}",
        summary().to_json(),
        json_str(ARCH_CAUTION),
        json_str(DARLING_REPO_URL),
        json_str(DARLING_DOCS_URL),
        json_str(DARLING_APPDB_URL),
        json_str(DARLING_APPDB_REPO_URL),
        json_str(DARLING_ISSUES_URL),
        json_str(DARLING_BLOG_DEC_2026_URL),
        rows.join(","),
        order.join(","),
    )
}

// ---------------------------------------------------------------- sandbox checks

/// Checks that can be done without a display, a download, or a
/// launch — i.e. in this sandbox, on a bundle the user already has.
/// Anything past this list needs a real host + display and must be
/// recorded as a [`ResultRecord`], not assumed.
pub fn sandbox_checks(c: &Candidate) -> Vec<String> {
    let mut checks = vec![
        format!(
            "confirm the exact {} release ships an x86_64 or universal build ({ARCH_CAUTION})",
            c.name
        ),
        "inspect the .app: Contents/Info.plist CFBundleExecutable resolves inside Contents/MacOS/".to_string(),
        "inspect the inner Mach-O slice(s) with this engine; arm64-only stops as wrong-arch".to_string(),
        "list linked frameworks/dylibs from the Mach-O load commands and diff against the risk tags".to_string(),
        "note the minimum macOS version (LC_BUILD_VERSION / LSMinimumSystemVersion) for the record".to_string(),
        "check AppDB + Darling issues for this app/version before trying, and record what was found".to_string(),
    ];
    for tag in c.risk_tags {
        let extra = match tag {
            R::Metal => Some("Metal: confirm whether an OpenGL/Vulkan fallback path exists in this release"),
            R::TccPermissions | R::Accessibility | R::ScreenCapture => {
                Some("TCC/accessibility/screen-capture: expect a hard block; judge the window separately from the gated feature")
            }
            R::KernelDriver => Some("driver-class app: do not try; a window would not prove the feature"),
            R::ElectronCef | R::WebKit => {
                Some("embedded web engine: note helper-process count; multi-process IPC is the likely gap")
            }
            R::Keychain | R::NetworkAccount => {
                Some("account/keychain: probe with no real credentials; login screen is the gate")
            }
            R::SparkleUpdater => Some("Sparkle updater: disable auto-update checks in the probe if the app allows it"),
            R::SeparateArchDownloads => {
                Some("separate per-arch downloads exist for some releases: pick the Intel/universal one explicitly")
            }
            _ => None,
        };
        if let Some(s) = extra {
            checks.push(s.to_string());
        }
    }
    checks.push(format!("first observable on a real try: {}", c.first_check));
    checks.push("record the outcome as a result record (app/version/darling/outcome/diag/symbol), even on failure".to_string());
    checks
}

// ---------------------------------------------------------------- result records

/// What actually happened on a try. `WindowOpens` and `Usable` are
/// different claims; do not upgrade one into the other.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Outcome {
    NotTried,
    Launches,
    WindowOpens,
    Usable,
    Partial,
    FailsToLaunch,
    Crashes,
    BlockedWrongArch,
    BlockedMissingFramework,
}

impl Outcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Outcome::NotTried => "not-tried",
            Outcome::Launches => "launches",
            Outcome::WindowOpens => "window-opens",
            Outcome::Usable => "usable",
            Outcome::Partial => "partial",
            Outcome::FailsToLaunch => "fails-to-launch",
            Outcome::Crashes => "crashes",
            Outcome::BlockedWrongArch => "blocked-wrong-arch",
            Outcome::BlockedMissingFramework => "blocked-missing-framework",
        }
    }
    pub fn parse(s: &str) -> Option<Outcome> {
        match s.trim().to_ascii_lowercase().replace('_', "-").as_str() {
            "not-tried" => Some(Outcome::NotTried),
            "launches" => Some(Outcome::Launches),
            "window-opens" => Some(Outcome::WindowOpens),
            "usable" => Some(Outcome::Usable),
            "partial" => Some(Outcome::Partial),
            "fails-to-launch" | "fail-to-launch" | "failed-to-launch" => {
                Some(Outcome::FailsToLaunch)
            }
            "crashes" | "crash" => Some(Outcome::Crashes),
            "blocked-wrong-arch" | "wrong-arch" => Some(Outcome::BlockedWrongArch),
            "blocked-missing-framework" | "missing-framework" => {
                Some(Outcome::BlockedMissingFramework)
            }
            _ => None,
        }
    }
    /// Whether an upstream issue draft makes sense for this outcome.
    pub fn is_failure(self) -> bool {
        matches!(
            self,
            Outcome::Partial
                | Outcome::FailsToLaunch
                | Outcome::Crashes
                | Outcome::BlockedMissingFramework
        )
    }
}

/// Diagnostic kind, mirroring `diag.rs`'s `DiagKind::as_str` values
/// plus `other`, so records join up with captured stderr later.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DiagKind {
    LibraryNotLoaded,
    SymbolNotFound,
    MissingFramework,
    AppKitUnavailable,
    SwiftOverlayMissing,
    TrapAbort,
    MetalUnavailable,
    WebKitUnavailable,
    Segfault,
    Other,
}

impl DiagKind {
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
            DiagKind::Other => "other",
        }
    }
    pub fn parse(s: &str) -> Option<DiagKind> {
        match s.trim().to_ascii_lowercase().replace('_', "-").as_str() {
            "library-not-loaded" => Some(DiagKind::LibraryNotLoaded),
            "symbol-not-found" => Some(DiagKind::SymbolNotFound),
            "missing-framework" => Some(DiagKind::MissingFramework),
            "appkit-unavailable" => Some(DiagKind::AppKitUnavailable),
            "swift-overlay-missing" => Some(DiagKind::SwiftOverlayMissing),
            "trap-abort" => Some(DiagKind::TrapAbort),
            "metal-unavailable" => Some(DiagKind::MetalUnavailable),
            "webkit-unavailable" => Some(DiagKind::WebKitUnavailable),
            "segfault" => Some(DiagKind::Segfault),
            "other" => Some(DiagKind::Other),
            _ => None,
        }
    }
}

/// One recorded try. `app` + `outcome` are required; everything else
/// is optional but an upstream draft is only as good as these fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResultRecord {
    pub app: String,
    pub app_version: Option<String>,
    pub darling_version: Option<String>,
    pub outcome: Outcome,
    pub diag_kind: Option<DiagKind>,
    pub symbol: Option<String>,
    pub framework: Option<String>,
    pub host: Option<String>,
    /// Verbatim error excerpt, exactly as printed (redact only at
    /// draft/render-for-upstream time, never in the record itself).
    pub error_verbatim: Option<String>,
    pub notes: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecordError {
    MissingApp,
    MissingOutcome,
    UnknownKey { line: usize, key: String },
    DuplicateKey { line: usize, key: String },
    BadLine { line: usize, text: String },
    BadOutcome { line: usize, value: String },
    BadDiagKind { line: usize, value: String },
    TooLong { key: &'static str, max: usize },
    ControlChar { key: &'static str },
}

impl std::fmt::Display for RecordError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RecordError::MissingApp => write!(f, "result record has no app"),
            RecordError::MissingOutcome => write!(f, "result record has no outcome"),
            RecordError::UnknownKey { line, key } => {
                write!(f, "line {line}: unknown key {key:?}")
            }
            RecordError::DuplicateKey { line, key } => {
                write!(f, "line {line}: duplicate key {key:?}")
            }
            RecordError::BadLine { line, text } => {
                write!(f, "line {line}: expected key=value, got {text:?}")
            }
            RecordError::BadOutcome { line, value } => {
                write!(f, "line {line}: unknown outcome {value:?}")
            }
            RecordError::BadDiagKind { line, value } => {
                write!(f, "line {line}: unknown diag kind {value:?}")
            }
            RecordError::TooLong { key, max } => write!(f, "{key} exceeds {max} chars"),
            RecordError::ControlChar { key } => write!(f, "{key} contains control characters"),
        }
    }
}
impl std::error::Error for RecordError {}

const MAX_APP_CHARS: usize = 128;
const MAX_VERSION_CHARS: usize = 64;
const MAX_SYMBOL_CHARS: usize = 512;
const MAX_FIELD_CHARS: usize = 256;
const MAX_ERROR_CHARS: usize = 8192;
const MAX_NOTES_CHARS: usize = 2048;

fn check_field(key: &'static str, value: &str, max: usize) -> Result<String, RecordError> {
    if value.chars().count() > max {
        return Err(RecordError::TooLong { key, max });
    }
    if value
        .chars()
        .any(|c| c.is_control() && !matches!(c, '\n' | '\t'))
    {
        return Err(RecordError::ControlChar { key });
    }
    Ok(value.to_string())
}

fn unescape_value(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('t') => out.push('\t'),
                Some('\\') => out.push('\\'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn escape_value(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('\n', "\\n")
        .replace('\t', "\\t")
}

/// Parse one record from `key=value` (or `key: value`) lines.
/// `#` comments and blank lines are ignored. Keys: `app`,
/// `app_version`/`version`, `darling_version`/`darling`, `outcome`,
/// `diag_kind`/`diag`, `symbol`, `framework`, `host`,
/// `error_verbatim`/`error`, `notes`. Values may use `\n`/`\t`/`\\`
/// escapes (how [`render_record`] writes multi-line errors).
pub fn parse_record(text: &str) -> Result<ResultRecord, RecordError> {
    let mut app: Option<String> = None;
    let mut app_version = None;
    let mut darling_version = None;
    let mut outcome: Option<Outcome> = None;
    let mut diag_kind = None;
    let mut symbol = None;
    let mut framework = None;
    let mut host = None;
    let mut error_verbatim = None;
    let mut notes = None;
    let mut seen: Vec<&'static str> = Vec::new();

    for (idx, raw) in text.lines().enumerate() {
        let line = idx + 1;
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let (key_raw, value_raw) = match trimmed.split_once('=') {
            Some((k, v)) => (k, v),
            None => match trimmed.split_once(':') {
                Some((k, v)) => (k, v),
                None => {
                    return Err(RecordError::BadLine {
                        line,
                        text: trimmed.to_string(),
                    })
                }
            },
        };
        let key = key_raw.trim().to_ascii_lowercase().replace('-', "_");
        let value = unescape_value(value_raw.trim());
        let canonical: &'static str = match key.as_str() {
            "app" => "app",
            "app_version" | "version" => "app_version",
            "darling_version" | "darling" => "darling_version",
            "outcome" => "outcome",
            "diag_kind" | "diag" => "diag_kind",
            "symbol" => "symbol",
            "framework" => "framework",
            "host" => "host",
            "error_verbatim" | "error" => "error_verbatim",
            "notes" | "note" => "notes",
            _ => return Err(RecordError::UnknownKey { line, key }),
        };
        if seen.contains(&canonical) {
            return Err(RecordError::DuplicateKey {
                line,
                key: canonical.to_string(),
            });
        }
        seen.push(canonical);
        // Empty value = explicitly unknown, stored as None (except
        // app/outcome, which then fail as missing below).
        let opt = |key: &'static str, max: usize| -> Result<Option<String>, RecordError> {
            if value.is_empty() {
                Ok(None)
            } else {
                check_field(key, &value, max).map(Some)
            }
        };
        match canonical {
            "app" => app = opt("app", MAX_APP_CHARS)?,
            "app_version" => app_version = opt("app_version", MAX_VERSION_CHARS)?,
            "darling_version" => darling_version = opt("darling_version", MAX_VERSION_CHARS)?,
            "outcome" => {
                outcome = Some(Outcome::parse(&value).ok_or(RecordError::BadOutcome {
                    line,
                    value: value.clone(),
                })?)
            }
            "diag_kind" => {
                diag_kind = if value.is_empty() || value.eq_ignore_ascii_case("none") {
                    None
                } else {
                    Some(DiagKind::parse(&value).ok_or(RecordError::BadDiagKind {
                        line,
                        value: value.clone(),
                    })?)
                }
            }
            "symbol" => symbol = opt("symbol", MAX_SYMBOL_CHARS)?,
            "framework" => framework = opt("framework", MAX_FIELD_CHARS)?,
            "host" => host = opt("host", MAX_FIELD_CHARS)?,
            "error_verbatim" => error_verbatim = opt("error_verbatim", MAX_ERROR_CHARS)?,
            "notes" => notes = opt("notes", MAX_NOTES_CHARS)?,
            _ => unreachable!(),
        }
    }
    Ok(ResultRecord {
        app: app.ok_or(RecordError::MissingApp)?,
        app_version,
        darling_version,
        outcome: outcome.ok_or(RecordError::MissingOutcome)?,
        diag_kind,
        symbol,
        framework,
        host,
        error_verbatim,
        notes,
    })
}

/// Parse several records separated by a line containing only `---`.
pub fn parse_records(text: &str) -> Result<Vec<ResultRecord>, RecordError> {
    let mut out = Vec::new();
    let mut block = String::new();
    for line in text.lines() {
        if line.trim() == "---" {
            if !block.trim().is_empty() {
                out.push(parse_record(&block)?);
                block.clear();
            }
        } else {
            block.push_str(line);
            block.push('\n');
        }
    }
    if !block.trim().is_empty() {
        out.push(parse_record(&block)?);
    }
    Ok(out)
}

/// Canonical `key=value` rendering; `parse_record(render_record(r))`
/// round-trips. Absent optional fields are omitted, never invented.
pub fn render_record(r: &ResultRecord) -> String {
    fn push(out: &mut String, key: &str, v: &Option<String>) {
        if let Some(v) = v {
            out.push_str(&format!("{key}={}\n", escape_value(v)));
        }
    }
    let mut out = format!("app={}\n", escape_value(&r.app));
    push(&mut out, "app_version", &r.app_version);
    push(&mut out, "darling_version", &r.darling_version);
    out.push_str(&format!("outcome={}\n", r.outcome.as_str()));
    if let Some(d) = r.diag_kind {
        out.push_str(&format!("diag_kind={}\n", d.as_str()));
    }
    push(&mut out, "symbol", &r.symbol);
    push(&mut out, "framework", &r.framework);
    push(&mut out, "host", &r.host);
    push(&mut out, "error_verbatim", &r.error_verbatim);
    push(&mut out, "notes", &r.notes);
    out
}

impl ResultRecord {
    pub fn to_json(&self) -> String {
        format!(
            "{{\"app\":{},\"app_version\":{},\"darling_version\":{},\"outcome\":{},\"diag_kind\":{},\"symbol\":{},\"framework\":{},\"host\":{},\"error_verbatim\":{},\"notes\":{}}}",
            json_str(&self.app),
            opt_json(&self.app_version),
            opt_json(&self.darling_version),
            json_str(self.outcome.as_str()),
            self.diag_kind.map(|d| json_str(d.as_str())).unwrap_or_else(|| "null".into()),
            opt_json(&self.symbol),
            opt_json(&self.framework),
            opt_json(&self.host),
            opt_json(&self.error_verbatim),
            opt_json(&self.notes),
        )
    }
}

pub fn records_to_json(records: &[ResultRecord]) -> String {
    let items: Vec<String> = records.iter().map(ResultRecord::to_json).collect();
    format!("[{}]", items.join(","))
}

// ---------------------------------------------------------------- redaction + draft

/// Scrub the obvious personal/secret bits from an error excerpt
/// before it goes into an upstream draft: home-directory usernames
/// (`/home/<user>/`, `/Users/<user>/`) and `key=value` / bearer
/// secrets. This is a safety net, not a guarantee — the draft says
/// to re-read before filing.
pub fn redact_sensitive(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for token in text.split_inclusive(|c: char| c.is_whitespace()) {
        let (word, ws) = match token.strip_suffix(|c: char| c.is_whitespace()) {
            Some(w) if !w.is_empty() => (w, &token[w.len()..]),
            _ => (token, ""),
        };
        out.push_str(&redact_word(word));
        out.push_str(ws);
    }
    out
}

fn redact_word(word: &str) -> String {
    let lower = word.to_ascii_lowercase();
    for key in [
        "token=",
        "password=",
        "passwd=",
        "secret=",
        "api_key=",
        "apikey=",
    ] {
        if let Some(pos) = lower.find(key) {
            return format!("{}<redacted>", &word[..pos + key.len()]);
        }
    }
    let mut result = word.to_string();
    for prefix in ["/home/", "/Users/"] {
        let mut search_from = 0;
        while let Some(rel) = result[search_from..].find(prefix) {
            let start = search_from + rel + prefix.len();
            let rest = &result[start..];
            let seg_len = rest.find(['/', ':', '"', '\'']).unwrap_or(rest.len());
            if seg_len > 0 {
                result.replace_range(start..start + seg_len, "<redacted>");
            }
            search_from = start + "<redacted>".len();
        }
    }
    result
}

/// Draft an upstream Darling issue from a result record. Text only:
/// nothing is filed, posted, or fetched. Missing facts stay as
/// explicit `<placeholder>`s — the generator never invents a
/// version, symbol, or error message.
pub fn draft_upstream_issue(record: &ResultRecord, candidate: Option<&Candidate>) -> String {
    let app_version = record.app_version.as_deref().unwrap_or("<app version>");
    let darling_version = record
        .darling_version
        .as_deref()
        .unwrap_or("<darling --version output>");
    let diag = record
        .diag_kind
        .map(|d| d.as_str())
        .unwrap_or("<diag kind>");
    let symbol = record
        .symbol
        .as_deref()
        .unwrap_or("<missing symbol, if any>");
    let framework = record
        .framework
        .as_deref()
        .unwrap_or("<framework, if known>");
    let host = record
        .host
        .as_deref()
        .unwrap_or("<host distro/arch/display>");
    let error_block = match &record.error_verbatim {
        Some(e) => redact_sensitive(e),
        None => "<paste the verbatim dyld/app error here, exactly as printed; \
                 paraphrased errors are useless upstream>"
            .to_string(),
    };
    let candidate_line = match candidate {
        Some(c) => format!(
            "- Matrix row: `{}` (status {}, evidence {}, risk tags: {})\n",
            c.id,
            c.status.as_str(),
            c.evidence.as_str(),
            c.risk_tags
                .iter()
                .map(|t| t.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ),
        None => String::new(),
    };
    let outcome_note = if record.outcome.is_failure() {
        ""
    } else {
        "\n> Note: this outcome is not a failure. Consider an AppDB report \
         instead of an issue, and do not file this draft as-is.\n"
    };
    format!(
        "# [{app}] {outcome} (diag: {diag})\n\
         \n\
         > DRAFT ONLY — generated locally, not filed. Review, redact, search for \
         duplicates, then file manually at {issues} and/or report at {appdb}. \
         Nothing has been submitted.\n\
         {outcome_note}\
         \n\
         ## Versions\n\
         \n\
         - App: {app} {app_version}\n\
         - Darling: {darling_version}\n\
         - Host: {host}\n\
         - Outcome: {outcome}\n\
         - Diag kind: {diag}\n\
         - Symbol: `{symbol}`\n\
         - Framework: {framework}\n\
         {candidate_line}\
         \n\
         ## Verbatim error\n\
         \n\
         ```text\n\
         {error_block}\n\
         ```\n\
         \n\
         ## Steps to reproduce\n\
         \n\
         1. Verify the exact {app} {app_version} build has an x86_64/universal \
         Mach-O slice ({arch_caution}).\n\
         2. Launch it under Darling {darling_version} on {host} with a clean prefix.\n\
         3. Observe: {outcome}.\n\
         \n\
         ## Expected / actual\n\
         \n\
         - Expected: the app launches and its main window opens.\n\
         - Actual: {outcome} (diag: {diag}, symbol: `{symbol}`).\n\
         \n\
         ## Before filing (checklist)\n\
         \n\
         - [ ] Searched existing issues ({issues}) and the AppDB ({appdb}) for this app/symbol.\n\
         - [ ] Retested on the newest Darling available; noted whether it changed.\n\
         - [ ] Smallest app version that reproduces it noted (older SDK builds may differ).\n\
         - [ ] Redaction re-read: home paths/usernames, tokens, passwords, and \
         private file names removed from the error excerpt above (automatic \
         redaction is a safety net, not a guarantee).\n\
         - [ ] Verbatim error pasted exactly; no paraphrase, no invented symbol.\n",
        app = record.app,
        outcome = record.outcome.as_str(),
        diag = diag,
        issues = DARLING_ISSUES_URL,
        appdb = DARLING_APPDB_URL,
        arch_caution = ARCH_CAUTION,
    )
}

// ---------------------------------------------------------------- json helpers

fn opt_json(v: &Option<String>) -> String {
    match v {
        Some(s) => json_str(s),
        None => "null".to_string(),
    }
}

/// Minimal JSON string escaping (std-only, no serde; mirrors lib.rs).
pub fn json_str(s: &str) -> String {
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
    fn matrix_is_consistent() {
        assert_eq!(validate_matrix(), Vec::<String>::new());
        let s = summary();
        assert_eq!(s.total, s.oss + s.non_oss_reference);
        assert_eq!(
            s.total,
            s.verified_here + s.partial + s.reported_upstream + s.try_first + s.unknown + s.blocked
        );
    }

    #[test]
    fn reported_rows_are_only_the_dec_2026_set() {
        let mut ids: Vec<&str> = candidates_by_status(ReportedUpstream)
            .iter()
            .map(|c| c.id)
            .collect();
        ids.sort_unstable();
        assert_eq!(ids, ["age-of-empires-ii", "cuphead", "steam"]);
        assert_eq!(find_candidate("xcode").unwrap().status, Blocked);
    }

    #[test]
    fn try_order_is_oss_unblocked_and_deterministic() {
        let order = ranked_try_order();
        assert!(order.iter().all(|(c, _)| c.oss && c.status != Blocked));
        assert_eq!(order.len(), summary().oss - 3); // minus 3 blocked OSS rows
        let again = ranked_try_order();
        assert_eq!(
            order
                .iter()
                .map(|(c, s)| (c.id, s.total))
                .collect::<Vec<_>>(),
            again
                .iter()
                .map(|(c, s)| (c.id, s.total))
                .collect::<Vec<_>>()
        );
    }
}
