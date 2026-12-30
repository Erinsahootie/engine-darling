//! Host-library mismatch detection + bundled-libs layout plan for
//! running Darling (GUI) on Debian.
//!
//! Why this exists: a Darling build is linked against the sonames of
//! the machine that built it (FFmpeg's `libavcodec.so.NN`,
//! `libjpeg.so.NN`, ICU, OpenSSL, …). Debian Trixie ships its own
//! majors for those libraries. When the majors differ, the dynamic
//! loader either fails to start Darling at all ("cannot open shared
//! object file") or — worse, via `dlopen("libjpeg.so")`-style
//! unversioned lookups and transitive deps — mixes two ABI generations
//! of one family (e.g. `libavcodec` from one FFmpeg, `libavutil` from
//! another) and crashes inside the GUI stack.
//!
//! The fix this module plans (it never applies anything itself):
//! ship the exact libraries Darling was built against in a bundled
//! directory and put that directory *first* on `LD_LIBRARY_PATH` for
//! the Darling child process only.
//!
//! Hard rules:
//! - Std-only, no dependencies (crate policy).
//! - **Never mutates the process environment.** No `set_var`, ever.
//!   [`plan_ld_library_path`] is a pure function of its arguments and
//!   returns a plan the caller may put into a child's env list
//!   ([`LdLibraryPathPlan::apply_to_env`] edits a `Vec`, not the
//!   process env). The existing `LD_LIBRARY_PATH` value, if the caller
//!   wants it preserved after the bundled dir, is passed in explicitly
//!   — this module does not read it behind the caller's back.
//! - **No hardcoded "expected" versions.** Which soname majors Darling
//!   needs depends on the Darling build, so the caller supplies them
//!   (from `DT_NEEDED` / `ldd` of the Darling binaries — see
//!   [`parse_soname_tokens`]). The built-in [`WATCHED_LIBS`] list only
//!   names libraries whose ABI breaks often enough to be worth
//!   reporting even with no expectation supplied.
//! - Detection is filename/soname based: it parses the names found in
//!   given directories. It does not parse ELF, run `ldd`, or execute
//!   anything, so it is safe to run in a dry-run plan.
//!
//! Integration sketch (for whoever wires this into `lib.rs` /
//! `LaunchPlan`; this file is deliberately not wired yet):
//! ```ignore
//! pub mod host_libs;
//! // in plan building, after probe_darling():
//! let layout = host_libs::plan_bundled_layout(bundle_root);
//! let report = host_libs::inspect(
//!     &host_libs::default_host_lib_dirs(),
//!     layout.chosen.as_deref(),
//!     &expected_sonames,               // DT_NEEDED of darling binaries
//!     existing_ld_library_path,        // Option<&str>, caller's choice
//! );
//! report.ld_plan.apply_to_env(&mut plan.env);
//! plan.warnings.extend(report.summary_lines());
//! // JSON: embed report.to_json() under a "host_libs" key.
//! ```

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

// ---------------------------------------------------------------------
// Soname parsing
// ---------------------------------------------------------------------

/// A parsed shared-library filename / soname, e.g.
/// `libavcodec.so.60.31.102` → base `libavcodec`, version `[60, 31, 102]`;
/// `libjpeg.so.62` → base `libjpeg`, version `[62]`;
/// `libjpeg.so` → base `libjpeg`, version `[]` (unversioned dev symlink).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Soname {
    /// The filename exactly as given / found.
    pub raw: String,
    /// Part before `.so`, e.g. `libavcodec`, `libstdc++`, `libgtk-3`.
    pub base: String,
    /// Numeric version components after `.so.`; empty if unversioned.
    pub version: Vec<u32>,
}

impl Soname {
    /// Parse a bare filename (no directory part). Returns `None` for
    /// anything that is not `<base>.so[.N[.N…]]`: static archives,
    /// `.so.bak`, non-numeric version suffixes, hidden files, paths.
    pub fn parse(file_name: &str) -> Option<Soname> {
        if file_name.is_empty()
            || file_name.starts_with('.')
            || file_name.contains('/')
            || file_name.chars().any(|c| c.is_whitespace())
        {
            return None;
        }
        let idx = file_name.find(".so")?;
        let base = &file_name[..idx];
        let rest = &file_name[idx + 3..];
        if base.is_empty()
            || !base
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '+' | '.'))
        {
            return None;
        }
        let version = if rest.is_empty() {
            Vec::new()
        } else {
            let v = rest.strip_prefix('.')?;
            let mut parts = Vec::new();
            for part in v.split('.') {
                if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
                    return None;
                }
                parts.push(part.parse::<u32>().ok()?);
            }
            parts
        };
        Some(Soname {
            raw: file_name.to_string(),
            base: base.to_string(),
            version,
        })
    }

    /// Soname major (first version component) — the ABI generation the
    /// loader actually keys on. `None` for unversioned `libfoo.so`.
    pub fn major(&self) -> Option<u32> {
        self.version.first().copied()
    }

    pub fn is_versioned(&self) -> bool {
        !self.version.is_empty()
    }

    /// Canonical soname form: `libavcodec.so.60`, or `libjpeg.so` when
    /// unversioned. This is the name a `DT_NEEDED` entry carries.
    pub fn canonical(&self) -> String {
        match self.major() {
            Some(m) => format!("{}.so.{}", self.base, m),
            None => format!("{}.so", self.base),
        }
    }

    /// `"60.31.102"`, or `"unversioned"`.
    pub fn version_string(&self) -> String {
        if self.version.is_empty() {
            "unversioned".to_string()
        } else {
            self.version
                .iter()
                .map(|n| n.to_string())
                .collect::<Vec<_>>()
                .join(".")
        }
    }
}

/// A library the Darling build needs, as supplied by the caller
/// (typically its `DT_NEEDED` sonames). `major: None` means "any
/// versioned copy" — weaker, and reported as such.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpectedLib {
    pub base: String,
    pub major: Option<u32>,
    pub version: Vec<u32>,
    /// As supplied, e.g. `libavcodec.so.59`.
    pub raw: String,
}

impl ExpectedLib {
    /// Parse `libavcodec.so.59` (a leading directory part is stripped,
    /// so an `ldd` path works too).
    pub fn parse(s: &str) -> Option<ExpectedLib> {
        let name = s.rsplit('/').next().unwrap_or(s);
        let soname = Soname::parse(name)?;
        Some(ExpectedLib {
            major: soname.major(),
            version: soname.version,
            base: soname.base,
            raw: name.to_string(),
        })
    }

    pub fn from_base_major(base: &str, major: u32) -> ExpectedLib {
        ExpectedLib {
            base: base.to_string(),
            major: Some(major),
            version: vec![major],
            raw: format!("{base}.so.{major}"),
        }
    }

    /// True if a found library satisfies this expectation: same base
    /// and (no major demanded, or the exact major — the loader looks
    /// up the exact soname, so a different major never satisfies).
    pub fn satisfied_by(&self, found: &Soname) -> bool {
        found.base == self.base
            && match self.major {
                Some(m) => found.major() == Some(m),
                None => found.is_versioned(),
            }
    }
}

/// Extract expected sonames from `ldd` or `readelf -d` output text.
/// Keeps `lib*.so.N` tokens, drops `linux-vdso` / `ld-linux`, and
/// dedupes by (base, major) keeping the first spelling seen — in `ldd`
/// output that is the bare soname, before the resolved path whose
/// filename carries the full version.
pub fn parse_soname_tokens(text: &str) -> Vec<ExpectedLib> {
    let mut out: Vec<ExpectedLib> = Vec::new();
    for token in text.split_whitespace() {
        let token =
            token.trim_matches(|c| matches!(c, ',' | ';' | '(' | ')' | '[' | ']' | '<' | '>'));
        let Some(exp) = ExpectedLib::parse(token) else {
            continue;
        };
        if !exp.base.starts_with("lib")
            || exp.base == "linux-vdso"
            || exp.base.starts_with("ld-linux")
            || exp.major.is_none()
        {
            continue;
        }
        if !out
            .iter()
            .any(|e| e.base == exp.base && e.major == exp.major)
        {
            out.push(exp);
        }
    }
    out
}

// ---------------------------------------------------------------------
// Watchlist: libraries whose ABI generations break Darling-class GUI /
// media stacks often enough to report even without an expectation.
// Names only — never expected versions (see module docs).
// ---------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WatchedLib {
    pub base: &'static str,
    pub family: &'static str,
    pub reason: &'static str,
}

pub const WATCHED_LIBS: &[WatchedLib] = &[
    // FFmpeg: soname majors bump most releases; family must move together.
    WatchedLib {
        base: "libavcodec",
        family: "ffmpeg",
        reason: "FFmpeg codec ABI; major bumps most releases",
    },
    WatchedLib {
        base: "libavformat",
        family: "ffmpeg",
        reason: "FFmpeg format ABI; must match libavcodec generation",
    },
    WatchedLib {
        base: "libavutil",
        family: "ffmpeg",
        reason: "FFmpeg util ABI; mixing generations crashes in codec init",
    },
    WatchedLib {
        base: "libavfilter",
        family: "ffmpeg",
        reason: "FFmpeg filter ABI; must match libavcodec generation",
    },
    WatchedLib {
        base: "libavdevice",
        family: "ffmpeg",
        reason: "FFmpeg device ABI; must match libavcodec generation",
    },
    WatchedLib {
        base: "libswscale",
        family: "ffmpeg",
        reason: "FFmpeg scaling ABI; must match libavutil generation",
    },
    WatchedLib {
        base: "libswresample",
        family: "ffmpeg",
        reason: "FFmpeg resample ABI; must match libavutil generation",
    },
    WatchedLib {
        base: "libpostproc",
        family: "ffmpeg",
        reason: "FFmpeg postproc ABI; must match libavutil generation",
    },
    // Image codecs: libjpeg has three live soname generations (62/8/80).
    WatchedLib {
        base: "libjpeg",
        family: "image",
        reason: "libjpeg-turbo soname generations 62/8/80 are mutually incompatible",
    },
    WatchedLib {
        base: "libturbojpeg",
        family: "image",
        reason: "TurboJPEG ABI tracks libjpeg-turbo generation",
    },
    WatchedLib {
        base: "libpng16",
        family: "image",
        reason: "libpng soname encodes the 1.6 series in the base name",
    },
    WatchedLib {
        base: "libtiff",
        family: "image",
        reason: "libtiff major bumps break symbol versioning",
    },
    WatchedLib {
        base: "libwebp",
        family: "image",
        reason: "libwebp decoder ABI bumps with feature releases",
    },
    WatchedLib {
        base: "libfreetype",
        family: "font",
        reason: "FreeType ABI/soname drifts between distro builds",
    },
    WatchedLib {
        base: "libfontconfig",
        family: "font",
        reason: "fontconfig cache/ABI mismatch breaks GUI text rendering",
    },
    // Codecs FFmpeg links against.
    WatchedLib {
        base: "libx264",
        family: "codec",
        reason: "x264 soname is its build number; almost never matches across distros",
    },
    WatchedLib {
        base: "libx265",
        family: "codec",
        reason: "x265 soname bumps frequently",
    },
    WatchedLib {
        base: "libvpx",
        family: "codec",
        reason: "libvpx major bumps break encoder ABI",
    },
    WatchedLib {
        base: "libopus",
        family: "codec",
        reason: "Opus ABI is stable but soname presence varies",
    },
    WatchedLib {
        base: "libvorbis",
        family: "codec",
        reason: "Vorbis ABI generation varies by distro",
    },
    WatchedLib {
        base: "libtheora",
        family: "codec",
        reason: "Theora ABI generation varies by distro",
    },
    // Platform libs with notorious generation gaps.
    WatchedLib {
        base: "libssl",
        family: "crypto",
        reason: "OpenSSL 1.1 vs 3 sonames are incompatible",
    },
    WatchedLib {
        base: "libcrypto",
        family: "crypto",
        reason: "OpenSSL 1.1 vs 3 sonames are incompatible",
    },
    WatchedLib {
        base: "libicuuc",
        family: "icu",
        reason: "ICU soname major is the release number; data must match",
    },
    WatchedLib {
        base: "libicui18n",
        family: "icu",
        reason: "ICU soname major is the release number; data must match",
    },
    WatchedLib {
        base: "libicudata",
        family: "icu",
        reason: "ICU data soname must match libicuuc generation",
    },
    WatchedLib {
        base: "libxml2",
        family: "xml",
        reason: "libxml2 soname/ABI drift breaks parsers linked to another build",
    },
    WatchedLib {
        base: "libsqlite3",
        family: "db",
        reason: "SQLite build options differ even at the same soname",
    },
    WatchedLib {
        base: "libstdc++",
        family: "runtime",
        reason: "GLIBCXX symbol versions gate newer C++ builds",
    },
];

pub fn watched(base: &str) -> Option<&'static WatchedLib> {
    WATCHED_LIBS.iter().find(|w| w.base == base)
}

pub fn is_watched(base: &str) -> bool {
    watched(base).is_some()
}

// ---------------------------------------------------------------------
// Scanning directories
// ---------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LibSource {
    Host,
    Bundled,
}

impl LibSource {
    pub fn as_str(&self) -> &'static str {
        match self {
            LibSource::Host => "host",
            LibSource::Bundled => "bundled",
        }
    }
}

/// One shared library found in a scanned directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LibEntry {
    pub soname: Soname,
    pub path: PathBuf,
    pub source: LibSource,
}

/// Result of scanning one or more directories. Absence/unreadability
/// is a warning, never an error — a missing host dir is exactly the
/// kind of fact the report exists to surface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanOutcome {
    pub entries: Vec<LibEntry>,
    pub warnings: Vec<String>,
    /// Directory entries looked at, before soname filtering.
    pub scanned: usize,
}

/// Scan one directory (non-recursive — Debian multiarch lib dirs are
/// flat) for `*.so[.N…]` files, following symlinks. A soname-named
/// broken symlink is a warning: the loader would trip over it too.
pub fn scan_dir(dir: &Path, source: LibSource) -> ScanOutcome {
    let mut out = ScanOutcome {
        entries: Vec::new(),
        warnings: Vec::new(),
        scanned: 0,
    };
    let read = match std::fs::read_dir(dir) {
        Ok(r) => r,
        Err(e) => {
            out.warnings.push(format!(
                "{} lib dir {}: {e}",
                source.as_str(),
                dir.display()
            ));
            return out;
        }
    };
    for entry in read {
        let Ok(entry) = entry else { continue };
        out.scanned += 1;
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        let Some(soname) = Soname::parse(name) else {
            continue;
        };
        let path = entry.path();
        if path.is_file() {
            out.entries.push(LibEntry {
                soname,
                path,
                source,
            });
        } else if std::fs::symlink_metadata(&path)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false)
        {
            out.warnings.push(format!(
                "broken symlink named like a library: {} (loader would fail on it)",
                path.display()
            ));
        }
        // Directories / other non-files with .so names: ignore quietly.
    }
    out.entries = dedupe_entries(out.entries);
    out
}

/// Scan several directories as one source, deduping across them —
/// on a usrmerged Debian `/lib/x86_64-linux-gnu` and
/// `/usr/lib/x86_64-linux-gnu` are the same files and must not read
/// as two copies / two majors.
pub fn scan_dirs(dirs: &[PathBuf], source: LibSource) -> ScanOutcome {
    let mut out = ScanOutcome {
        entries: Vec::new(),
        warnings: Vec::new(),
        scanned: 0,
    };
    for dir in dirs {
        let one = scan_dir(dir, source);
        out.entries.extend(one.entries);
        out.warnings.extend(one.warnings);
        out.scanned += one.scanned;
    }
    out.entries = dedupe_entries(out.entries);
    out
}

/// Collapse entries that resolve to the same file (soname symlink →
/// real versioned file, usrmerge aliases), keeping the most specific
/// name. Sorts by (base, version, path) for stable reports.
fn dedupe_entries(entries: Vec<LibEntry>) -> Vec<LibEntry> {
    let mut kept: Vec<LibEntry> = Vec::new();
    for entry in entries {
        let canon = std::fs::canonicalize(&entry.path).unwrap_or_else(|_| entry.path.clone());
        if let Some(existing) = kept.iter_mut().find(|k| {
            k.source == entry.source
                && std::fs::canonicalize(&k.path).unwrap_or_else(|_| k.path.clone()) == canon
        }) {
            // Prefer the longer version (libfoo.so.1.2.3 over .so.1).
            if entry.soname.version.len() > existing.soname.version.len() {
                *existing = entry;
            }
        } else {
            kept.push(entry);
        }
    }
    kept.sort_by(|a, b| {
        a.soname
            .base
            .cmp(&b.soname.base)
            .then_with(|| a.soname.version.cmp(&b.soname.version))
            .then_with(|| a.path.cmp(&b.path))
    });
    kept
}

/// Debian (Trixie, amd64) host library directories, most specific
/// first. `/usr/local/lib` last: locally built libs there are a
/// classic source of accidental shadowing, worth seeing in the scan.
pub fn default_host_lib_dirs() -> Vec<PathBuf> {
    [
        "/usr/lib/x86_64-linux-gnu",
        "/lib/x86_64-linux-gnu",
        "/usr/lib",
        "/lib",
        "/usr/local/lib",
    ]
    .iter()
    .map(PathBuf::from)
    .collect()
}

// ---------------------------------------------------------------------
// Assessment
// ---------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Ok,
    Info,
    Warn,
    High,
}

impl Severity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Severity::Ok => "ok",
            Severity::Info => "info",
            Severity::Warn => "warn",
            Severity::High => "high",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FindingKind {
    /// Host (or bundled) provides the exact expected soname major.
    Satisfied,
    /// Host lacks the expected major but the bundled dir provides it;
    /// safe only while the bundled dir leads LD_LIBRARY_PATH.
    BundledCoversMismatch,
    /// Host has the library, but only at other major(s).
    MajorMismatch,
    /// Expected library absent from host and bundled dirs alike.
    Missing,
    /// Only an unversioned `libfoo.so` exists; versioned DT_NEEDED
    /// will not resolve, and dlopen would get an unknown ABI.
    UnversionedOnly,
    /// Several majors coexist. Exact-soname lookup still works, but
    /// transitive deps / dlopen can mix generations of one family.
    MultipleMajors,
    /// A watched library is present but no expectation was supplied,
    /// so compatibility cannot be confirmed either way.
    WatchedPresentNoExpectation,
}

impl FindingKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            FindingKind::Satisfied => "satisfied",
            FindingKind::BundledCoversMismatch => "bundled_covers_mismatch",
            FindingKind::MajorMismatch => "major_mismatch",
            FindingKind::Missing => "missing",
            FindingKind::UnversionedOnly => "unversioned_only",
            FindingKind::MultipleMajors => "multiple_majors",
            FindingKind::WatchedPresentNoExpectation => "watched_present_no_expectation",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub base: String,
    /// Watchlist family (`ffmpeg`, `image`, …) when known.
    pub family: Option<String>,
    pub severity: Severity,
    pub kind: FindingKind,
    /// Expected soname as supplied, when this finding is about one.
    pub expected: Option<String>,
    /// Distinct host versions found, e.g. `["60.31.102"]`.
    pub host_versions: Vec<String>,
    pub bundled_versions: Vec<String>,
    pub message: String,
}

fn versions_of(entries: &[LibEntry], base: &str) -> Vec<String> {
    let set: BTreeSet<String> = entries
        .iter()
        .filter(|e| e.soname.base == base)
        .map(|e| e.soname.version_string())
        .collect();
    set.into_iter().collect()
}

fn majors_of(entries: &[LibEntry], base: &str) -> BTreeSet<u32> {
    entries
        .iter()
        .filter(|e| e.soname.base == base)
        .filter_map(|e| e.soname.major())
        .collect()
}

fn has_unversioned(entries: &[LibEntry], base: &str) -> bool {
    entries
        .iter()
        .any(|e| e.soname.base == base && !e.soname.is_versioned())
}

/// Assess host + bundled entries against expected sonames. Pure:
/// callers may feed it scanned entries or hand-built ones in tests.
///
/// Note on multiple majors: exact-soname `DT_NEEDED` lookup tolerates
/// coexisting majors, so that alone is `Info`, not a failure. The
/// `High` cases are the ones that actually stop Darling starting or
/// mix ABI generations: expected major missing / only other majors /
/// only an unversioned symlink, with no bundled copy to cover it.
pub fn assess(host: &[LibEntry], bundled: &[LibEntry], expected: &[ExpectedLib]) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut seen_expected: Vec<&ExpectedLib> = Vec::new();
    for exp in expected {
        if seen_expected
            .iter()
            .any(|e| e.base == exp.base && e.major == exp.major)
        {
            continue;
        }
        seen_expected.push(exp);
        let family = watched(&exp.base).map(|w| w.family.to_string());
        let host_versions = versions_of(host, &exp.base);
        let bundled_versions = versions_of(bundled, &exp.base);
        let host_ok = host.iter().any(|e| exp.satisfied_by(&e.soname));
        let bundled_ok = bundled.iter().any(|e| exp.satisfied_by(&e.soname));
        let host_majors = majors_of(host, &exp.base);

        let (severity, kind, message) = if bundled_ok && !host_ok {
            (
                Severity::Info,
                FindingKind::BundledCoversMismatch,
                format!(
                    "{}: host provides [{}] but bundled dir provides {}; safe only while the bundled dir leads LD_LIBRARY_PATH",
                    exp.raw,
                    host_versions.join(", "),
                    bundled_versions.join(", ")
                ),
            )
        } else if host_ok || bundled_ok {
            let where_ = if host_ok && bundled_ok {
                "host and bundled dir"
            } else if host_ok {
                "host"
            } else {
                "bundled dir"
            };
            (
                Severity::Ok,
                FindingKind::Satisfied,
                format!("{}: provided by {where_}", exp.raw),
            )
        } else if !host_majors.is_empty() || !majors_of(bundled, &exp.base).is_empty() {
            (
                Severity::High,
                FindingKind::MajorMismatch,
                format!(
                    "{}: only other major(s) present (host [{}], bundled [{}]); loader will not resolve the expected soname and mixing {} generations risks ABI crashes — bundle the exact library",
                    exp.raw,
                    host_versions.join(", "),
                    bundled_versions.join(", "),
                    family.as_deref().unwrap_or("library")
                ),
            )
        } else if has_unversioned(host, &exp.base) || has_unversioned(bundled, &exp.base) {
            (
                Severity::Warn,
                FindingKind::UnversionedOnly,
                format!(
                    "{}: only unversioned {}.so present; a versioned DT_NEEDED will not resolve and dlopen would load an unknown ABI generation",
                    exp.raw, exp.base
                ),
            )
        } else {
            (
                Severity::High,
                FindingKind::Missing,
                format!(
                    "{}: not found in host or bundled dirs; Darling will fail to start unless it is bundled",
                    exp.raw
                ),
            )
        };
        findings.push(Finding {
            base: exp.base.clone(),
            family,
            severity,
            kind,
            expected: Some(exp.raw.clone()),
            host_versions,
            bundled_versions,
            message,
        });

        // Coexisting host majors next to a satisfied expectation:
        // informational, for the transitive/dlopen mixing risk.
        if host_ok && host_majors.len() > 1 {
            findings.push(Finding {
                base: exp.base.clone(),
                family: watched(&exp.base).map(|w| w.family.to_string()),
                severity: Severity::Info,
                kind: FindingKind::MultipleMajors,
                expected: Some(exp.raw.clone()),
                host_versions: versions_of(host, &exp.base),
                bundled_versions: versions_of(bundled, &exp.base),
                message: format!(
                    "{}: host carries multiple majors [{}]; exact-soname lookup is fine, but transitive deps/dlopen can mix generations — bundled dir first avoids it",
                    exp.base,
                    versions_of(host, &exp.base).join(", ")
                ),
            });
        }
    }

    // Watched libraries present with no expectation supplied.
    let mut watched_bases: BTreeSet<&str> = BTreeSet::new();
    for entry in host.iter().chain(bundled.iter()) {
        if is_watched(&entry.soname.base) && !expected.iter().any(|e| e.base == entry.soname.base) {
            watched_bases.insert(
                WATCHED_LIBS
                    .iter()
                    .find(|w| w.base == entry.soname.base)
                    .map(|w| w.base)
                    .unwrap_or(""),
            );
        }
    }
    for base in watched_bases {
        let w = watched(base);
        let host_majors = majors_of(host, base);
        let (severity, kind) = if host_majors.len() > 1 {
            (Severity::Info, FindingKind::MultipleMajors)
        } else {
            (Severity::Info, FindingKind::WatchedPresentNoExpectation)
        };
        findings.push(Finding {
            base: base.to_string(),
            family: w.map(|w| w.family.to_string()),
            severity,
            kind,
            expected: None,
            host_versions: versions_of(host, base),
            bundled_versions: versions_of(bundled, base),
            message: format!(
                "{base}: present (host [{}], bundled [{}]) but no expected soname supplied, so compatibility is unconfirmed{}",
                versions_of(host, base).join(", "),
                versions_of(bundled, base).join(", "),
                w.map(|w| format!(" — {}", w.reason)).unwrap_or_default()
            ),
        });
    }
    findings
}

// ---------------------------------------------------------------------
// Bundled-libs layout plan
// ---------------------------------------------------------------------

/// Where bundled libraries should live under a bundle root, and where
/// they were actually found. Proposed layout (Debian-shaped, so a
/// `.deb`-extracted tree drops in unchanged):
/// `<root>/lib/x86_64-linux-gnu/libavcodec.so.NN …`
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundledLayoutPlan {
    pub root: PathBuf,
    /// Canonical place to ship libs: `<root>/lib/x86_64-linux-gnu`.
    pub proposed_lib_dir: PathBuf,
    /// Directories checked, in preference order.
    pub candidates: Vec<PathBuf>,
    /// First candidate that exists and contains at least one library.
    pub chosen: Option<PathBuf>,
    pub warnings: Vec<String>,
}

pub fn candidate_lib_dirs(root: &Path) -> Vec<PathBuf> {
    let mut dirs = vec![
        root.join("lib/x86_64-linux-gnu"),
        root.join("lib"),
        root.join("usr/lib/x86_64-linux-gnu"),
        root.join("usr/lib"),
        root.join("lib64"),
        root.to_path_buf(),
    ];
    dirs.dedup();
    dirs
}

fn dir_contains_library(dir: &Path) -> bool {
    std::fs::read_dir(dir)
        .map(|read| {
            read.flatten().any(|e| {
                e.file_name()
                    .to_str()
                    .map(|n| Soname::parse(n).is_some())
                    .unwrap_or(false)
                    && e.path().is_file()
            })
        })
        .unwrap_or(false)
}

/// Plan/inspect the bundled-libs layout under `root`. Read-only.
/// A relative root is warned about: relative `LD_LIBRARY_PATH`
/// entries are dropped by [`plan_ld_library_path`] (cwd-relative
/// library loading is a hijack risk), so callers should pass an
/// absolute root, as the launch plan already requires for prefixes.
pub fn plan_bundled_layout(root: &Path) -> BundledLayoutPlan {
    let candidates = candidate_lib_dirs(root);
    let proposed_lib_dir = root.join("lib/x86_64-linux-gnu");
    let mut warnings = Vec::new();
    if !root.is_absolute() {
        warnings.push(format!(
            "bundle root {} is relative; LD_LIBRARY_PATH plan will drop relative entries — pass an absolute root",
            root.display()
        ));
    }
    let mut chosen = None;
    for cand in &candidates {
        if cand.is_dir() {
            if dir_contains_library(cand) {
                chosen = Some(cand.clone());
                break;
            } else if cand != root {
                warnings.push(format!(
                    "bundled lib candidate {} exists but contains no libraries; skipping",
                    cand.display()
                ));
            }
        }
    }
    if chosen.is_none() {
        warnings.push(format!(
            "no bundled libraries found under {}; ship Darling's exact sonames in {}",
            root.display(),
            proposed_lib_dir.display()
        ));
    }
    BundledLayoutPlan {
        root: root.to_path_buf(),
        proposed_lib_dir,
        candidates,
        chosen,
        warnings,
    }
}

// ---------------------------------------------------------------------
// LD_LIBRARY_PATH plan (pure; never mutates process env)
// ---------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LdLibraryPathPlan {
    /// Final ordered entries: bundled dir first, then any preserved
    /// existing entries. All absolute, deduped.
    pub entries: Vec<PathBuf>,
    /// `entries` joined with `:`, or `None` when empty — in which
    /// case the child env should have no `LD_LIBRARY_PATH` at all
    /// rather than inheriting one.
    pub value: Option<String>,
    pub bundled_dir: Option<PathBuf>,
    pub warnings: Vec<String>,
}

/// Build the `LD_LIBRARY_PATH` value for the Darling child: bundled
/// dir first (so bundled sonames win over host ones), then the
/// caller-supplied existing value's entries. Empty segments (which
/// the loader reads as "current directory") and relative entries are
/// dropped with warnings. Pure function; reads and writes no env.
pub fn plan_ld_library_path(
    bundled_dir: Option<&Path>,
    existing: Option<&str>,
) -> LdLibraryPathPlan {
    let mut entries: Vec<PathBuf> = Vec::new();
    let mut warnings = Vec::new();
    if let Some(dir) = bundled_dir {
        if dir.is_absolute() {
            if !dir.is_dir() {
                warnings.push(format!(
                    "bundled lib dir {} does not exist yet; plan still prefers it (ship libs there before launch)",
                    dir.display()
                ));
            }
            entries.push(dir.to_path_buf());
        } else {
            warnings.push(format!(
                "bundled lib dir {} is relative and was dropped from the LD_LIBRARY_PATH plan (relative entries load from cwd)",
                dir.display()
            ));
        }
    }
    if let Some(existing) = existing {
        for segment in existing.split(':') {
            if segment.is_empty() {
                warnings.push(
                    "dropped empty LD_LIBRARY_PATH segment (loader reads it as current directory)"
                        .to_string(),
                );
                continue;
            }
            let path = PathBuf::from(segment);
            if !path.is_absolute() {
                warnings.push(format!(
                    "dropped relative LD_LIBRARY_PATH entry {segment} (loads from cwd)"
                ));
                continue;
            }
            if !entries.contains(&path) {
                entries.push(path);
            }
        }
    }
    let value = if entries.is_empty() {
        None
    } else {
        Some(
            entries
                .iter()
                .map(|p| p.display().to_string())
                .collect::<Vec<_>>()
                .join(":"),
        )
    };
    LdLibraryPathPlan {
        entries,
        value,
        bundled_dir: bundled_dir.map(|p| p.to_path_buf()),
        warnings,
    }
}

impl LdLibraryPathPlan {
    /// Env pairs to set on the child: `[("LD_LIBRARY_PATH", value)]`,
    /// or empty when the plan has no value (child should then have
    /// the variable removed, not inherited — see `apply_to_env`).
    pub fn env_additions(&self) -> Vec<(String, String)> {
        match &self.value {
            Some(v) => vec![("LD_LIBRARY_PATH".to_string(), v.clone())],
            None => Vec::new(),
        }
    }

    /// Apply the plan to a launch plan's env list (a `Vec`, never the
    /// process environment): replaces any existing `LD_LIBRARY_PATH`
    /// entry, keeping the list sorted by name as `LaunchPlan` expects.
    pub fn apply_to_env(&self, env: &mut Vec<(String, String)>) {
        env.retain(|(name, _)| name != "LD_LIBRARY_PATH");
        if let Some(value) = &self.value {
            let pos = env
                .iter()
                .position(|(name, _)| name.as_str() > "LD_LIBRARY_PATH")
                .unwrap_or(env.len());
            env.insert(pos, ("LD_LIBRARY_PATH".to_string(), value.clone()));
        }
    }

    pub fn to_json(&self) -> String {
        format!(
            "{{\"bundled_dir\":{},\"entries\":[{}],\"value\":{},\"warnings\":[{}]}}",
            opt_path_json(&self.bundled_dir),
            self.entries
                .iter()
                .map(|p| json_string(&p.display().to_string()))
                .collect::<Vec<_>>()
                .join(","),
            match &self.value {
                Some(v) => json_string(v),
                None => "null".to_string(),
            },
            self.warnings
                .iter()
                .map(|w| json_string(w))
                .collect::<Vec<_>>()
                .join(",")
        )
    }
}

// ---------------------------------------------------------------------
// Full report
// ---------------------------------------------------------------------

/// Everything a launch plan needs to decide and to explain itself.
/// `host_entries` / `bundled_entries` are filtered to watched or
/// expected libraries (a full host scan is thousands of entries);
/// `scanned_*` keeps the unfiltered counts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostLibReport {
    pub host_dirs: Vec<PathBuf>,
    pub bundled_dir: Option<PathBuf>,
    pub host_entries: Vec<LibEntry>,
    pub bundled_entries: Vec<LibEntry>,
    pub scanned_host: usize,
    pub scanned_bundled: usize,
    pub expected: Vec<ExpectedLib>,
    pub findings: Vec<Finding>,
    pub ld_plan: LdLibraryPathPlan,
    /// Scan/inspection warnings. LD-plan warnings live in
    /// `ld_plan.warnings`; `summary_lines`/`to_json` merge both.
    pub warnings: Vec<String>,
}

/// Scan `host_dirs` + optional bundled dir, assess against
/// `expected`, and plan `LD_LIBRARY_PATH` (bundled first, then
/// `existing_ld_library_path` if the caller chooses to preserve it).
/// Read-only; mutates no environment.
pub fn inspect(
    host_dirs: &[PathBuf],
    bundled_dir: Option<&Path>,
    expected: &[ExpectedLib],
    existing_ld_library_path: Option<&str>,
) -> HostLibReport {
    let host_scan = scan_dirs(host_dirs, LibSource::Host);
    let bundled_scan = match bundled_dir {
        Some(dir) => scan_dir(dir, LibSource::Bundled),
        None => ScanOutcome {
            entries: Vec::new(),
            warnings: Vec::new(),
            scanned: 0,
        },
    };
    let mut warnings = host_scan.warnings.clone();
    warnings.extend(bundled_scan.warnings.iter().cloned());

    // Dedupe expected by (base, major).
    let mut expected_dedup: Vec<ExpectedLib> = Vec::new();
    for exp in expected {
        if !expected_dedup
            .iter()
            .any(|e| e.base == exp.base && e.major == exp.major)
        {
            expected_dedup.push(exp.clone());
        }
    }
    if expected_dedup.is_empty() {
        warnings.push(
            "no expected sonames supplied; watchlist-only scan — mismatch cannot be confirmed. Supply DT_NEEDED sonames of the Darling binaries (parse_soname_tokens)"
                .to_string(),
        );
    }
    if let Some(dir) = bundled_dir {
        if bundled_scan.entries.is_empty() {
            warnings.push(format!(
                "bundled lib dir {} contains no libraries",
                dir.display()
            ));
        }
    }

    let relevant = |e: &LibEntry| {
        is_watched(&e.soname.base) || expected_dedup.iter().any(|x| x.base == e.soname.base)
    };
    let host_entries: Vec<LibEntry> = host_scan
        .entries
        .iter()
        .filter(|e| relevant(e))
        .cloned()
        .collect();
    let bundled_entries: Vec<LibEntry> = bundled_scan
        .entries
        .iter()
        .filter(|e| relevant(e))
        .cloned()
        .collect();

    let findings = assess(&host_entries, &bundled_entries, &expected_dedup);
    if bundled_dir.is_none() && findings.iter().any(|f| f.severity == Severity::High) {
        warnings
            .push("host library mismatch is unmitigated: no bundled lib dir supplied".to_string());
    }
    let ld_plan = plan_ld_library_path(bundled_dir, existing_ld_library_path);

    HostLibReport {
        host_dirs: host_dirs.to_vec(),
        bundled_dir: bundled_dir.map(|p| p.to_path_buf()),
        host_entries,
        bundled_entries,
        scanned_host: host_scan.scanned,
        scanned_bundled: bundled_scan.scanned,
        expected: expected_dedup,
        findings,
        ld_plan,
        warnings,
    }
}

impl HostLibReport {
    pub fn overall_risk(&self) -> Severity {
        self.findings
            .iter()
            .map(|f| f.severity)
            .max()
            .unwrap_or(Severity::Ok)
    }

    pub fn has_high_risk(&self) -> bool {
        self.overall_risk() == Severity::High
    }

    /// Human lines for launch-plan warnings / CLI output: one header,
    /// one line per non-ok finding, then all warnings.
    pub fn summary_lines(&self) -> Vec<String> {
        let mut lines = vec![format!(
            "host-libs: overall risk {} ({} findings, bundled dir {})",
            self.overall_risk().as_str(),
            self.findings.len(),
            self.bundled_dir
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "none".to_string())
        )];
        for f in &self.findings {
            if f.severity != Severity::Ok {
                lines.push(format!("[{}] {}", f.severity.as_str(), f.message));
            }
        }
        for w in self.warnings.iter().chain(self.ld_plan.warnings.iter()) {
            lines.push(format!("[warn] {w}"));
        }
        lines
    }

    pub fn to_json(&self) -> String {
        let findings = self
            .findings
            .iter()
            .map(|f| {
                format!(
                    "{{\"base\":{},\"family\":{},\"severity\":{},\"kind\":{},\"expected\":{},\"host_versions\":[{}],\"bundled_versions\":[{}],\"message\":{}}}",
                    json_string(&f.base),
                    opt_string_json(&f.family),
                    json_string(f.severity.as_str()),
                    json_string(f.kind.as_str()),
                    opt_string_json(&f.expected),
                    f.host_versions
                        .iter()
                        .map(|v| json_string(v))
                        .collect::<Vec<_>>()
                        .join(","),
                    f.bundled_versions
                        .iter()
                        .map(|v| json_string(v))
                        .collect::<Vec<_>>()
                        .join(","),
                    json_string(&f.message)
                )
            })
            .collect::<Vec<_>>()
            .join(",");
        let entries = |list: &[LibEntry]| {
            list.iter()
                .map(|e| {
                    format!(
                        "{{\"soname\":{},\"base\":{},\"version\":{},\"path\":{},\"source\":{}}}",
                        json_string(&e.soname.canonical()),
                        json_string(&e.soname.base),
                        json_string(&e.soname.version_string()),
                        json_string(&e.path.display().to_string()),
                        json_string(e.source.as_str())
                    )
                })
                .collect::<Vec<_>>()
                .join(",")
        };
        let all_warnings: Vec<&String> = self
            .warnings
            .iter()
            .chain(self.ld_plan.warnings.iter())
            .collect();
        format!(
            "{{\"schema\":1,\"overall_risk\":{},\"host_dirs\":[{}],\"bundled_dir\":{},\"scanned_host\":{},\"scanned_bundled\":{},\"expected\":[{}],\"host_libs\":[{}],\"bundled_libs\":[{}],\"findings\":[{}],\"ld_library_path\":{},\"warnings\":[{}]}}",
            json_string(self.overall_risk().as_str()),
            self.host_dirs
                .iter()
                .map(|p| json_string(&p.display().to_string()))
                .collect::<Vec<_>>()
                .join(","),
            opt_path_json(&self.bundled_dir),
            self.scanned_host,
            self.scanned_bundled,
            self.expected
                .iter()
                .map(|e| json_string(&e.raw))
                .collect::<Vec<_>>()
                .join(","),
            entries(&self.host_entries),
            entries(&self.bundled_entries),
            findings,
            self.ld_plan.to_json(),
            all_warnings
                .iter()
                .map(|w| json_string(w))
                .collect::<Vec<_>>()
                .join(",")
        )
    }
}

// ---------------------------------------------------------------------
// JSON helpers (local: lib.rs helpers are private and this module is
// not wired into it yet)
// ---------------------------------------------------------------------

fn json_string(s: &str) -> String {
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

fn opt_string_json(s: &Option<String>) -> String {
    match s {
        Some(v) => json_string(v),
        None => "null".to_string(),
    }
}

fn opt_path_json(p: &Option<PathBuf>) -> String {
    match p {
        Some(v) => json_string(&v.display().to_string()),
        None => "null".to_string(),
    }
}

// ---------------------------------------------------------------------
// Tests (in-module: this file is not wired into lib.rs yet, so an
// integration test cannot import it as `engine_darling::host_libs`;
// tests/host_libs.rs includes it by path instead)
// ---------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn entry(name: &str, source: LibSource) -> LibEntry {
        LibEntry {
            soname: Soname::parse(name).unwrap(),
            path: PathBuf::from(format!("/fake/{name}")),
            source,
        }
    }

    fn temp_dir(tag: &str) -> PathBuf {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "engine-darling-host-libs-{}-{tag}-{n}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn touch(dir: &Path, name: &str) {
        std::fs::write(dir.join(name), b"\x7fELF fake").unwrap();
    }

    #[test]
    fn parses_versioned_sonames() {
        let s = Soname::parse("libavcodec.so.60.31.102").unwrap();
        assert_eq!(s.base, "libavcodec");
        assert_eq!(s.version, vec![60, 31, 102]);
        assert_eq!(s.major(), Some(60));
        assert_eq!(s.canonical(), "libavcodec.so.60");
        assert_eq!(s.version_string(), "60.31.102");

        let s = Soname::parse("libjpeg.so.62").unwrap();
        assert_eq!(s.major(), Some(62));
        let s = Soname::parse("libstdc++.so.6.0.33").unwrap();
        assert_eq!(s.base, "libstdc++");
        let s = Soname::parse("libgdk_pixbuf-2.0.so.0.4200.8").unwrap();
        assert_eq!(s.base, "libgdk_pixbuf-2.0");
        assert_eq!(s.major(), Some(0));
    }

    #[test]
    fn parses_unversioned_and_rejects_non_libraries() {
        let s = Soname::parse("libjpeg.so").unwrap();
        assert!(!s.is_versioned());
        assert_eq!(s.major(), None);
        assert_eq!(s.canonical(), "libjpeg.so");
        assert_eq!(s.version_string(), "unversioned");

        for bad in [
            "libjpeg.a",
            "libjpeg.so.bak",
            "libjpeg.so.62a",
            "libjpeg.so.",
            "libjpeg.so..62",
            ".so.62",
            "/usr/lib/libjpeg.so.62",
            "lib jpeg.so.62",
            "README",
            "",
        ] {
            assert!(Soname::parse(bad).is_none(), "should reject {bad:?}");
        }
    }

    #[test]
    fn expected_lib_parsing_and_satisfaction() {
        let exp = ExpectedLib::parse("/usr/lib/x86_64-linux-gnu/libavcodec.so.59").unwrap();
        assert_eq!(exp.base, "libavcodec");
        assert_eq!(exp.major, Some(59));
        assert!(exp.satisfied_by(&Soname::parse("libavcodec.so.59.37.100").unwrap()));
        assert!(!exp.satisfied_by(&Soname::parse("libavcodec.so.60.31.102").unwrap()));
        assert!(!exp.satisfied_by(&Soname::parse("libavcodec.so").unwrap()));
        assert_eq!(
            ExpectedLib::from_base_major("libjpeg", 62).raw,
            "libjpeg.so.62"
        );
    }

    #[test]
    fn parses_ldd_and_readelf_tokens() {
        let ldd = "\
            linux-vdso.so.1 (0x00007ffd00000000)\n\
            libavcodec.so.59 => /usr/lib/x86_64-linux-gnu/libavcodec.so.59.37.100 (0x00007f00)\n\
            libjpeg.so.62 => not found\n\
            libc.so.6 => /lib/x86_64-linux-gnu/libc.so.6 (0x00007f01)\n\
            /lib64/ld-linux-x86-64.so.2 (0x00007f02)\n";
        let got = parse_soname_tokens(ldd);
        let raws: Vec<&str> = got.iter().map(|e| e.raw.as_str()).collect();
        assert_eq!(raws, ["libavcodec.so.59", "libjpeg.so.62", "libc.so.6"]);

        let readelf = "0x0000000000000001 (NEEDED) Shared library: [libssl.so.3]";
        assert_eq!(parse_soname_tokens(readelf)[0].raw, "libssl.so.3");
    }

    #[test]
    fn watchlist_covers_ffmpeg_and_libjpeg() {
        for base in [
            "libavcodec",
            "libavutil",
            "libswscale",
            "libjpeg",
            "libssl",
            "libicuuc",
        ] {
            assert!(is_watched(base), "{base} should be watched");
        }
        assert_eq!(watched("libavcodec").unwrap().family, "ffmpeg");
        assert!(!is_watched("libc"));
    }

    #[test]
    fn assess_major_mismatch_is_high() {
        let host = vec![entry("libavcodec.so.60.31.102", LibSource::Host)];
        let expected = vec![ExpectedLib::parse("libavcodec.so.59").unwrap()];
        let findings = assess(&host, &[], &expected);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::High);
        assert_eq!(findings[0].kind, FindingKind::MajorMismatch);
        assert_eq!(findings[0].host_versions, ["60.31.102"]);
    }

    #[test]
    fn assess_missing_and_unversioned() {
        let expected = vec![ExpectedLib::parse("libjpeg.so.62").unwrap()];
        let findings = assess(&[], &[], &expected);
        assert_eq!(findings[0].kind, FindingKind::Missing);
        assert_eq!(findings[0].severity, Severity::High);

        let host = vec![entry("libjpeg.so", LibSource::Host)];
        let findings = assess(&host, &[], &expected);
        assert_eq!(findings[0].kind, FindingKind::UnversionedOnly);
        assert_eq!(findings[0].severity, Severity::Warn);
    }

    #[test]
    fn assess_bundled_covers_host_mismatch() {
        let host = vec![entry("libavcodec.so.60.31.102", LibSource::Host)];
        let bundled = vec![entry("libavcodec.so.59.37.100", LibSource::Bundled)];
        let expected = vec![ExpectedLib::parse("libavcodec.so.59").unwrap()];
        let findings = assess(&host, &bundled, &expected);
        assert_eq!(findings[0].kind, FindingKind::BundledCoversMismatch);
        assert_eq!(findings[0].severity, Severity::Info);
        assert!(findings[0].message.contains("LD_LIBRARY_PATH"));
    }

    #[test]
    fn assess_satisfied_and_multiple_majors_info() {
        let host = vec![
            entry("libjpeg.so.62.3.0", LibSource::Host),
            entry("libjpeg.so.8.2.2", LibSource::Host),
        ];
        let expected = vec![ExpectedLib::parse("libjpeg.so.62").unwrap()];
        let findings = assess(&host, &[], &expected);
        assert_eq!(findings[0].kind, FindingKind::Satisfied);
        assert_eq!(findings[0].severity, Severity::Ok);
        assert_eq!(findings[1].kind, FindingKind::MultipleMajors);
        assert_eq!(findings[1].severity, Severity::Info);
    }

    #[test]
    fn assess_watched_present_without_expectation() {
        let host = vec![entry("libssl.so.3", LibSource::Host)];
        let findings = assess(&host, &[], &[]);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].kind, FindingKind::WatchedPresentNoExpectation);
        assert_eq!(findings[0].family.as_deref(), Some("crypto"));
    }

    #[test]
    fn ld_plan_prefers_bundled_and_sanitises_existing() {
        let plan = plan_ld_library_path(
            Some(Path::new("/opt/universal/darling/lib/x86_64-linux-gnu")),
            Some("/usr/local/lib::relative/lib:/opt/universal/darling/lib/x86_64-linux-gnu:/opt/other"),
        );
        assert_eq!(
            plan.value.as_deref(),
            Some("/opt/universal/darling/lib/x86_64-linux-gnu:/usr/local/lib:/opt/other")
        );
        // Empty segment + relative entry dropped, each warned, plus
        // the (nonexistent in this test) bundled dir warning.
        assert_eq!(plan.warnings.len(), 3);
        assert_eq!(
            plan.env_additions(),
            vec![("LD_LIBRARY_PATH".to_string(), plan.value.clone().unwrap())]
        );
    }

    #[test]
    fn ld_plan_drops_relative_bundled_and_never_mutates_env() {
        let before = std::env::var_os("LD_LIBRARY_PATH");
        let plan = plan_ld_library_path(Some(Path::new("relative/libs")), None);
        assert_eq!(plan.value, None);
        assert_eq!(plan.warnings.len(), 1);
        assert!(plan.env_additions().is_empty());
        // The whole point: planning touched no process env.
        assert_eq!(std::env::var_os("LD_LIBRARY_PATH"), before);
    }

    #[test]
    fn ld_plan_apply_to_env_replaces_and_keeps_sorted() {
        let plan = plan_ld_library_path(Some(Path::new("/bundled/lib")), None);
        let mut env = vec![
            ("DISPLAY".to_string(), ":0".to_string()),
            ("LD_LIBRARY_PATH".to_string(), "/old".to_string()),
            ("PATH".to_string(), "/usr/bin".to_string()),
        ];
        plan.apply_to_env(&mut env);
        assert_eq!(
            env,
            vec![
                ("DISPLAY".to_string(), ":0".to_string()),
                ("LD_LIBRARY_PATH".to_string(), "/bundled/lib".to_string()),
                ("PATH".to_string(), "/usr/bin".to_string()),
            ]
        );
        // Empty plan removes the variable instead of inheriting it.
        plan_ld_library_path(None, None).apply_to_env(&mut env);
        assert!(!env.iter().any(|(n, _)| n == "LD_LIBRARY_PATH"));
    }

    #[test]
    fn layout_plan_candidates_and_choice() {
        let root = temp_dir("layout");
        let plan = plan_bundled_layout(&root);
        assert_eq!(plan.proposed_lib_dir, root.join("lib/x86_64-linux-gnu"));
        assert_eq!(plan.candidates[0], plan.proposed_lib_dir);
        assert!(plan.chosen.is_none());
        assert!(plan.warnings.iter().any(|w| w.contains("ship")));

        // Empty proposed dir is skipped with a warning; lib/ with a
        // library wins next.
        std::fs::create_dir_all(root.join("lib/x86_64-linux-gnu")).unwrap();
        touch(&root.join("lib"), "libjpeg.so.62");
        let plan = plan_bundled_layout(&root);
        assert_eq!(plan.chosen.as_deref(), Some(root.join("lib").as_path()));
        assert!(plan.warnings.iter().any(|w| w.contains("no libraries")));

        // Proposed dir populated: it wins.
        touch(&root.join("lib/x86_64-linux-gnu"), "libavcodec.so.59");
        let plan = plan_bundled_layout(&root);
        assert_eq!(plan.chosen, Some(plan.proposed_lib_dir.clone()));
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn scan_dir_finds_libs_and_warns_on_broken_symlink() {
        let dir = temp_dir("scan");
        touch(&dir, "libavcodec.so.60.31.102");
        touch(&dir, "libjpeg.so.62");
        touch(&dir, "README");
        touch(&dir, "libstatic.a");
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(
                dir.join("libavcodec.so.60.31.102"),
                dir.join("libavcodec.so.60"),
            )
            .unwrap();
            std::os::unix::fs::symlink(dir.join("gone.so.1"), dir.join("libgone.so.1")).unwrap();
        }
        let scan = scan_dir(&dir, LibSource::Host);
        let bases: Vec<&str> = scan
            .entries
            .iter()
            .map(|e| e.soname.base.as_str())
            .collect();
        // Soname symlink deduped against the real file, keeping the
        // most specific version.
        assert_eq!(bases, ["libavcodec", "libjpeg"]);
        assert_eq!(scan.entries[0].soname.version, vec![60, 31, 102]);
        #[cfg(unix)]
        assert!(scan.warnings.iter().any(|w| w.contains("broken symlink")));
        std::fs::remove_dir_all(&dir).ok();

        let missing = scan_dir(Path::new("/nonexistent-host-libs-dir"), LibSource::Host);
        assert!(missing.entries.is_empty());
        assert_eq!(missing.warnings.len(), 1);
    }

    #[test]
    fn inspect_end_to_end_mismatch_then_bundled_cover() {
        let host = temp_dir("host");
        let bundled = temp_dir("bundled");
        touch(&host, "libavcodec.so.60.31.102");
        touch(&host, "libjpeg.so.62");
        touch(&host, "libunwatched.so.1");
        touch(&bundled, "libavcodec.so.59.37.100");
        let expected = parse_soname_tokens("libavcodec.so.59 libjpeg.so.62");

        // No bundled dir: ffmpeg mismatch is high risk + unmitigated.
        let report = inspect(std::slice::from_ref(&host), None, &expected, None);
        assert_eq!(report.overall_risk(), Severity::High);
        assert!(report.has_high_risk());
        assert!(report.warnings.iter().any(|w| w.contains("unmitigated")));
        // Unwatched host lib filtered out of the report entries.
        assert!(!report
            .host_entries
            .iter()
            .any(|e| e.soname.base == "libunwatched"));
        assert!(report.scanned_host >= 3);

        // Bundled dir supplied: covered, and it leads the LD plan.
        let report = inspect(
            std::slice::from_ref(&host),
            Some(&bundled),
            &expected,
            Some("/usr/local/lib"),
        );
        assert_eq!(report.overall_risk(), Severity::Info);
        assert_eq!(
            report.ld_plan.value.as_deref(),
            Some(format!("{}:/usr/local/lib", bundled.display()).as_str())
        );
        let json = report.to_json();
        assert!(json.contains("\"overall_risk\":\"info\""));
        assert!(json.contains("\"kind\":\"bundled_covers_mismatch\""));
        assert!(json.contains("\"soname\":\"libavcodec.so.59\""));
        assert!(report
            .summary_lines()
            .iter()
            .any(|l| l.contains("overall risk info")));

        std::fs::remove_dir_all(&host).ok();
        std::fs::remove_dir_all(&bundled).ok();
    }

    #[test]
    fn inspect_without_expected_warns_watchlist_only() {
        let host = temp_dir("watchonly");
        touch(&host, "libssl.so.3");
        let report = inspect(std::slice::from_ref(&host), None, &[], None);
        assert!(report.warnings.iter().any(|w| w.contains("watchlist-only")));
        assert_eq!(report.findings.len(), 1);
        std::fs::remove_dir_all(&host).ok();
    }

    #[test]
    fn json_escaping() {
        assert_eq!(json_string("a\"b\\c\nd"), "\"a\\\"b\\\\c\\nd\"");
        assert_eq!(json_string("\u{1}"), "\"\\u0001\"");
        let plan = plan_ld_library_path(Some(Path::new("/tmp/with space/lib")), None);
        assert!(plan.to_json().contains("/tmp/with space/lib"));
    }

    #[test]
    fn default_host_dirs_are_debian_multiarch() {
        let dirs = default_host_lib_dirs();
        assert_eq!(dirs[0], PathBuf::from("/usr/lib/x86_64-linux-gnu"));
        assert!(dirs.iter().all(|d| d.is_absolute()));
    }
}
