//! macOS bundle / installer classification and `.app` resolution.
//!
//! Std-only, no shared-state edits: this module is self-contained so it
//! can be tested with `rustc --test src/bundle.rs` before the integrator
//! wires `pub mod bundle;` into `lib.rs`.
//!
//! Scope, honestly:
//! - `.app`: parse the XML subset of `Contents/Info.plist` we need and
//!   resolve `Contents/MacOS/<CFBundleExecutable>` with traversal and
//!   symlink-escape checks. This is the only kind that yields a
//!   launchable executable path (hand it to the existing Darling plan).
//! - plain Mach-O file: classified by magic, launchable as-is.
//! - `.pkg`: LIMITED. Modern `.pkg` is a xar archive containing a
//!   payload plus installer scripts. We sniff the xar magic and plan
//!   "inspect-only"; we do not extract payloads, verify signatures,
//!   write receipts, or run installer scripts.
//! - `.dmg`: LIMITED. UDIF images are compressed (often encrypted)
//!   filesystem images; std-only code cannot mount/extract them. We
//!   sniff the `koly` trailer and plan "extract-then-replan".
//! - `.mpkg`: UNSUPPORTED. Distribution metapackages orchestrate
//!   multiple component packages with choices/scripts; not attempted.
//!
//! Binary plists (`bplist00`) are rejected with an explicit error, not
//! mis-parsed as XML.

use std::fmt;
use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

/// Cap on Info.plist size we will read/parse (real ones are KiBs).
pub const MAX_PLIST_BYTES: usize = 1024 * 1024;

/// What a path looks like, by extension, directory-ness, and magic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BundleKind {
    App,
    Pkg,
    Mpkg,
    Dmg,
    MachO,
    Unknown,
}

impl BundleKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            BundleKind::App => "app",
            BundleKind::Pkg => "pkg",
            BundleKind::Mpkg => "mpkg",
            BundleKind::Dmg => "dmg",
            BundleKind::MachO => "macho",
            BundleKind::Unknown => "unknown",
        }
    }
}

/// How far a plan can go without outside help.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlanStatus {
    /// A concrete executable path is resolved; hand it to Darling.
    Ready,
    /// Recognised, but needs extraction/inspection we do not do.
    Limited,
    /// Recognised (or not) and deliberately not attempted.
    Unsupported,
    /// Looked like a launchable kind but is malformed/unsafe.
    Invalid,
}

impl PlanStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            PlanStatus::Ready => "ready",
            PlanStatus::Limited => "limited",
            PlanStatus::Unsupported => "unsupported",
            PlanStatus::Invalid => "invalid",
        }
    }
}

/// The Info.plist keys this engine cares about. All optional at parse
/// time; `resolve_app` requires `executable`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InfoPlist {
    /// `CFBundleExecutable` — bare file name inside `Contents/MacOS/`.
    pub executable: Option<String>,
    /// `CFBundleName`.
    pub name: Option<String>,
    /// `CFBundleIdentifier` (reverse-DNS, e.g. `com.example.App`).
    pub identifier: Option<String>,
    /// `LSMinimumSystemVersion` (e.g. `10.13`).
    pub minimum_system_version: Option<String>,
    /// `NSPrincipalClass` (usually `NSApplication`).
    pub principal_class: Option<String>,
    /// `CFBundlePackageType` (usually `APPL` for apps); extra key kept
    /// because it distinguishes apps from frameworks/bundles.
    pub package_type: Option<String>,
}

impl InfoPlist {
    pub fn to_json(&self) -> String {
        format!(
            "{{\"executable\":{},\"name\":{},\"identifier\":{},\"minimum_system_version\":{},\"principal_class\":{},\"package_type\":{}}}",
            opt_json(&self.executable),
            opt_json(&self.name),
            opt_json(&self.identifier),
            opt_json(&self.minimum_system_version),
            opt_json(&self.principal_class),
            opt_json(&self.package_type),
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BundleError {
    Io { path: PathBuf, message: String },
    NotApp { path: PathBuf },
    MissingInfoPlist { path: PathBuf },
    BinaryPlist { path: Option<PathBuf> },
    PlistTooLarge { len: usize },
    PlistParse { message: String },
    MissingExecutableKey,
    UnsafeExecutableName { name: String, reason: String },
    ExecutableMissing { path: PathBuf },
    ExecutableNotFile { path: PathBuf },
    SymlinkEscape { path: PathBuf, target: PathBuf },
    Unsupported { kind: BundleKind, reason: String },
}

impl fmt::Display for BundleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BundleError::Io { path, message } => {
                write!(f, "{}: {message}", path.display())
            }
            BundleError::NotApp { path } => {
                write!(f, "{} is not an .app bundle directory", path.display())
            }
            BundleError::MissingInfoPlist { path } => {
                write!(f, "no Info.plist at {}", path.display())
            }
            BundleError::BinaryPlist { .. } => write!(
                f,
                "binary Info.plist (bplist00) is not supported; XML plist only"
            ),
            BundleError::PlistTooLarge { len } => {
                write!(
                    f,
                    "Info.plist too large ({len} bytes, cap {MAX_PLIST_BYTES})"
                )
            }
            BundleError::PlistParse { message } => write!(f, "Info.plist: {message}"),
            BundleError::MissingExecutableKey => {
                write!(f, "Info.plist has no CFBundleExecutable")
            }
            BundleError::UnsafeExecutableName { name, reason } => {
                write!(f, "unsafe CFBundleExecutable {name:?}: {reason}")
            }
            BundleError::ExecutableMissing { path } => {
                write!(f, "bundle executable missing: {}", path.display())
            }
            BundleError::ExecutableNotFile { path } => {
                write!(
                    f,
                    "bundle executable is not a regular file: {}",
                    path.display()
                )
            }
            BundleError::SymlinkEscape { path, target } => write!(
                f,
                "{} resolves outside the .app bundle ({})",
                path.display(),
                target.display()
            ),
            BundleError::Unsupported { kind, reason } => {
                write!(f, "{} unsupported: {reason}", kind.as_str())
            }
        }
    }
}

impl std::error::Error for BundleError {}

fn io_err(path: &Path, e: &std::io::Error) -> BundleError {
    BundleError::Io {
        path: path.to_path_buf(),
        message: e.to_string(),
    }
}

// ---------------------------------------------------------------------
// Info.plist XML-subset parser
// ---------------------------------------------------------------------

const KNOWN_KEYS: [&str; 6] = [
    "CFBundleExecutable",
    "CFBundleName",
    "CFBundleIdentifier",
    "LSMinimumSystemVersion",
    "NSPrincipalClass",
    "CFBundlePackageType",
];

fn set_known(info: &mut InfoPlist, key: &str, value: String) {
    // First occurrence wins: duplicate keys are malformed plist
    // practice, and silently letting a later key override the
    // executable would be a nasty surprise.
    let slot = match key {
        "CFBundleExecutable" => &mut info.executable,
        "CFBundleName" => &mut info.name,
        "CFBundleIdentifier" => &mut info.identifier,
        "LSMinimumSystemVersion" => &mut info.minimum_system_version,
        "NSPrincipalClass" => &mut info.principal_class,
        "CFBundlePackageType" => &mut info.package_type,
        _ => return,
    };
    if slot.is_none() {
        *slot = Some(value);
    }
}

/// One lexical piece of the plist: a tag (`name`, closing?, self-closing?)
/// or a run of character data (already entity-decoded).
#[derive(Debug, PartialEq)]
enum Tok {
    Open(String),
    Close(String),
    Empty(String),
    Text(String),
}

fn decode_entities(s: &str) -> Result<String, BundleError> {
    if !s.contains('&') {
        return Ok(s.to_string());
    }
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        let tail = &rest[i..];
        let semi = tail.find(';').ok_or_else(|| BundleError::PlistParse {
            message: "unterminated XML entity".into(),
        })?;
        if semi > 12 {
            return Err(BundleError::PlistParse {
                message: format!("implausible XML entity {:?}", &tail[..semi + 1]),
            });
        }
        let ent = &tail[1..semi];
        match ent {
            "amp" => out.push('&'),
            "lt" => out.push('<'),
            "gt" => out.push('>'),
            "quot" => out.push('"'),
            "apos" => out.push('\''),
            _ if ent.starts_with("#x") || ent.starts_with("#X") => {
                let n =
                    u32::from_str_radix(&ent[2..], 16).map_err(|_| BundleError::PlistParse {
                        message: format!("bad entity &{ent};"),
                    })?;
                out.push(char::from_u32(n).ok_or_else(|| BundleError::PlistParse {
                    message: format!("bad character reference &{ent};"),
                })?);
            }
            _ if ent.starts_with('#') => {
                let n: u32 = ent[1..].parse().map_err(|_| BundleError::PlistParse {
                    message: format!("bad entity &{ent};"),
                })?;
                out.push(char::from_u32(n).ok_or_else(|| BundleError::PlistParse {
                    message: format!("bad character reference &{ent};"),
                })?);
            }
            _ => {
                return Err(BundleError::PlistParse {
                    message: format!("unknown XML entity &{ent};"),
                })
            }
        }
        rest = &tail[semi + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

fn tokenize(xml: &str) -> Result<Vec<Tok>, BundleError> {
    let bytes = xml.as_bytes();
    let mut toks = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] != b'<' {
            let start = i;
            while i < bytes.len() && bytes[i] != b'<' {
                i += 1;
            }
            toks.push(Tok::Text(decode_entities(&xml[start..i])?));
            continue;
        }
        // Comments, CDATA, processing instructions, DOCTYPE.
        if xml[i..].starts_with("<!--") {
            let end = xml[i + 4..]
                .find("-->")
                .ok_or_else(|| BundleError::PlistParse {
                    message: "unterminated XML comment".into(),
                })?;
            i += 4 + end + 3;
            continue;
        }
        if xml[i..].starts_with("<![CDATA[") {
            let end = xml[i + 9..]
                .find("]]>")
                .ok_or_else(|| BundleError::PlistParse {
                    message: "unterminated CDATA".into(),
                })?;
            toks.push(Tok::Text(xml[i + 9..i + 9 + end].to_string()));
            i += 9 + end + 3;
            continue;
        }
        if xml[i..].starts_with("<?") {
            let end = xml[i + 2..]
                .find("?>")
                .ok_or_else(|| BundleError::PlistParse {
                    message: "unterminated processing instruction".into(),
                })?;
            i += 2 + end + 2;
            continue;
        }
        if xml[i..].starts_with("<!") {
            // DOCTYPE, possibly with an internal subset [ ... ].
            let mut j = i + 2;
            let mut bracket = 0i32;
            while j < bytes.len() {
                match bytes[j] {
                    b'[' => bracket += 1,
                    b']' => bracket -= 1,
                    b'>' if bracket <= 0 => break,
                    _ => {}
                }
                j += 1;
            }
            if j >= bytes.len() {
                return Err(BundleError::PlistParse {
                    message: "unterminated DOCTYPE".into(),
                });
            }
            i = j + 1;
            continue;
        }
        let end = xml[i..].find('>').ok_or_else(|| BundleError::PlistParse {
            message: "unterminated tag".into(),
        })? + i;
        let inner = xml[i + 1..end].trim();
        if let Some(name) = inner.strip_prefix('/') {
            toks.push(Tok::Close(name.trim().to_string()));
        } else if let Some(name) = inner.strip_suffix('/') {
            let name = name.split_whitespace().next().unwrap_or("");
            toks.push(Tok::Empty(name.to_string()));
        } else {
            // Tag name only; attributes (plist version=) are ignored.
            let name = inner.split_whitespace().next().unwrap_or("");
            if name.is_empty() {
                return Err(BundleError::PlistParse {
                    message: "empty tag".into(),
                });
            }
            toks.push(Tok::Open(name.to_string()));
        }
        i = end + 1;
    }
    Ok(toks)
}

/// Parse an XML Info.plist, extracting only the known top-level string
/// keys. Nested dicts/arrays are skipped whole, so a nested
/// `CFBundleExecutable` cannot leak into the top level. A known key
/// with a non-string value is an error, not a silent ignore.
pub fn parse_info_plist(bytes: &[u8]) -> Result<InfoPlist, BundleError> {
    if bytes.len() > MAX_PLIST_BYTES {
        return Err(BundleError::PlistTooLarge { len: bytes.len() });
    }
    if bytes.starts_with(b"bplist") {
        return Err(BundleError::BinaryPlist { path: None });
    }
    let xml = std::str::from_utf8(bytes).map_err(|_| BundleError::PlistParse {
        message: "not valid UTF-8 (XML plist expected)".into(),
    })?;
    let toks = tokenize(xml)?;
    let mut pos = 0usize;

    // Skip to the top-level <dict> (inside <plist> normally).
    let mut found_dict = false;
    while pos < toks.len() {
        match &toks[pos] {
            Tok::Open(n) if n == "dict" => {
                found_dict = true;
                pos += 1;
                break;
            }
            Tok::Empty(n) if n == "dict" => {
                return Ok(InfoPlist::default());
            }
            Tok::Open(n) if n == "plist" => pos += 1,
            Tok::Text(t) if t.trim().is_empty() => pos += 1,
            other => {
                return Err(BundleError::PlistParse {
                    message: format!("expected <plist>/<dict>, found {other:?}"),
                })
            }
        }
    }
    if !found_dict {
        return Err(BundleError::PlistParse {
            message: "no top-level <dict>".into(),
        });
    }

    let mut info = InfoPlist::default();
    loop {
        // Next meaningful token inside the top-level dict.
        let tok = next_significant(&toks, &mut pos).ok_or_else(|| BundleError::PlistParse {
            message: "unterminated top-level <dict>".into(),
        })?;
        match tok {
            Tok::Close(n) if n == "dict" => break,
            Tok::Open(n) if n == "key" => {
                let key = read_text_until_close(&toks, &mut pos, "key")?;
                let key = key.trim().to_string();
                let value = read_value(&toks, &mut pos, &key)?;
                if let Some(v) = value {
                    set_known(&mut info, &key, v);
                }
            }
            other => {
                return Err(BundleError::PlistParse {
                    message: format!("expected <key> in top-level <dict>, found {other:?}"),
                })
            }
        }
    }
    Ok(info)
}

fn next_significant<'a>(toks: &'a [Tok], pos: &mut usize) -> Option<&'a Tok> {
    while *pos < toks.len() {
        let t = &toks[*pos];
        *pos += 1;
        if let Tok::Text(s) = t {
            if s.trim().is_empty() {
                continue;
            }
        }
        return Some(t);
    }
    None
}

fn read_text_until_close(toks: &[Tok], pos: &mut usize, tag: &str) -> Result<String, BundleError> {
    let mut out = String::new();
    while *pos < toks.len() {
        let t = &toks[*pos];
        *pos += 1;
        match t {
            Tok::Text(s) => out.push_str(s),
            Tok::Close(n) if n == tag => return Ok(out),
            other => {
                return Err(BundleError::PlistParse {
                    message: format!("unexpected {other:?} inside <{tag}>"),
                })
            }
        }
    }
    Err(BundleError::PlistParse {
        message: format!("unterminated <{tag}>"),
    })
}

/// Read one plist value. Returns `Some(string)` only for `<string>`
/// values of known keys; other values are skipped (nested containers
/// whole). Known key + non-string value is an error.
fn read_value(toks: &[Tok], pos: &mut usize, key: &str) -> Result<Option<String>, BundleError> {
    let tok = next_significant(toks, pos).ok_or_else(|| BundleError::PlistParse {
        message: format!("missing value for key {key:?}"),
    })?;
    let known = KNOWN_KEYS.contains(&key);
    match tok {
        Tok::Open(n) if n == "string" => {
            let v = read_text_until_close(toks, pos, "string")?;
            Ok(if known { Some(v) } else { None })
        }
        Tok::Empty(n) if n == "string" => Ok(if known { Some(String::new()) } else { None }),
        Tok::Open(n) | Tok::Empty(n) => {
            let tag = n.clone();
            let empty = matches!(tok, Tok::Empty(_));
            if known {
                return Err(BundleError::PlistParse {
                    message: format!("key {key:?} must be <string>, found <{tag}>"),
                });
            }
            if !empty {
                skip_element(toks, pos, &tag)?;
            }
            Ok(None)
        }
        other => Err(BundleError::PlistParse {
            message: format!("expected value for key {key:?}, found {other:?}"),
        }),
    }
}

fn skip_element(toks: &[Tok], pos: &mut usize, tag: &str) -> Result<(), BundleError> {
    let mut depth = 1usize;
    while *pos < toks.len() {
        let t = &toks[*pos];
        *pos += 1;
        match t {
            Tok::Open(n) if n == tag => depth += 1,
            Tok::Close(n) if n == tag => {
                depth -= 1;
                if depth == 0 {
                    return Ok(());
                }
            }
            _ => {}
        }
    }
    Err(BundleError::PlistParse {
        message: format!("unterminated <{tag}>"),
    })
}

// ---------------------------------------------------------------------
// Executable-name safety + .app resolution
// ---------------------------------------------------------------------

/// `CFBundleExecutable` must be one bare file name. Anything that could
/// walk out of `Contents/MacOS/` — separators, `.`/`..`, absolute
/// paths, NUL/control characters, surrounding whitespace — is refused.
/// Internal spaces are fine (`My App` is a real executable name).
pub fn validate_executable_name(name: &str) -> Result<(), BundleError> {
    let bad = |reason: &str| BundleError::UnsafeExecutableName {
        name: name.to_string(),
        reason: reason.to_string(),
    };
    if name.is_empty() {
        return Err(bad("empty name"));
    }
    if name != name.trim() {
        return Err(bad("leading/trailing whitespace"));
    }
    if name == "." || name == ".." {
        return Err(bad("dot component"));
    }
    if name.contains('/') || name.contains('\\') {
        return Err(bad("path separator (traversal)"));
    }
    if name.chars().any(|c| (c as u32) < 0x20 || c == '\u{7f}') {
        return Err(bad("control character"));
    }
    Ok(())
}

/// A resolved `.app`: where its executable is, what the plist said,
/// and anything worth warning about (non-Mach-O launcher, missing
/// exec bit, odd identifier/version, in-bundle symlink, ...).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppBundle {
    pub root: PathBuf,
    pub info_plist_path: PathBuf,
    pub info: InfoPlist,
    pub executable_path: PathBuf,
    pub warnings: Vec<String>,
}

/// If `path` is a symlink, its canonical target must stay inside the
/// canonical bundle root. Returns a warning when an in-bundle symlink
/// was followed. Non-symlinks pass silently. (The bundle root itself
/// may be a symlink — containment is judged from its canonical form.)
fn check_symlink_contained(
    path: &Path,
    canonical_root: &Path,
    warnings: &mut Vec<String>,
) -> Result<(), BundleError> {
    let meta = fs::symlink_metadata(path).map_err(|e| io_err(path, &e))?;
    if !meta.file_type().is_symlink() {
        return Ok(());
    }
    let target = fs::canonicalize(path).map_err(|e| io_err(path, &e))?;
    if !target.starts_with(canonical_root) {
        return Err(BundleError::SymlinkEscape {
            path: path.to_path_buf(),
            target,
        });
    }
    warnings.push(format!(
        "{} is a symlink to {} (inside the bundle)",
        path.display(),
        target.display()
    ));
    Ok(())
}

fn plist_warnings(info: &InfoPlist) -> Vec<String> {
    let mut w = Vec::new();
    if let Some(id) = &info.identifier {
        if id.is_empty()
            || !id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
            || id.starts_with('.')
            || id.ends_with('.')
            || id.contains("..")
        {
            w.push(format!(
                "CFBundleIdentifier {id:?} is not reverse-DNS shaped"
            ));
        }
    } else {
        w.push("no CFBundleIdentifier".to_string());
    }
    if let Some(v) = &info.minimum_system_version {
        if v.is_empty() || !v.chars().all(|c| c.is_ascii_digit() || c == '.') {
            w.push(format!(
                "LSMinimumSystemVersion {v:?} is not a dotted version"
            ));
        }
    }
    if let Some(pt) = &info.package_type {
        if pt != "APPL" {
            w.push(format!(
                "CFBundlePackageType is {pt:?}, not \"APPL\" (framework/bundle?)"
            ));
        }
    }
    w
}

/// Resolve `<root>.app` to its executable:
/// `Contents/Info.plist` -> `CFBundleExecutable` ->
/// `Contents/MacOS/<name>`, with name validation and symlink-escape
/// checks on `Contents`, `Contents/MacOS`, the plist, and the
/// executable itself.
pub fn resolve_app(root: &Path) -> Result<AppBundle, BundleError> {
    let meta = fs::metadata(root).map_err(|e| io_err(root, &e))?;
    if !meta.is_dir() || !has_ext(root, "app") {
        return Err(BundleError::NotApp {
            path: root.to_path_buf(),
        });
    }
    let canonical_root = fs::canonicalize(root).map_err(|e| io_err(root, &e))?;
    let mut warnings = Vec::new();

    let contents = root.join("Contents");
    let macos = contents.join("MacOS");
    let plist_path = contents.join("Info.plist");
    for dir in [&contents, &macos] {
        if dir.exists() {
            check_symlink_contained(dir, &canonical_root, &mut warnings)?;
        }
    }
    if !plist_path.is_file() {
        return Err(BundleError::MissingInfoPlist { path: plist_path });
    }
    check_symlink_contained(&plist_path, &canonical_root, &mut warnings)?;

    let plist_meta = fs::metadata(&plist_path).map_err(|e| io_err(&plist_path, &e))?;
    if plist_meta.len() > MAX_PLIST_BYTES as u64 {
        return Err(BundleError::PlistTooLarge {
            len: plist_meta.len() as usize,
        });
    }
    let bytes = fs::read(&plist_path).map_err(|e| io_err(&plist_path, &e))?;
    let info = parse_info_plist(&bytes).map_err(|e| match e {
        BundleError::BinaryPlist { .. } => BundleError::BinaryPlist {
            path: Some(plist_path.clone()),
        },
        other => other,
    })?;
    warnings.extend(plist_warnings(&info));

    let exe_name = info
        .executable
        .clone()
        .ok_or(BundleError::MissingExecutableKey)?;
    validate_executable_name(&exe_name)?;

    let exe_path = macos.join(&exe_name);
    // Belt and braces: the joined path's parent must be exactly MacOS/.
    if exe_path.parent() != Some(macos.as_path()) {
        return Err(BundleError::UnsafeExecutableName {
            name: exe_name,
            reason: "does not resolve directly inside Contents/MacOS".into(),
        });
    }
    match fs::symlink_metadata(&exe_path) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(BundleError::ExecutableMissing { path: exe_path });
        }
        Err(e) => return Err(io_err(&exe_path, &e)),
    }
    check_symlink_contained(&exe_path, &canonical_root, &mut warnings)?;
    let exe_meta = fs::metadata(&exe_path).map_err(|e| io_err(&exe_path, &e))?;
    if !exe_meta.is_file() {
        return Err(BundleError::ExecutableNotFile { path: exe_path });
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if exe_meta.permissions().mode() & 0o111 == 0 {
            warnings.push(format!("{} has no execute bit set", exe_path.display()));
        }
    }
    if !sniff_macho(&exe_path) {
        warnings.push(format!(
            "{} does not start with a Mach-O magic (script launcher?)",
            exe_path.display()
        ));
    }

    Ok(AppBundle {
        root: root.to_path_buf(),
        info_plist_path: plist_path,
        info,
        executable_path: exe_path,
        warnings,
    })
}

// ---------------------------------------------------------------------
// Classification
// ---------------------------------------------------------------------

fn has_ext(path: &Path, ext: &str) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .map(|e| e.eq_ignore_ascii_case(ext))
        .unwrap_or(false)
}

fn read_head(path: &Path, n: usize) -> Vec<u8> {
    let mut buf = vec![0u8; n];
    match fs::File::open(path).and_then(|mut f| f.read(&mut buf)) {
        Ok(read) => {
            buf.truncate(read);
            buf
        }
        Err(_) => Vec::new(),
    }
}

/// Mach-O magics (thin 32/64, both endians, fat, fat64) as raw bytes.
pub fn is_macho_magic(head: &[u8]) -> bool {
    if head.len() < 4 {
        return false;
    }
    matches!(
        &head[..4],
        [0xcf, 0xfa, 0xed, 0xfe] // thin64 LE
            | [0xfe, 0xed, 0xfa, 0xcf] // thin64 BE
            | [0xce, 0xfa, 0xed, 0xfe] // thin32 LE
            | [0xfe, 0xed, 0xfa, 0xce] // thin32 BE
            | [0xca, 0xfe, 0xba, 0xbe] // fat
            | [0xbe, 0xba, 0xfe, 0xca] // fat, byte-swapped
            | [0xca, 0xfe, 0xba, 0xbf] // fat64
            | [0xbf, 0xba, 0xfe, 0xca] // fat64, byte-swapped
    )
}

fn sniff_macho(path: &Path) -> bool {
    is_macho_magic(&read_head(path, 4))
}

/// Modern flat `.pkg` files are xar archives: magic `xar!`.
fn sniff_xar(path: &Path) -> bool {
    read_head(path, 4) == b"xar!"
}

/// UDIF `.dmg` files end with a 512-byte trailer starting `koly`.
fn sniff_dmg_trailer(path: &Path) -> bool {
    let Ok(mut f) = fs::File::open(path) else {
        return false;
    };
    let Ok(len) = f.metadata().map(|m| m.len()) else {
        return false;
    };
    if len < 512 || f.seek(SeekFrom::End(-512)).is_err() {
        return false;
    }
    let mut buf = [0u8; 4];
    f.read_exact(&mut buf).is_ok() && &buf == b"koly"
}

/// Classification result: kind plus the evidence for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Classification {
    pub kind: BundleKind,
    pub evidence: String,
}

/// Classify by extension first (`.app`/`.pkg`/`.mpkg`/`.dmg`,
/// case-insensitive), then by Mach-O magic for plain binaries.
/// Extension wins over magic: a `.pkg` is a pkg even if its payload
/// would sniff as something else.
pub fn classify(path: &Path) -> Classification {
    let is_dir = fs::metadata(path).map(|m| m.is_dir()).unwrap_or(false);
    for (ext, kind) in [
        ("app", BundleKind::App),
        ("mpkg", BundleKind::Mpkg),
        ("pkg", BundleKind::Pkg),
        ("dmg", BundleKind::Dmg),
    ] {
        if has_ext(path, ext) {
            let evidence = match kind {
                BundleKind::App if !is_dir => ".app extension but not a directory".to_string(),
                BundleKind::Pkg if is_dir => ".pkg bundle directory (legacy installer)".to_string(),
                BundleKind::Pkg if sniff_xar(path) => {
                    ".pkg extension, xar archive magic".to_string()
                }
                BundleKind::Pkg => ".pkg extension, no xar magic".to_string(),
                BundleKind::Dmg if sniff_dmg_trailer(path) => {
                    ".dmg extension, UDIF koly trailer".to_string()
                }
                BundleKind::Dmg => ".dmg extension, no UDIF koly trailer".to_string(),
                _ => format!(".{ext} extension"),
            };
            return Classification { kind, evidence };
        }
    }
    if !is_dir && sniff_macho(path) {
        return Classification {
            kind: BundleKind::MachO,
            evidence: "Mach-O magic".to_string(),
        };
    }
    Classification {
        kind: BundleKind::Unknown,
        evidence: "no bundle extension, no Mach-O magic".to_string(),
    }
}

// ---------------------------------------------------------------------
// Plan
// ---------------------------------------------------------------------

/// What to do with a path, as data. `to_json` is the wire form;
/// `Ready` plans carry the executable to hand to the Darling planner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundlePlan {
    pub kind: BundleKind,
    pub status: PlanStatus,
    /// `launch-executable-via-darling` | `launch-via-darling` |
    /// `inspect-only` | `extract-then-replan` | `none`
    pub action: &'static str,
    pub input: PathBuf,
    pub executable: Option<PathBuf>,
    pub info: Option<InfoPlist>,
    pub evidence: String,
    pub warnings: Vec<String>,
    pub reason: Option<String>,
}

impl BundlePlan {
    pub fn to_json(&self) -> String {
        let warnings: Vec<String> = self.warnings.iter().map(|w| json_str(w)).collect();
        format!(
            "{{\"kind\":{},\"status\":{},\"action\":{},\"input\":{},\"executable\":{},\"info\":{},\"evidence\":{},\"warnings\":[{}],\"reason\":{}}}",
            json_str(self.kind.as_str()),
            json_str(self.status.as_str()),
            json_str(self.action),
            json_str(&self.input.display().to_string()),
            opt_path_json(&self.executable),
            self.info
                .as_ref()
                .map(|i| i.to_json())
                .unwrap_or_else(|| "null".to_string()),
            json_str(&self.evidence),
            warnings.join(","),
            opt_json(&self.reason),
        )
    }
}

/// Build a plan for any path. Never fails: malformed/unsafe input is
/// an `Invalid` plan with a reason, unsupported kinds say so plainly.
pub fn plan_path(path: &Path) -> BundlePlan {
    let c = classify(path);
    let base = |status, action, warnings, reason| BundlePlan {
        kind: c.kind,
        status,
        action,
        input: path.to_path_buf(),
        executable: None,
        info: None,
        evidence: c.evidence.clone(),
        warnings,
        reason,
    };
    match c.kind {
        BundleKind::App => match resolve_app(path) {
            Ok(app) => BundlePlan {
                kind: c.kind,
                status: PlanStatus::Ready,
                action: "launch-executable-via-darling",
                input: path.to_path_buf(),
                executable: Some(app.executable_path),
                info: Some(app.info),
                evidence: c.evidence,
                warnings: app.warnings,
                reason: None,
            },
            Err(e) => base(
                PlanStatus::Invalid,
                "none",
                Vec::new(),
                Some(e.to_string()),
            ),
        },
        BundleKind::MachO => {
            let mut plan = base(PlanStatus::Ready, "launch-via-darling", Vec::new(), None);
            plan.executable = Some(path.to_path_buf());
            plan
        }
        BundleKind::Pkg => base(
            PlanStatus::Limited,
            "inspect-only",
            vec![
                "pkg payload extraction, signature/receipt handling, and installer scripts are not performed".to_string(),
                "extract with a xar tool, then re-plan the inner .app/Mach-O".to_string(),
            ],
            Some("flat .pkg installers are inspect-only in this engine".to_string()),
        ),
        BundleKind::Dmg => base(
            PlanStatus::Limited,
            "extract-then-replan",
            vec![
                "UDIF disk images are not mounted or extracted by std-only code (compression/encryption)".to_string(),
                "extract the image with a dmg tool, then re-plan the inner .app".to_string(),
            ],
            Some(".dmg needs external extraction before planning".to_string()),
        ),
        BundleKind::Mpkg => base(
            PlanStatus::Unsupported,
            "none",
            Vec::new(),
            Some(
                "distribution metapackages (.mpkg) are unsupported: component choices and installer scripts are not attempted"
                    .to_string(),
            ),
        ),
        BundleKind::Unknown => base(
            PlanStatus::Unsupported,
            "none",
            Vec::new(),
            Some("not an .app/.pkg/.mpkg/.dmg or Mach-O binary".to_string()),
        ),
    }
}

// ---------------------------------------------------------------------
// JSON helpers (own copy: module must stand alone under rustc --test;
// the integrator may dedupe against lib.rs::json_str)
// ---------------------------------------------------------------------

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

fn opt_json(v: &Option<String>) -> String {
    v.as_ref()
        .map(|s| json_str(s))
        .unwrap_or_else(|| "null".into())
}

fn opt_path_json(v: &Option<PathBuf>) -> String {
    v.as_ref()
        .map(|p| json_str(&p.display().to_string()))
        .unwrap_or_else(|| "null".into())
}

// ---------------------------------------------------------------------
// Tests (fixtures built in temp dirs; nothing read from the repo)
// ---------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static COUNTER: AtomicUsize = AtomicUsize::new(0);

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(label: &str) -> TempDir {
            let n = COUNTER.fetch_add(1, Ordering::SeqCst);
            let dir = std::env::temp_dir().join(format!(
                "engine-darling-bundle-{}-{label}-{n}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            TempDir(dir)
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    const MACHO64: [u8; 32] = {
        let mut b = [0u8; 32];
        b[0] = 0xcf;
        b[1] = 0xfa;
        b[2] = 0xed;
        b[3] = 0xfe;
        b
    };

    fn plist_xml(exe: &str) -> String {
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CFBundleExecutable</key>
	<string>{exe}</string>
	<key>CFBundleName</key>
	<string>Widget</string>
	<key>CFBundleIdentifier</key>
	<string>com.example.Widget</string>
	<key>CFBundlePackageType</key>
	<string>APPL</string>
	<key>LSMinimumSystemVersion</key>
	<string>10.13</string>
	<key>NSPrincipalClass</key>
	<string>NSApplication</string>
	<key>CFBundleVersion</key>
	<string>42</string>
	<key>SomeNumber</key>
	<integer>7</integer>
	<key>SomeFlag</key>
	<true/>
</dict>
</plist>
"#
        )
    }

    /// Build `<tmp>/Widget.app` with the given plist executable name and
    /// a Mach-O file of that name in Contents/MacOS (unless suppressed).
    fn make_app(tmp: &TempDir, exe_name: &str, create_exe: bool) -> PathBuf {
        let app = tmp.path().join("Widget.app");
        let macos = app.join("Contents/MacOS");
        fs::create_dir_all(&macos).unwrap();
        fs::write(app.join("Contents/Info.plist"), plist_xml(exe_name)).unwrap();
        if create_exe {
            // Only write inside MacOS; traversal names are the point of
            // some tests and must not create files outside.
            if validate_executable_name(exe_name).is_ok() {
                fs::write(macos.join(exe_name), MACHO64).unwrap();
            }
        }
        app
    }

    // --- plist parsing ---

    #[test]
    fn parses_known_keys_and_ignores_others() {
        let info = parse_info_plist(plist_xml("Widget").as_bytes()).unwrap();
        assert_eq!(info.executable.as_deref(), Some("Widget"));
        assert_eq!(info.name.as_deref(), Some("Widget"));
        assert_eq!(info.identifier.as_deref(), Some("com.example.Widget"));
        assert_eq!(info.minimum_system_version.as_deref(), Some("10.13"));
        assert_eq!(info.principal_class.as_deref(), Some("NSApplication"));
        assert_eq!(info.package_type.as_deref(), Some("APPL"));
    }

    #[test]
    fn decodes_entities_cdata_and_numeric_refs() {
        let xml = "<plist><dict>\
            <key>CFBundleName</key><string>Tom &amp; Jerry &lt;3 &#65;&#x42;</string>\
            <key>CFBundleExecutable</key><string><![CDATA[A&B]]></string>\
            </dict></plist>";
        let info = parse_info_plist(xml.as_bytes()).unwrap();
        assert_eq!(info.name.as_deref(), Some("Tom & Jerry <3 AB"));
        assert_eq!(info.executable.as_deref(), Some("A&B"));
    }

    #[test]
    fn nested_dict_keys_do_not_leak() {
        let xml = "<plist><dict>\
            <key>Nested</key><dict><key>CFBundleExecutable</key><string>Evil</string></dict>\
            <key>List</key><array><string>x</string><dict><key>CFBundleName</key><string>Evil</string></dict></array>\
            <key>CFBundleExecutable</key><string>Real</string>\
            </dict></plist>";
        let info = parse_info_plist(xml.as_bytes()).unwrap();
        assert_eq!(info.executable.as_deref(), Some("Real"));
        assert_eq!(info.name, None);
    }

    #[test]
    fn duplicate_key_first_wins() {
        let xml = "<plist><dict>\
            <key>CFBundleExecutable</key><string>First</string>\
            <key>CFBundleExecutable</key><string>Second</string>\
            </dict></plist>";
        assert_eq!(
            parse_info_plist(xml.as_bytes())
                .unwrap()
                .executable
                .as_deref(),
            Some("First")
        );
    }

    #[test]
    fn known_key_with_non_string_value_errors() {
        let xml = "<plist><dict><key>CFBundleExecutable</key><integer>3</integer></dict></plist>";
        assert!(matches!(
            parse_info_plist(xml.as_bytes()),
            Err(BundleError::PlistParse { .. })
        ));
    }

    #[test]
    fn binary_plist_rejected_honestly() {
        let mut b = b"bplist00".to_vec();
        b.extend_from_slice(&[0u8; 32]);
        assert!(matches!(
            parse_info_plist(&b),
            Err(BundleError::BinaryPlist { .. })
        ));
    }

    #[test]
    fn garbage_and_truncated_plists_error() {
        assert!(parse_info_plist(b"hello").is_err());
        assert!(parse_info_plist(b"<plist><dict><key>CFBundleName</key>").is_err());
        assert!(parse_info_plist(
            b"<plist><dict><key>X</key><string>&bogus;</string></dict></plist>"
        )
        .is_err());
        assert!(parse_info_plist(&vec![b'x'; MAX_PLIST_BYTES + 1]).is_err());
    }

    #[test]
    fn empty_dict_and_empty_string() {
        assert_eq!(
            parse_info_plist(b"<plist><dict/></plist>").unwrap(),
            InfoPlist::default()
        );
        let xml = "<plist><dict><key>CFBundleName</key><string/></dict></plist>";
        assert_eq!(
            parse_info_plist(xml.as_bytes()).unwrap().name.as_deref(),
            Some("")
        );
    }

    // --- executable-name safety ---

    #[test]
    fn unsafe_executable_names_rejected() {
        for name in [
            "",
            ".",
            "..",
            "../evil",
            "../../etc/passwd",
            "sub/evil",
            "/etc/passwd",
            "a\\b",
            " padded",
            "padded ",
            "a\u{0}b",
            "a\nb",
        ] {
            assert!(
                matches!(
                    validate_executable_name(name),
                    Err(BundleError::UnsafeExecutableName { .. })
                ),
                "{name:?} must be rejected"
            );
        }
        for name in ["Widget", "My App", "widget-2.0_beta"] {
            assert!(validate_executable_name(name).is_ok(), "{name:?}");
        }
    }

    // --- .app resolution ---

    #[test]
    fn resolves_app_to_macos_executable() {
        let tmp = TempDir::new("resolve");
        let app = make_app(&tmp, "Widget", true);
        let resolved = resolve_app(&app).unwrap();
        assert_eq!(resolved.executable_path, app.join("Contents/MacOS/Widget"));
        assert_eq!(
            resolved.info.identifier.as_deref(),
            Some("com.example.Widget")
        );
        assert!(
            resolved.warnings.iter().all(|w| !w.contains("Mach-O")),
            "warnings: {:?}",
            resolved.warnings
        );
    }

    #[test]
    fn app_with_space_in_executable_name_resolves() {
        let tmp = TempDir::new("space");
        let app = make_app(&tmp, "My App", true);
        assert_eq!(
            resolve_app(&app).unwrap().executable_path,
            app.join("Contents/MacOS/My App")
        );
    }

    #[test]
    fn traversal_executable_name_refused_even_if_file_exists() {
        let tmp = TempDir::new("traversal");
        // A real file where ../ would land, so only the name check saves us.
        fs::write(tmp.path().join("evil"), MACHO64).unwrap();
        let app = make_app(&tmp, "../../evil", false);
        assert!(matches!(
            resolve_app(&app),
            Err(BundleError::UnsafeExecutableName { .. })
        ));
        let plan = plan_path(&app);
        assert_eq!(plan.status, PlanStatus::Invalid);
        assert_eq!(plan.executable, None);
    }

    #[test]
    fn missing_plist_missing_key_missing_exe() {
        let tmp = TempDir::new("missing");
        let bare = tmp.path().join("Bare.app");
        fs::create_dir_all(bare.join("Contents/MacOS")).unwrap();
        assert!(matches!(
            resolve_app(&bare),
            Err(BundleError::MissingInfoPlist { .. })
        ));

        let app = make_app(&tmp, "Ghost", false);
        assert!(matches!(
            resolve_app(&app),
            Err(BundleError::ExecutableMissing { .. })
        ));

        let nokey = tmp.path().join("NoKey.app");
        fs::create_dir_all(nokey.join("Contents/MacOS")).unwrap();
        fs::write(
            nokey.join("Contents/Info.plist"),
            "<plist><dict><key>CFBundleName</key><string>X</string></dict></plist>",
        )
        .unwrap();
        assert!(matches!(
            resolve_app(&nokey),
            Err(BundleError::MissingExecutableKey)
        ));
    }

    #[test]
    fn non_app_and_app_file_refused() {
        let tmp = TempDir::new("notapp");
        let dir = tmp.path().join("PlainDir");
        fs::create_dir_all(&dir).unwrap();
        assert!(matches!(resolve_app(&dir), Err(BundleError::NotApp { .. })));
        let file_app = tmp.path().join("File.app");
        fs::write(&file_app, MACHO64).unwrap();
        assert!(matches!(
            resolve_app(&file_app),
            Err(BundleError::NotApp { .. })
        ));
        assert_eq!(plan_path(&file_app).status, PlanStatus::Invalid);
    }

    #[cfg(unix)]
    #[test]
    fn symlink_escaping_bundle_refused_in_bundle_symlink_warned() {
        let tmp = TempDir::new("symlink");
        let outside = tmp.path().join("outside-bin");
        fs::write(&outside, MACHO64).unwrap();

        let app = make_app(&tmp, "Widget", false);
        std::os::unix::fs::symlink(&outside, app.join("Contents/MacOS/Widget")).unwrap();
        assert!(matches!(
            resolve_app(&app),
            Err(BundleError::SymlinkEscape { .. })
        ));

        // In-bundle symlink (versioned binary pattern) is allowed + warned.
        let tmp2 = TempDir::new("symlink-in");
        let app2 = make_app(&tmp2, "Widget", false);
        fs::write(app2.join("Contents/MacOS/Widget-1.0"), MACHO64).unwrap();
        std::os::unix::fs::symlink("Widget-1.0", app2.join("Contents/MacOS/Widget")).unwrap();
        let resolved = resolve_app(&app2).unwrap();
        assert!(
            resolved.warnings.iter().any(|w| w.contains("symlink")),
            "warnings: {:?}",
            resolved.warnings
        );
    }

    #[cfg(unix)]
    #[test]
    fn macos_dir_symlink_escape_refused() {
        let tmp = TempDir::new("macos-symlink");
        let app = tmp.path().join("Widget.app");
        fs::create_dir_all(app.join("Contents")).unwrap();
        fs::write(app.join("Contents/Info.plist"), plist_xml("Widget")).unwrap();
        let elsewhere = tmp.path().join("elsewhere");
        fs::create_dir_all(&elsewhere).unwrap();
        fs::write(elsewhere.join("Widget"), MACHO64).unwrap();
        std::os::unix::fs::symlink(&elsewhere, app.join("Contents/MacOS")).unwrap();
        assert!(matches!(
            resolve_app(&app),
            Err(BundleError::SymlinkEscape { .. })
        ));
    }

    #[test]
    fn script_launcher_and_odd_metadata_warn_not_fail() {
        let tmp = TempDir::new("warn");
        let app = tmp.path().join("Widget.app");
        fs::create_dir_all(app.join("Contents/MacOS")).unwrap();
        fs::write(
            app.join("Contents/Info.plist"),
            "<plist><dict>\
             <key>CFBundleExecutable</key><string>run.sh</string>\
             <key>CFBundleIdentifier</key><string>not reverse dns!</string>\
             <key>LSMinimumSystemVersion</key><string>banana</string>\
             <key>CFBundlePackageType</key><string>FMWK</string>\
             </dict></plist>",
        )
        .unwrap();
        fs::write(app.join("Contents/MacOS/run.sh"), b"#!/bin/sh\n").unwrap();
        let resolved = resolve_app(&app).unwrap();
        let joined = resolved.warnings.join("\n");
        assert!(joined.contains("Mach-O"), "{joined}");
        assert!(joined.contains("reverse-DNS"), "{joined}");
        assert!(joined.contains("dotted version"), "{joined}");
        assert!(joined.contains("FMWK"), "{joined}");
    }

    // --- classification + plans ---

    #[test]
    fn classifies_all_kinds() {
        let tmp = TempDir::new("classify");
        let app = make_app(&tmp, "Widget", true);
        assert_eq!(classify(&app).kind, BundleKind::App);

        let macho = tmp.path().join("plain-bin");
        fs::write(&macho, MACHO64).unwrap();
        assert_eq!(classify(&macho).kind, BundleKind::MachO);

        let fat = tmp.path().join("fat-bin");
        fs::write(&fat, [0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 1]).unwrap();
        assert_eq!(classify(&fat).kind, BundleKind::MachO);

        let text = tmp.path().join("readme.txt");
        fs::write(&text, b"hi").unwrap();
        assert_eq!(classify(&text).kind, BundleKind::Unknown);

        // Case-insensitive extensions.
        let upper = tmp.path().join("Thing.APP");
        fs::create_dir_all(&upper).unwrap();
        assert_eq!(classify(&upper).kind, BundleKind::App);
    }

    #[test]
    fn pkg_is_limited_inspect_only_with_xar_evidence() {
        let tmp = TempDir::new("pkg");
        let pkg = tmp.path().join("Widget.pkg");
        let mut bytes = b"xar!".to_vec();
        bytes.extend_from_slice(&[0u8; 64]);
        fs::write(&pkg, bytes).unwrap();
        let plan = plan_path(&pkg);
        assert_eq!(plan.kind, BundleKind::Pkg);
        assert_eq!(plan.status, PlanStatus::Limited);
        assert_eq!(plan.action, "inspect-only");
        assert_eq!(plan.executable, None);
        assert!(plan.evidence.contains("xar"), "{}", plan.evidence);
        assert!(plan
            .warnings
            .iter()
            .any(|w| w.contains("installer scripts")));
        let json = plan.to_json();
        assert!(json.contains("\"kind\":\"pkg\""), "{json}");
        assert!(json.contains("\"status\":\"limited\""), "{json}");
    }

    #[test]
    fn mpkg_is_unsupported_honestly() {
        let tmp = TempDir::new("mpkg");
        let mpkg = tmp.path().join("Suite.mpkg");
        fs::create_dir_all(mpkg.join("Contents")).unwrap();
        let plan = plan_path(&mpkg);
        assert_eq!(plan.kind, BundleKind::Mpkg);
        assert_eq!(plan.status, PlanStatus::Unsupported);
        assert_eq!(plan.action, "none");
        assert!(plan.reason.as_deref().unwrap().contains("unsupported"));
    }

    #[test]
    fn dmg_is_limited_extract_then_replan() {
        let tmp = TempDir::new("dmg");
        let dmg = tmp.path().join("Widget.dmg");
        let mut bytes = vec![0u8; 1024];
        bytes[512..516].copy_from_slice(b"koly");
        fs::write(&dmg, bytes).unwrap();
        let plan = plan_path(&dmg);
        assert_eq!(plan.kind, BundleKind::Dmg);
        assert_eq!(plan.status, PlanStatus::Limited);
        assert_eq!(plan.action, "extract-then-replan");
        assert!(plan.evidence.contains("koly"), "{}", plan.evidence);
    }

    #[test]
    fn app_and_macho_plans_are_ready_with_json() {
        let tmp = TempDir::new("ready");
        let app = make_app(&tmp, "Widget", true);
        let plan = plan_path(&app);
        assert_eq!(plan.status, PlanStatus::Ready);
        assert_eq!(plan.action, "launch-executable-via-darling");
        assert_eq!(
            plan.executable.as_deref(),
            Some(app.join("Contents/MacOS/Widget").as_path())
        );
        let json = plan.to_json();
        assert!(json.contains("\"kind\":\"app\""), "{json}");
        assert!(
            json.contains("\"identifier\":\"com.example.Widget\""),
            "{json}"
        );
        assert!(
            json.contains("\"minimum_system_version\":\"10.13\""),
            "{json}"
        );
        assert!(
            json.contains("\"principal_class\":\"NSApplication\""),
            "{json}"
        );
        assert!(json.contains("\"reason\":null"), "{json}");

        let macho = tmp.path().join("tool");
        fs::write(&macho, MACHO64).unwrap();
        let plan = plan_path(&macho);
        assert_eq!(plan.kind, BundleKind::MachO);
        assert_eq!(plan.status, PlanStatus::Ready);
        assert_eq!(plan.executable.as_deref(), Some(macho.as_path()));
    }

    #[test]
    fn unknown_plan_is_unsupported_and_json_escapes() {
        let tmp = TempDir::new("unknown");
        let weird = tmp.path().join("we\"ird\\name.bin");
        fs::write(&weird, b"nope").unwrap();
        let plan = plan_path(&weird);
        assert_eq!(plan.status, PlanStatus::Unsupported);
        let json = plan.to_json();
        assert!(json.contains("we\\\"ird\\\\name.bin"), "{json}");
        assert!(!json.contains("we\"ird"), "{json}");
    }
}
