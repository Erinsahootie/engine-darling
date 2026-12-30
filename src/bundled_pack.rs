//! Bundled-libs packaging for Darling GUI compatibility: manifest,
//! verification, and a (non-mutating) pack plan.
//!
//! Why: Darling binaries are linked against the sonames of the machine
//! that built them (FFmpeg `libavcodec.so.NN`, `libjpeg.so.NN`, …).
//! Debian Trixie ships its own majors, so the exact libraries Darling
//! was built against are shipped in a bundled directory placed first
//! on `LD_LIBRARY_PATH` for the Darling child only (see `host_libs`).
//! This module is the packaging half of that story: it describes
//! *exactly* what is in the bundle (soname, origin package + version,
//! license, SHA-256, size), verifies a bundled directory against that
//! description, and plans how a staging directory becomes a bundle.
//!
//! Hard rules:
//! - Std-only, no dependencies (crate policy). SHA-256 is implemented
//!   here from FIPS 180-4; it is for integrity/provenance of files we
//!   ship, not a general crypto library.
//! - **Nothing here mutates the filesystem.** [`plan_pack`] returns a
//!   sorted copy list + manifest for a caller/script to execute;
//!   [`verify_bundled_dir`] only reads. Extraction/copying lives in
//!   `scripts/package-bundled-libs.sh` (dry-run by default).
//! - **Refuse, don't guess.** Symlinks, path traversal, non-`.so`
//!   files, duplicate sonames, and missing/unknown licenses are all
//!   hard errors in a pack plan and findings in a verification. A
//!   bundle whose provenance is unclear must not ship.
//! - The bundled directory is *flat*: one real file per soname, plus
//!   optionally [`MANIFEST_FILENAME`]. Soname symlinks from a `.deb`
//!   (`libfoo.so.1 -> libfoo.so.1.2.3`) are materialised as real files
//!   by the packaging script before they reach staging, so a symlink
//!   found here means somebody bypassed the recipe.
//!
//! Manifest text format (schema 1), tab-separated so license
//! expressions may contain spaces:
//! ```text
//! # universal-darling-bundled-libs manifest
//! schema<TAB>1
//! darling-version<TAB>0.1.20260201
//! file<TAB>libavcodec.so.60<TAB>libavcodec60<TAB>7:6.1.1-3<TAB>LGPL-2.1-or-later<TAB><64 hex><TAB>1234567
//! ```
//! Blank lines and `#` comments are ignored on parse; rendering is
//! canonical (entries sorted by soname, one trailing newline).
//!
//! Integration sketch (parent wires `pub mod bundled_pack;`):
//! ```ignore
//! let manifest = bundled_pack::Manifest::parse(&text)?;
//! let report = bundled_pack::verify_bundled_dir(dir, &manifest)?;
//! if !report.ok() { /* embed report.to_json(), warn, do not launch */ }
//! ```

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};

/// Only manifest schema this module reads/writes.
pub const MANIFEST_SCHEMA: u32 = 1;
/// Conventional manifest filename inside a bundled directory. It is
/// the one non-library file [`verify_bundled_dir`] does not call
/// "extra".
pub const MANIFEST_FILENAME: &str = "bundled-libs.manifest";

// ---------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PackError {
    /// Malformed manifest / metadata. `line` is 1-based, 0 = whole input.
    Invalid { line: usize, message: String },
    /// Same soname seen twice where uniqueness is required.
    DuplicateSoname(String),
    /// A staged library has no metadata entry, or its license is
    /// empty/unknown. Bundling without provenance is refused.
    MissingLicense(String),
    /// Symlink found where only real files are allowed.
    SymlinkRefused(PathBuf),
    /// Path would escape its root (`..`, absolute, …).
    TraversalRefused(String),
    /// Staged file that is not a versioned/unversioned `.so` name.
    NonLibraryFile(PathBuf),
    /// Filesystem read failure.
    Io { path: PathBuf, message: String },
}

impl PackError {
    fn invalid(message: impl Into<String>) -> PackError {
        PackError::Invalid {
            line: 0,
            message: message.into(),
        }
    }
    fn invalid_at(line: usize, message: impl Into<String>) -> PackError {
        PackError::Invalid {
            line,
            message: message.into(),
        }
    }
    fn io(path: &Path, e: &io::Error) -> PackError {
        PackError::Io {
            path: path.to_path_buf(),
            message: e.to_string(),
        }
    }
}

impl fmt::Display for PackError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PackError::Invalid { line: 0, message } => write!(f, "invalid: {message}"),
            PackError::Invalid { line, message } => {
                write!(f, "invalid at line {line}: {message}")
            }
            PackError::DuplicateSoname(s) => write!(f, "duplicate soname: {s}"),
            PackError::MissingLicense(s) => {
                write!(f, "missing/unknown license or metadata for: {s}")
            }
            PackError::SymlinkRefused(p) => write!(f, "symlink refused: {}", p.display()),
            PackError::TraversalRefused(p) => write!(f, "path traversal refused: {p}"),
            PackError::NonLibraryFile(p) => {
                write!(f, "non-.so file refused in staging: {}", p.display())
            }
            PackError::Io { path, message } => {
                write!(f, "io error at {}: {message}", path.display())
            }
        }
    }
}

impl std::error::Error for PackError {}

pub type PackResult<T> = Result<T, PackError>;

// ---------------------------------------------------------------------
// SHA-256 (FIPS 180-4), std-only
// ---------------------------------------------------------------------

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// Streaming SHA-256 hasher.
#[derive(Debug, Clone)]
pub struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha256 {
    pub fn new() -> Sha256 {
        Sha256 {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
                0x5be0cd19,
            ],
            buf: [0u8; 64],
            buf_len: 0,
            total_len: 0,
        }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                self.compress(&block);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let mut block = [0u8; 64];
            block.copy_from_slice(&data[..64]);
            self.compress(&block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    pub fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_len.wrapping_mul(8);
        // Padding: 0x80, zeros, then 64-bit big-endian bit length,
        // without letting padding bytes count into total_len again.
        let mut pad = [0u8; 72];
        pad[0] = 0x80;
        let pad_len = if self.buf_len < 56 {
            56 - self.buf_len
        } else {
            120 - self.buf_len
        };
        pad[pad_len..pad_len + 8].copy_from_slice(&bit_len.to_be_bytes());
        // Feed padding through the buffer machinery manually.
        let mut rest = &pad[..pad_len + 8];
        while !rest.is_empty() {
            let take = (64 - self.buf_len).min(rest.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&rest[..take]);
            self.buf_len += take;
            rest = &rest[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                self.compress(&block);
                self.buf_len = 0;
            }
        }
        let mut out = [0u8; 32];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    pub fn finalize_hex(self) -> String {
        to_hex(&self.finalize())
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ (!e & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (slot, v) in self.state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            *slot = slot.wrapping_add(v);
        }
    }
}

pub fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0xf) as usize] as char);
    }
    s
}

/// One-shot SHA-256 of `data`, lowercase hex.
pub fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize_hex()
}

/// Streaming SHA-256 of a file's contents, lowercase hex. Follows
/// symlinks (callers that must refuse them check first, as
/// [`verify_bundled_dir`] and [`plan_pack`] do).
pub fn sha256_file_hex(path: &Path) -> PackResult<String> {
    let mut file = fs::File::open(path).map_err(|e| PackError::io(path, &e))?;
    let mut hasher = Sha256::new();
    let mut chunk = [0u8; 8192];
    loop {
        let n = file.read(&mut chunk).map_err(|e| PackError::io(path, &e))?;
        if n == 0 {
            break;
        }
        hasher.update(&chunk[..n]);
    }
    Ok(hasher.finalize_hex())
}

/// True iff `s` is exactly 64 lowercase/uppercase hex characters.
pub fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

// ---------------------------------------------------------------------
// Name / field validation
// ---------------------------------------------------------------------

/// True iff `name` is a bare shared-library filename:
/// `<base>.so` or `<base>.so.N[.N…]` with a sane base
/// (`libavcodec.so.60`, `libstdc++.so.6`, `ld-linux-x86-64.so.2`).
/// Paths, hidden names, `.so.bak`, and non-numeric suffixes fail.
pub fn is_valid_soname(name: &str) -> bool {
    if name.is_empty()
        || name.starts_with('.')
        || name.starts_with('-')
        || name.contains('/')
        || name.contains('\\')
        || name.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return false;
    }
    let Some(idx) = name.find(".so") else {
        return false;
    };
    let base = &name[..idx];
    let rest = &name[idx + 3..];
    if base.is_empty()
        || base.contains("..")
        || !base
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '+' | '.'))
    {
        return false;
    }
    if rest.is_empty() {
        return true;
    }
    let Some(version) = rest.strip_prefix('.') else {
        return false;
    };
    !version.is_empty()
        && version
            .split('.')
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
}

/// Validate a relative path that must stay inside its root: no
/// absolute paths, no `..`, no root/prefix components, no empty or
/// `.` components. Returns the path unchanged on success.
pub fn validate_relative_path(path: &Path) -> PackResult<&Path> {
    if path.as_os_str().is_empty() {
        return Err(PackError::TraversalRefused("(empty path)".to_string()));
    }
    for component in path.components() {
        match component {
            Component::Normal(_) => {}
            _ => return Err(PackError::TraversalRefused(path.display().to_string())),
        }
    }
    Ok(path)
}

/// Package / version / darling-version token: non-empty, no
/// whitespace, control characters, tabs, or `#` (comment marker).
fn validate_token(field: &str, value: &str) -> PackResult<()> {
    if value.is_empty()
        || value
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '#')
    {
        return Err(PackError::invalid(format!(
            "{field} must be a non-empty token without whitespace: {value:?}"
        )));
    }
    Ok(())
}

/// License is required and must say something real. SPDX expressions
/// with spaces (`LGPL-2.1-or-later AND GPL-2.0-or-later`) are fine;
/// empty / `unknown` / `none` / `NOASSERTION` are not provenance.
pub fn validate_license(soname: &str, license: &str) -> PackResult<()> {
    let trimmed = license.trim();
    if trimmed.is_empty()
        || license.chars().any(|c| c.is_control())
        || matches!(
            trimmed.to_ascii_lowercase().as_str(),
            "unknown" | "none" | "n/a" | "noassertion" | "?"
        )
    {
        return Err(PackError::MissingLicense(soname.to_string()));
    }
    Ok(())
}

// ---------------------------------------------------------------------
// Manifest
// ---------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestEntry {
    pub soname: String,
    /// Origin package, e.g. Debian `libavcodec60`.
    pub package: String,
    /// Origin package version, e.g. `7:6.1.1-3`.
    pub version: String,
    /// SPDX license id/expression, e.g. `LGPL-2.1-or-later`.
    pub license: String,
    /// Lowercase hex SHA-256 of the bundled file.
    pub sha256: String,
    pub size: u64,
}

impl ManifestEntry {
    pub fn validate(&self) -> PackResult<()> {
        if !is_valid_soname(&self.soname) {
            return Err(PackError::invalid(format!("bad soname: {:?}", self.soname)));
        }
        validate_token("package", &self.package)?;
        validate_token("version", &self.version)?;
        validate_license(&self.soname, &self.license)?;
        if !is_valid_sha256_hex(&self.sha256) {
            return Err(PackError::invalid(format!(
                "bad sha256 for {}: {:?}",
                self.soname, self.sha256
            )));
        }
        Ok(())
    }

    pub fn to_json(&self) -> String {
        format!(
            "{{\"soname\":{},\"package\":{},\"version\":{},\"license\":{},\"sha256\":{},\"size\":{}}}",
            json_string(&self.soname),
            json_string(&self.package),
            json_string(&self.version),
            json_string(&self.license),
            json_string(&self.sha256),
            self.size
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    pub schema: u32,
    pub darling_version: String,
    /// Sorted by soname when built via [`Manifest::new`] / parse.
    pub entries: Vec<ManifestEntry>,
}

impl Manifest {
    /// Build a validated manifest: entries are sorted by soname,
    /// duplicates and bad fields are refused.
    pub fn new(darling_version: &str, mut entries: Vec<ManifestEntry>) -> PackResult<Manifest> {
        validate_token("darling-version", darling_version)?;
        entries.sort_by(|a, b| a.soname.cmp(&b.soname));
        let mut seen = BTreeSet::new();
        for entry in &entries {
            entry.validate()?;
            if !seen.insert(entry.soname.clone()) {
                return Err(PackError::DuplicateSoname(entry.soname.clone()));
            }
        }
        Ok(Manifest {
            schema: MANIFEST_SCHEMA,
            darling_version: darling_version.to_string(),
            entries,
        })
    }

    pub fn entry(&self, soname: &str) -> Option<&ManifestEntry> {
        self.entries.iter().find(|e| e.soname == soname)
    }

    pub fn total_bytes(&self) -> u64 {
        self.entries.iter().map(|e| e.size).sum()
    }

    /// Canonical text rendering (see module docs for the format).
    pub fn render(&self) -> String {
        let mut entries: Vec<&ManifestEntry> = self.entries.iter().collect();
        entries.sort_by(|a, b| a.soname.cmp(&b.soname));
        let mut out = String::new();
        out.push_str("# universal-darling-bundled-libs manifest\n");
        out.push_str(&format!("schema\t{}\n", self.schema));
        out.push_str(&format!("darling-version\t{}\n", self.darling_version));
        for e in entries {
            out.push_str(&format!(
                "file\t{}\t{}\t{}\t{}\t{}\t{}\n",
                e.soname,
                e.package,
                e.version,
                e.license.trim(),
                e.sha256.to_ascii_lowercase(),
                e.size
            ));
        }
        out
    }

    /// Parse manifest text. Strict: unknown keys, duplicate
    /// schema/darling-version/soname, wrong schema, missing fields,
    /// bad soname/hash/size, and missing license are all errors with
    /// a 1-based line number.
    pub fn parse(text: &str) -> PackResult<Manifest> {
        let mut schema: Option<u32> = None;
        let mut darling_version: Option<String> = None;
        let mut entries: Vec<ManifestEntry> = Vec::new();
        let mut seen = BTreeSet::new();

        for (i, raw_line) in text.lines().enumerate() {
            let line_no = i + 1;
            let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
            if line.trim().is_empty() || line.starts_with('#') {
                continue;
            }
            let fields: Vec<&str> = line.split('\t').collect();
            match fields[0] {
                "schema" => {
                    if fields.len() != 2 {
                        return Err(PackError::invalid_at(line_no, "schema needs 1 value"));
                    }
                    if schema.is_some() {
                        return Err(PackError::invalid_at(line_no, "duplicate schema"));
                    }
                    let v: u32 = fields[1].parse().map_err(|_| {
                        PackError::invalid_at(line_no, format!("bad schema: {:?}", fields[1]))
                    })?;
                    if v != MANIFEST_SCHEMA {
                        return Err(PackError::invalid_at(
                            line_no,
                            format!("unsupported schema {v}, expected {MANIFEST_SCHEMA}"),
                        ));
                    }
                    schema = Some(v);
                }
                "darling-version" => {
                    if fields.len() != 2 {
                        return Err(PackError::invalid_at(
                            line_no,
                            "darling-version needs 1 value",
                        ));
                    }
                    if darling_version.is_some() {
                        return Err(PackError::invalid_at(line_no, "duplicate darling-version"));
                    }
                    validate_token("darling-version", fields[1])
                        .map_err(|e| with_line(e, line_no))?;
                    darling_version = Some(fields[1].to_string());
                }
                "file" => {
                    if fields.len() != 7 {
                        return Err(PackError::invalid_at(
                            line_no,
                            format!(
                                "file needs 6 fields (soname package version license sha256 size), got {}",
                                fields.len() - 1
                            ),
                        ));
                    }
                    let size: u64 = fields[6].parse().map_err(|_| {
                        PackError::invalid_at(line_no, format!("bad size: {:?}", fields[6]))
                    })?;
                    let entry = ManifestEntry {
                        soname: fields[1].to_string(),
                        package: fields[2].to_string(),
                        version: fields[3].to_string(),
                        license: fields[4].to_string(),
                        sha256: fields[5].to_ascii_lowercase(),
                        size,
                    };
                    entry.validate().map_err(|e| with_line(e, line_no))?;
                    if !seen.insert(entry.soname.clone()) {
                        return Err(PackError::DuplicateSoname(entry.soname.clone()));
                    }
                    entries.push(entry);
                }
                other => {
                    return Err(PackError::invalid_at(
                        line_no,
                        format!("unknown manifest key: {other:?}"),
                    ));
                }
            }
        }
        if schema.is_none() {
            return Err(PackError::invalid("manifest missing schema"));
        }
        let darling_version = darling_version
            .ok_or_else(|| PackError::invalid("manifest missing darling-version"))?;
        entries.sort_by(|a, b| a.soname.cmp(&b.soname));
        Ok(Manifest {
            schema: MANIFEST_SCHEMA,
            darling_version,
            entries,
        })
    }

    pub fn to_json(&self) -> String {
        let entries: Vec<String> = self.entries.iter().map(|e| e.to_json()).collect();
        format!(
            "{{\"schema\":{},\"darling_version\":{},\"file_count\":{},\"total_bytes\":{},\"files\":[{}]}}",
            self.schema,
            json_string(&self.darling_version),
            self.entries.len(),
            self.total_bytes(),
            entries.join(",")
        )
    }
}

fn with_line(err: PackError, line: usize) -> PackError {
    match err {
        PackError::Invalid { line: 0, message } => PackError::Invalid { line, message },
        other => other,
    }
}

// ---------------------------------------------------------------------
// Verify a bundled directory against a manifest
// ---------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HashMismatch {
    pub soname: String,
    pub expected_sha256: String,
    pub actual_sha256: String,
    pub expected_size: u64,
    pub actual_size: u64,
}

/// Result of [`verify_bundled_dir`]. Every vec is sorted; `ok()` is
/// true only when all of them are empty.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyReport {
    pub dir: PathBuf,
    pub darling_version: String,
    /// Manifest entries whose file was present and hashed.
    pub checked: usize,
    pub missing: Vec<String>,
    /// Present but not in the manifest (manifest file itself exempt).
    pub extra: Vec<String>,
    pub hash_mismatch: Vec<HashMismatch>,
    /// Symlinks whose canonical target is outside the bundled dir
    /// (or unresolvable). These are the escape hazard.
    pub symlink_escape: Vec<String>,
    /// Symlinks pointing inside the bundle. Still not ok: the bundle
    /// must hold real files, or hashes describe some other file.
    pub symlink_inside: Vec<String>,
    /// Sonames listed more than once in the manifest (only possible
    /// for a hand-built manifest; parse/new refuse duplicates).
    pub duplicates: Vec<String>,
    /// Present but unreadable / not a regular file.
    pub unreadable: Vec<String>,
}

impl VerifyReport {
    pub fn ok(&self) -> bool {
        self.missing.is_empty()
            && self.extra.is_empty()
            && self.hash_mismatch.is_empty()
            && self.symlink_escape.is_empty()
            && self.symlink_inside.is_empty()
            && self.duplicates.is_empty()
            && self.unreadable.is_empty()
    }

    pub fn to_json(&self) -> String {
        let mismatches: Vec<String> = self
            .hash_mismatch
            .iter()
            .map(|m| {
                format!(
                    "{{\"soname\":{},\"expected_sha256\":{},\"actual_sha256\":{},\"expected_size\":{},\"actual_size\":{}}}",
                    json_string(&m.soname),
                    json_string(&m.expected_sha256),
                    json_string(&m.actual_sha256),
                    m.expected_size,
                    m.actual_size
                )
            })
            .collect();
        format!(
            "{{\"dir\":{},\"darling_version\":{},\"ok\":{},\"checked\":{},\"missing\":{},\"extra\":{},\"hash_mismatch\":[{}],\"symlink_escape\":{},\"symlink_inside\":{},\"duplicates\":{},\"unreadable\":{}}}",
            json_string(&self.dir.display().to_string()),
            json_string(&self.darling_version),
            self.ok(),
            self.checked,
            json_string_array(&self.missing),
            json_string_array(&self.extra),
            mismatches.join(","),
            json_string_array(&self.symlink_escape),
            json_string_array(&self.symlink_inside),
            json_string_array(&self.duplicates),
            json_string_array(&self.unreadable),
        )
    }
}

/// Verify the flat bundled directory `dir` against `manifest`.
/// Read-only. A missing/unreadable directory is an `Err`; everything
/// wrong *inside* an existing directory is a report finding.
pub fn verify_bundled_dir(dir: &Path, manifest: &Manifest) -> PackResult<VerifyReport> {
    let canonical_dir = fs::canonicalize(dir).map_err(|e| PackError::io(dir, &e))?;
    if !canonical_dir.is_dir() {
        return Err(PackError::invalid(format!(
            "bundled dir is not a directory: {}",
            dir.display()
        )));
    }

    // Manifest-side duplicates (hand-built manifests only).
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for e in &manifest.entries {
        *counts.entry(e.soname.as_str()).or_insert(0) += 1;
    }
    let duplicates: Vec<String> = counts
        .iter()
        .filter(|(_, &n)| n > 1)
        .map(|(s, _)| s.to_string())
        .collect();
    let expected: BTreeMap<&str, &ManifestEntry> = manifest
        .entries
        .iter()
        .map(|e| (e.soname.as_str(), e))
        .collect();

    let mut report = VerifyReport {
        dir: dir.to_path_buf(),
        darling_version: manifest.darling_version.clone(),
        checked: 0,
        missing: Vec::new(),
        extra: Vec::new(),
        hash_mismatch: Vec::new(),
        symlink_escape: Vec::new(),
        symlink_inside: Vec::new(),
        duplicates,
        unreadable: Vec::new(),
    };

    let mut present: BTreeSet<String> = BTreeSet::new();
    let read_dir = fs::read_dir(dir).map_err(|e| PackError::io(dir, &e))?;
    for item in read_dir {
        let item = item.map_err(|e| PackError::io(dir, &e))?;
        let name = item.file_name().to_string_lossy().into_owned();
        let path = item.path();
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(_) => {
                report.unreadable.push(name);
                continue;
            }
        };
        if meta.file_type().is_symlink() {
            present.insert(name.clone());
            match fs::canonicalize(&path) {
                Ok(target) if target.starts_with(&canonical_dir) => {
                    report.symlink_inside.push(name)
                }
                // Outside the bundle, or dangling/unresolvable: the
                // bytes the loader would get are not the bundle's.
                _ => report.symlink_escape.push(name),
            }
            continue;
        }
        if name == MANIFEST_FILENAME && meta.is_file() {
            continue;
        }
        if !expected.contains_key(name.as_str()) {
            report.extra.push(name);
            continue;
        }
        present.insert(name.clone());
        if !meta.is_file() {
            report.unreadable.push(name);
            continue;
        }
        let entry = expected[name.as_str()];
        match sha256_file_hex(&path) {
            Ok(actual) => {
                report.checked += 1;
                if actual != entry.sha256.to_ascii_lowercase() || meta.len() != entry.size {
                    report.hash_mismatch.push(HashMismatch {
                        soname: name,
                        expected_sha256: entry.sha256.to_ascii_lowercase(),
                        actual_sha256: actual,
                        expected_size: entry.size,
                        actual_size: meta.len(),
                    });
                }
            }
            Err(_) => report.unreadable.push(name),
        }
    }

    for soname in expected.keys() {
        if !present.contains(*soname) {
            report.missing.push(soname.to_string());
        }
    }

    report.missing.sort();
    report.extra.sort();
    report.symlink_escape.sort();
    report.symlink_inside.sort();
    report.unreadable.sort();
    report.hash_mismatch.sort_by(|a, b| a.soname.cmp(&b.soname));
    Ok(report)
}

// ---------------------------------------------------------------------
// Pack plan from a staging directory
// ---------------------------------------------------------------------

/// Provenance metadata for one staged library, supplied by the
/// caller (from the `.deb` it was extracted from). License required.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceMeta {
    pub soname: String,
    pub package: String,
    pub version: String,
    pub license: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CopyStep {
    pub soname: String,
    pub source: PathBuf,
    pub dest: PathBuf,
    pub size: u64,
    pub sha256: String,
}

/// A non-mutating plan: sorted copies into a flat dest dir plus the
/// manifest describing the result. Executing it is the caller's /
/// script's job.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackPlan {
    pub staging_dir: PathBuf,
    pub dest_dir: PathBuf,
    pub copies: Vec<CopyStep>,
    pub manifest: Manifest,
}

impl PackPlan {
    pub fn total_bytes(&self) -> u64 {
        self.copies.iter().map(|c| c.size).sum()
    }

    pub fn to_json(&self) -> String {
        let copies: Vec<String> = self
            .copies
            .iter()
            .map(|c| {
                format!(
                    "{{\"soname\":{},\"source\":{},\"dest\":{},\"size\":{},\"sha256\":{}}}",
                    json_string(&c.soname),
                    json_string(&c.source.display().to_string()),
                    json_string(&c.dest.display().to_string()),
                    c.size,
                    json_string(&c.sha256)
                )
            })
            .collect();
        format!(
            "{{\"staging_dir\":{},\"dest_dir\":{},\"file_count\":{},\"total_bytes\":{},\"copies\":[{}],\"manifest\":{}}}",
            json_string(&self.staging_dir.display().to_string()),
            json_string(&self.dest_dir.display().to_string()),
            self.copies.len(),
            self.total_bytes(),
            copies.join(","),
            self.manifest.to_json()
        )
    }
}

/// Plan packing `staging_dir` into flat `dest_dir`.
///
/// Staging is walked recursively (a `dpkg-deb -x` tree has
/// `usr/lib/<triplet>/…`), and each library's dest is its bare
/// soname. Refused, with the offending path named: symlinks (file or
/// dir), non-`.so` regular files, duplicate sonames from different
/// subdirectories, staged files with no metadata / no license,
/// metadata for libraries that are not staged, an empty staging
/// tree, and a dest inside staging (or vice versa). Nothing is
/// created, copied, or deleted.
pub fn plan_pack(
    staging_dir: &Path,
    dest_dir: &Path,
    darling_version: &str,
    metadata: &[SourceMeta],
) -> PackResult<PackPlan> {
    validate_token("darling-version", darling_version)?;

    let canonical_staging =
        fs::canonicalize(staging_dir).map_err(|e| PackError::io(staging_dir, &e))?;
    if !canonical_staging.is_dir() {
        return Err(PackError::invalid(format!(
            "staging dir is not a directory: {}",
            staging_dir.display()
        )));
    }
    // Overlap check on lexically-normalised absolute paths, so a
    // not-yet-existing dest is still caught.
    let staging_abs = absolute_normalised(staging_dir);
    let dest_abs = absolute_normalised(dest_dir);
    if dest_abs.starts_with(&staging_abs) || staging_abs.starts_with(&dest_abs) {
        return Err(PackError::TraversalRefused(format!(
            "dest {} overlaps staging {}",
            dest_dir.display(),
            staging_dir.display()
        )));
    }

    let mut meta_by_soname: BTreeMap<&str, &SourceMeta> = BTreeMap::new();
    for meta in metadata {
        if !is_valid_soname(&meta.soname) {
            return Err(PackError::invalid(format!(
                "bad soname in metadata: {:?}",
                meta.soname
            )));
        }
        validate_token("package", &meta.package)?;
        validate_token("version", &meta.version)?;
        validate_license(&meta.soname, &meta.license)?;
        if meta_by_soname.insert(meta.soname.as_str(), meta).is_some() {
            return Err(PackError::DuplicateSoname(meta.soname.clone()));
        }
    }

    // Recursive walk, deterministic order.
    let mut found: BTreeMap<String, PathBuf> = BTreeMap::new();
    let mut stack: Vec<PathBuf> = vec![staging_dir.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let mut items: Vec<PathBuf> = Vec::new();
        for item in fs::read_dir(&dir).map_err(|e| PackError::io(&dir, &e))? {
            items.push(item.map_err(|e| PackError::io(&dir, &e))?.path());
        }
        items.sort();
        // Push subdirs in reverse so traversal is in sorted order.
        let mut subdirs: Vec<PathBuf> = Vec::new();
        for path in items {
            let meta = fs::symlink_metadata(&path).map_err(|e| PackError::io(&path, &e))?;
            if meta.file_type().is_symlink() {
                return Err(PackError::SymlinkRefused(path));
            }
            if meta.is_dir() {
                subdirs.push(path);
                continue;
            }
            if !meta.is_file() {
                return Err(PackError::NonLibraryFile(path));
            }
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            if !is_valid_soname(&name) {
                return Err(PackError::NonLibraryFile(path));
            }
            // Containment: the real file must live under staging.
            // (Symlinks are already refused; this also catches a
            // bind-mounted / otherwise aliased tree.)
            let canonical = fs::canonicalize(&path).map_err(|e| PackError::io(&path, &e))?;
            if !canonical.starts_with(&canonical_staging) {
                return Err(PackError::TraversalRefused(path.display().to_string()));
            }
            if found.insert(name.clone(), path).is_some() {
                return Err(PackError::DuplicateSoname(name));
            }
        }
        for sub in subdirs.into_iter().rev() {
            stack.push(sub);
        }
    }

    if found.is_empty() {
        return Err(PackError::invalid(format!(
            "staging dir contains no libraries: {}",
            staging_dir.display()
        )));
    }
    for soname in found.keys() {
        if !meta_by_soname.contains_key(soname.as_str()) {
            return Err(PackError::MissingLicense(soname.clone()));
        }
    }
    for soname in meta_by_soname.keys() {
        if !found.contains_key(*soname) {
            return Err(PackError::invalid(format!(
                "metadata for library not in staging: {soname}"
            )));
        }
    }

    let mut copies: Vec<CopyStep> = Vec::new();
    let mut entries: Vec<ManifestEntry> = Vec::new();
    for (soname, source) in &found {
        // Dest is the bare soname, validated as a relative path.
        validate_relative_path(Path::new(soname))?;
        let size = fs::metadata(source)
            .map_err(|e| PackError::io(source, &e))?
            .len();
        let sha256 = sha256_file_hex(source)?;
        let meta = meta_by_soname[soname.as_str()];
        copies.push(CopyStep {
            soname: soname.clone(),
            source: source.clone(),
            dest: dest_dir.join(soname),
            size,
            sha256: sha256.clone(),
        });
        entries.push(ManifestEntry {
            soname: soname.clone(),
            package: meta.package.clone(),
            version: meta.version.clone(),
            license: meta.license.trim().to_string(),
            sha256,
            size,
        });
    }
    // `found` is a BTreeMap, so copies/entries are already sorted.
    let manifest = Manifest::new(darling_version, entries)?;
    Ok(PackPlan {
        staging_dir: staging_dir.to_path_buf(),
        dest_dir: dest_dir.to_path_buf(),
        copies,
        manifest,
    })
}

/// Absolute path with `.`/`..` resolved lexically (no filesystem
/// access, works for paths that do not exist yet). A leading `..`
/// that cannot be resolved lexically is kept, which can only make
/// the overlap check more conservative.
fn absolute_normalised(path: &Path) -> PathBuf {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("/"))
            .join(path)
    };
    let mut out = PathBuf::new();
    for component in absolute.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

// ---------------------------------------------------------------------
// JSON helpers
// ---------------------------------------------------------------------

/// Escape a string for inclusion inside JSON double quotes.
pub fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

/// A complete JSON string literal: `"` + escaped + `"`.
pub fn json_string(s: &str) -> String {
    format!("\"{}\"", json_escape(s))
}

/// A JSON array of strings: `["a","b"]`.
pub fn json_string_array(items: &[String]) -> String {
    let parts: Vec<String> = items.iter().map(|s| json_string(s)).collect();
    format!("[{}]", parts.join(","))
}
