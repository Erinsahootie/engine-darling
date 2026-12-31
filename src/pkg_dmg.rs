// SPDX-License-Identifier: GPL-3.0-or-later
//! Inspect-only `.pkg` / `.mpkg` / `.dmg` compatibility planning.
//!
//! Std-only and self-contained (the integrator wires it in with
//! `pub mod pkg_dmg;`). This module parses just enough container
//! structure to describe what a file claims to be and to build an
//! extraction *plan* — it never extracts, mounts, decrypts, verifies
//! signatures, writes receipts, or runs anything.
//!
//! What is parsed, honestly:
//! - flat `.pkg`: the 28-byte big-endian xar header (magic, header
//!   size/version, compressed/uncompressed TOC lengths, TOC checksum
//!   algorithm). The TOC itself is zlib-compressed XML and the heap
//!   holds `Payload` / `Scripts` archives; std-only code does not
//!   inflate it, so payload contents are *not* listed here.
//! - `.mpkg`: detection only (extension, bundle-directory shape, xar
//!   magic). Distribution choices/scripts are not honoured.
//! - `.dmg`: the 512-byte UDIF `koly` trailer (signature, version,
//!   header size, data-fork offset/length, XML offset/length,
//!   data/master checksum type+size+bytes, segment id, sector count).
//!   The block-chunk table in the XML plist is not parsed and no
//!   filesystem (HFS+/APFS) is read.
//! - encrypted `.dmg`: detected by the `encrcdsa` header magic only.
//!   No password is accepted, stored, or placed in any argv.
//! - anything else: reported `unknown`, never guessed into a plan.
//!
//! Extraction is expressed as candidate external-tool argv vectors
//! (`xar`, `bsdtar`, `7z`, `dmg2img`, macOS-only `hdiutil`) for a
//! caller to consider under guardian approval. Nothing in this
//! module spawns a process. Extracted-entry validation and
//! install-plan classification are pure functions over entry names a
//! caller obtained elsewhere; installer scripts are classified so
//! they can be refused, never auto-run.

use std::fmt;
use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Component, Path, PathBuf};

/// Flat `.pkg` xar magic, ASCII `xar!`.
pub const XAR_MAGIC: [u8; 4] = *b"xar!";
/// `XAR_MAGIC` as a big-endian u32 (`0x7861_7221`).
pub const XAR_MAGIC_U32: u32 = 0x7861_7221;
/// Size of the xar header fields this module reads. Real headers
/// declare this in `header_size`; larger values mean extra fields
/// between the header and the TOC, which we skip, not misread.
pub const XAR_HEADER_MIN_SIZE: u16 = 28;
/// The only xar header version in the wild.
pub const XAR_VERSION_KNOWN: u16 = 1;
/// Sanity cap: a TOC claiming more uncompressed XML than this is
/// treated as implausible (warning, not a parse failure — the header
/// fields are still reported verbatim).
pub const MAX_PLAUSIBLE_TOC_UNCOMPRESSED: u64 = 512 * 1024 * 1024;

/// UDIF trailer signature, ASCII `koly`, at the start of the last
/// 512 bytes of a `.dmg`.
pub const KOLY_SIGNATURE: [u8; 4] = *b"koly";
/// UDIF trailer size in bytes.
pub const KOLY_TRAILER_SIZE: usize = 512;
/// The only UDIF trailer version in the wild.
pub const KOLY_VERSION_KNOWN: u32 = 1;
/// Encrypted disk-image header magic (`CEncryptedEncoding`).
/// Detection only: the rest of that header is key material layout
/// this module deliberately does not interpret.
pub const ENCRYPTED_DMG_MAGIC: [u8; 8] = *b"encrcdsa";

/// Guardian note attached to every extraction/install plan. Matches
/// the engine's foreign-engine defaults: spawning a process is
/// denied by default and writing into the home tree asks first, so
/// an extraction tool run needs an explicit user decision outside
/// this library — and installer scripts never run at all.
pub const GUARDIAN_NOTE: &str = "guardian: spawn-process=deny and fs-write-home=ask by default; \
     extraction needs explicit user approval outside this library, and installer \
     scripts (preinstall/postinstall/Distribution scripts) are never auto-run";

/// What sort of installer/disk-image container the evidence supports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ContainerKind {
    /// Flat `.pkg` with a xar header.
    PkgXar,
    /// `.pkg` bundle directory (legacy installer shape).
    PkgBundleDir,
    /// `.mpkg` distribution metapackage (flat xar or bundle dir).
    Mpkg,
    /// `.dmg` with a UDIF `koly` trailer.
    DmgUdIF,
    /// `.dmg` with an encrypted-image header.
    DmgEncrypted,
    /// Named like one of the above but the bytes do not back it up
    /// (e.g. `.dmg` with no trailer: raw/NDIF/ISO/renamed file).
    Unknown,
}

impl ContainerKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            ContainerKind::PkgXar => "pkg-xar",
            ContainerKind::PkgBundleDir => "pkg-bundle-dir",
            ContainerKind::Mpkg => "mpkg",
            ContainerKind::DmgUdIF => "dmg-udif",
            ContainerKind::DmgEncrypted => "dmg-encrypted",
            ContainerKind::Unknown => "unknown",
        }
    }
}

impl fmt::Display for ContainerKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// How far handling can honestly go. Nothing here is `ready`:
/// containers always need an external extraction step first, after
/// which the inner `.app`/Mach-O is re-planned by the bundle code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum InspectStatus {
    /// Structure parsed; extraction plan available, not executed.
    InspectOnly,
    /// Recognised but deliberately not attempted (`.mpkg` choices,
    /// legacy bundle installers).
    Unsupported,
    /// Encrypted image: needs a password and a real dmg tool on a
    /// platform that has one; never handled here.
    Encrypted,
    /// Bytes do not identify a supported container.
    Unknown,
    /// Looked like a supported container but is malformed.
    Invalid,
}

impl InspectStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            InspectStatus::InspectOnly => "inspect-only",
            InspectStatus::Unsupported => "unsupported",
            InspectStatus::Encrypted => "encrypted",
            InspectStatus::Unknown => "unknown",
            InspectStatus::Invalid => "invalid",
        }
    }
}

impl fmt::Display for InspectStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PkgDmgError {
    TooShort {
        what: &'static str,
        need: usize,
        got: usize,
    },
    BadMagic {
        what: &'static str,
        expected: &'static str,
        found: String,
    },
    InvalidHeaderSize {
        what: &'static str,
        header_size: u64,
        minimum: u64,
    },
    Io {
        path: PathBuf,
        message: String,
    },
}

impl fmt::Display for PkgDmgError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PkgDmgError::TooShort { what, need, got } => {
                write!(f, "{what} too short: need {need} bytes, got {got}")
            }
            PkgDmgError::BadMagic {
                what,
                expected,
                found,
            } => write!(f, "{what}: expected magic {expected}, found {found}"),
            PkgDmgError::InvalidHeaderSize {
                what,
                header_size,
                minimum,
            } => write!(
                f,
                "{what}: header size {header_size} is below the {minimum}-byte minimum"
            ),
            PkgDmgError::Io { path, message } => {
                write!(f, "cannot inspect {}: {message}", path.display())
            }
        }
    }
}

impl std::error::Error for PkgDmgError {}

pub type Result<T> = std::result::Result<T, PkgDmgError>;

fn be_u16(b: &[u8], off: usize) -> u16 {
    u16::from_be_bytes([b[off], b[off + 1]])
}
fn be_u32(b: &[u8], off: usize) -> u32 {
    u32::from_be_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}
fn be_u64(b: &[u8], off: usize) -> u64 {
    let mut a = [0u8; 8];
    a.copy_from_slice(&b[off..off + 8]);
    u64::from_be_bytes(a)
}

/// Lowercase hex for checksum/segment-id bytes.
pub fn bytes_to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        s.push(HEX[(byte >> 4) as usize] as char);
        s.push(HEX[(byte & 0x0f) as usize] as char);
    }
    s
}

fn describe_magic(bytes: &[u8]) -> String {
    let shown: String = bytes
        .iter()
        .take(8)
        .map(|&c| {
            if (0x20..0x7f).contains(&c) {
                c as char
            } else {
                '.'
            }
        })
        .collect();
    format!(
        "{shown:?} (hex {})",
        bytes_to_hex(&bytes[..bytes.len().min(8)])
    )
}

// ---------------------------------------------------------------- xar

/// xar TOC checksum algorithm (`cksum_alg` in the header). Unknown
/// values are preserved raw rather than guessed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum XarChecksumAlg {
    None,
    Sha1,
    Md5,
    Sha256,
    Unknown(u32),
}

impl XarChecksumAlg {
    pub fn from_raw(raw: u32) -> Self {
        match raw {
            0 => XarChecksumAlg::None,
            1 => XarChecksumAlg::Sha1,
            2 => XarChecksumAlg::Md5,
            3 => XarChecksumAlg::Sha256,
            other => XarChecksumAlg::Unknown(other),
        }
    }
    pub fn raw(&self) -> u32 {
        match self {
            XarChecksumAlg::None => 0,
            XarChecksumAlg::Sha1 => 1,
            XarChecksumAlg::Md5 => 2,
            XarChecksumAlg::Sha256 => 3,
            XarChecksumAlg::Unknown(raw) => *raw,
        }
    }
    pub fn as_str(&self) -> &'static str {
        match self {
            XarChecksumAlg::None => "none",
            XarChecksumAlg::Sha1 => "sha1",
            XarChecksumAlg::Md5 => "md5",
            XarChecksumAlg::Sha256 => "sha256",
            XarChecksumAlg::Unknown(_) => "unknown",
        }
    }
}

/// Parsed xar header (all fields big-endian on disk).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XarHeader {
    pub magic: u32,
    /// Declared header size; the TOC starts at this offset.
    pub header_size: u16,
    pub version: u16,
    /// Compressed (zlib) TOC length in bytes.
    pub toc_compressed_len: u64,
    /// Uncompressed TOC XML length in bytes.
    pub toc_uncompressed_len: u64,
    pub checksum_alg: XarChecksumAlg,
    /// Offset of the compressed TOC (`header_size`).
    pub toc_offset: u64,
    /// Offset of the heap (file data), if it does not overflow:
    /// `header_size + toc_compressed_len`. The TOC checksum, when
    /// present, is the first heap entry — not verified here.
    pub heap_offset: Option<u64>,
    pub warnings: Vec<String>,
}

impl XarHeader {
    /// Cross-check the header against the real file length. Returns
    /// problems as warnings; the header values stay as parsed.
    pub fn validate_against_file_len(&self, file_len: u64) -> Vec<String> {
        let mut out = Vec::new();
        if self.toc_offset > file_len {
            out.push(format!(
                "xar TOC offset {} is past end of file ({file_len} bytes)",
                self.toc_offset
            ));
        } else if self
            .toc_offset
            .checked_add(self.toc_compressed_len)
            .is_none_or(|end| end > file_len)
        {
            out.push(format!(
                "xar compressed TOC ({} bytes at offset {}) runs past end of file ({file_len} bytes)",
                self.toc_compressed_len, self.toc_offset
            ));
        }
        if let Some(heap) = self.heap_offset {
            if heap > file_len {
                out.push(format!(
                    "xar heap offset {heap} is past end of file ({file_len} bytes): no room for Payload/Scripts"
                ));
            }
        }
        out
    }

    pub fn to_json(&self) -> String {
        format!(
            "{{\"magic\":{},\"header_size\":{},\"version\":{},\"toc_compressed_len\":{},\
             \"toc_uncompressed_len\":{},\"checksum_alg\":{},\"checksum_alg_raw\":{},\
             \"toc_offset\":{},\"heap_offset\":{},\"warnings\":{}}}",
            json_str("xar!"),
            self.header_size,
            self.version,
            self.toc_compressed_len,
            self.toc_uncompressed_len,
            json_str(self.checksum_alg.as_str()),
            self.checksum_alg.raw(),
            self.toc_offset,
            opt_u64_json(self.heap_offset),
            json_string_array(&self.warnings),
        )
    }
}

/// True if `bytes` starts with the xar magic.
pub fn is_xar_magic(bytes: &[u8]) -> bool {
    bytes.len() >= 4 && bytes[..4] == XAR_MAGIC
}

/// Parse a xar header from the first bytes of a file. Only the
/// 28-byte header is read; `bytes` may be just the head of the file.
/// A declared `header_size` above 28 is honoured as the TOC offset.
pub fn parse_xar_header(bytes: &[u8]) -> Result<XarHeader> {
    if bytes.len() < XAR_HEADER_MIN_SIZE as usize {
        return Err(PkgDmgError::TooShort {
            what: "xar header",
            need: XAR_HEADER_MIN_SIZE as usize,
            got: bytes.len(),
        });
    }
    if !is_xar_magic(bytes) {
        return Err(PkgDmgError::BadMagic {
            what: "xar header",
            expected: "\"xar!\"",
            found: describe_magic(bytes),
        });
    }
    let header_size = be_u16(bytes, 4);
    if header_size < XAR_HEADER_MIN_SIZE {
        return Err(PkgDmgError::InvalidHeaderSize {
            what: "xar header",
            header_size: header_size as u64,
            minimum: XAR_HEADER_MIN_SIZE as u64,
        });
    }
    let version = be_u16(bytes, 6);
    let toc_compressed_len = be_u64(bytes, 8);
    let toc_uncompressed_len = be_u64(bytes, 16);
    let checksum_alg = XarChecksumAlg::from_raw(be_u32(bytes, 24));
    let toc_offset = header_size as u64;
    let heap_offset = toc_offset.checked_add(toc_compressed_len);

    let mut warnings = Vec::new();
    if version != XAR_VERSION_KNOWN {
        warnings.push(format!(
            "xar version {version} is not the known version {XAR_VERSION_KNOWN}; fields reported as-is"
        ));
    }
    if header_size > XAR_HEADER_MIN_SIZE {
        warnings.push(format!(
            "xar header_size {header_size} exceeds the {XAR_HEADER_MIN_SIZE}-byte known header; extra bytes skipped before the TOC"
        ));
    }
    if toc_compressed_len == 0 {
        warnings.push("xar compressed TOC length is 0: no table of contents".to_string());
    }
    if toc_uncompressed_len < toc_compressed_len {
        warnings.push(format!(
            "xar uncompressed TOC ({toc_uncompressed_len}) is smaller than compressed TOC ({toc_compressed_len}); suspicious"
        ));
    }
    if toc_uncompressed_len > MAX_PLAUSIBLE_TOC_UNCOMPRESSED {
        warnings.push(format!(
            "xar uncompressed TOC length {toc_uncompressed_len} exceeds the plausible cap {MAX_PLAUSIBLE_TOC_UNCOMPRESSED}"
        ));
    }
    if let XarChecksumAlg::Unknown(raw) = checksum_alg {
        warnings.push(format!(
            "xar TOC checksum algorithm {raw} is unknown; TOC integrity cannot be assessed here"
        ));
    }
    if heap_offset.is_none() {
        warnings.push("xar heap offset overflows u64".to_string());
    }

    Ok(XarHeader {
        magic: be_u32(bytes, 0),
        header_size,
        version,
        toc_compressed_len,
        toc_uncompressed_len,
        checksum_alg,
        toc_offset,
        heap_offset,
        warnings,
    })
}

// --------------------------------------------------------------- koly

/// UDIF checksum type. Only the values with a settled meaning are
/// named; anything else is preserved raw instead of guessed (the
/// SHA-family numbering is not consistent across references).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DmgChecksumType {
    None,
    Crc32,
    Md5,
    Unknown(u32),
}

impl DmgChecksumType {
    pub fn from_raw(raw: u32) -> Self {
        match raw {
            0 => DmgChecksumType::None,
            1 => DmgChecksumType::Crc32,
            2 => DmgChecksumType::Md5,
            other => DmgChecksumType::Unknown(other),
        }
    }
    pub fn raw(&self) -> u32 {
        match self {
            DmgChecksumType::None => 0,
            DmgChecksumType::Crc32 => 1,
            DmgChecksumType::Md5 => 2,
            DmgChecksumType::Unknown(raw) => *raw,
        }
    }
    pub fn as_str(&self) -> &'static str {
        match self {
            DmgChecksumType::None => "none",
            DmgChecksumType::Crc32 => "crc32",
            DmgChecksumType::Md5 => "md5",
            DmgChecksumType::Unknown(_) => "unknown",
        }
    }
}

/// One UDIF checksum slot: type, size **in bits** as stored, and the
/// fixed 128-byte field (only the first `size/8` bytes are the sum).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DmgChecksum {
    pub checksum_type: DmgChecksumType,
    pub size_bits: u32,
    pub bytes: [u8; 128],
}

impl DmgChecksum {
    /// Hex of the meaningful checksum bytes, if `size_bits` is a
    /// whole number of bytes inside the 128-byte field.
    pub fn hex(&self) -> Option<String> {
        if !self.size_bits.is_multiple_of(8) {
            return None;
        }
        let n = (self.size_bits / 8) as usize;
        if n > self.bytes.len() {
            return None;
        }
        Some(bytes_to_hex(&self.bytes[..n]))
    }
    pub fn to_json(&self) -> String {
        format!(
            "{{\"type\":{},\"type_raw\":{},\"size_bits\":{},\"hex\":{}}}",
            json_str(self.checksum_type.as_str()),
            self.checksum_type.raw(),
            self.size_bits,
            opt_json_str(self.hex().as_deref()),
        )
    }
}

/// Parsed UDIF `koly` trailer (all fields big-endian on disk).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KolyTrailer {
    pub signature: [u8; 4],
    pub version: u32,
    /// Declared trailer size; 512 in every real image.
    pub header_size: u32,
    pub flags: u32,
    pub running_data_fork_offset: u64,
    pub data_fork_offset: u64,
    pub data_fork_length: u64,
    pub rsrc_fork_offset: u64,
    pub rsrc_fork_length: u64,
    pub segment_number: u32,
    pub segment_count: u32,
    pub segment_id: [u8; 16],
    pub data_checksum: DmgChecksum,
    /// Offset/length of the XML plist holding the block-chunk table
    /// (`resource-fork` / `blkx` entries). Not parsed here.
    pub xml_offset: u64,
    pub xml_length: u64,
    pub master_checksum: DmgChecksum,
    pub image_variant: u32,
    pub sector_count: u64,
    pub warnings: Vec<String>,
}

impl KolyTrailer {
    pub fn segment_id_hex(&self) -> String {
        bytes_to_hex(&self.segment_id)
    }

    /// Cross-check offsets against the real file length (the trailer
    /// itself occupies the last 512 bytes).
    pub fn validate_against_file_len(&self, file_len: u64) -> Vec<String> {
        let mut out = Vec::new();
        let trailer_start = file_len.saturating_sub(KOLY_TRAILER_SIZE as u64);
        let mut check = |what: &str, offset: u64, length: u64| {
            if length == 0 {
                return;
            }
            match offset.checked_add(length) {
                Some(end) if end <= file_len => {
                    if end > trailer_start && offset < file_len {
                        out.push(format!(
                            "koly {what} [{offset}, {end}) overlaps the 512-byte trailer at {trailer_start}"
                        ));
                    }
                }
                _ => out.push(format!(
                    "koly {what} [{offset}, +{length}) runs past end of file ({file_len} bytes)"
                )),
            }
        };
        check("data fork", self.data_fork_offset, self.data_fork_length);
        check("rsrc fork", self.rsrc_fork_offset, self.rsrc_fork_length);
        check("XML plist", self.xml_offset, self.xml_length);
        if self.xml_length == 0 {
            out.push(
                "koly XML length is 0: no block-chunk table, image cannot be decoded as UDIF"
                    .to_string(),
            );
        }
        out
    }

    pub fn to_json(&self) -> String {
        format!(
            "{{\"signature\":{},\"version\":{},\"header_size\":{},\"flags\":{},\
             \"running_data_fork_offset\":{},\"data_fork_offset\":{},\"data_fork_length\":{},\
             \"rsrc_fork_offset\":{},\"rsrc_fork_length\":{},\"segment_number\":{},\
             \"segment_count\":{},\"segment_id\":{},\"data_checksum\":{},\
             \"xml_offset\":{},\"xml_length\":{},\"master_checksum\":{},\
             \"image_variant\":{},\"sector_count\":{},\"warnings\":{}}}",
            json_str("koly"),
            self.version,
            self.header_size,
            self.flags,
            self.running_data_fork_offset,
            self.data_fork_offset,
            self.data_fork_length,
            self.rsrc_fork_offset,
            self.rsrc_fork_length,
            self.segment_number,
            self.segment_count,
            json_str(&self.segment_id_hex()),
            self.data_checksum.to_json(),
            self.xml_offset,
            self.xml_length,
            self.master_checksum.to_json(),
            self.image_variant,
            self.sector_count,
            json_string_array(&self.warnings),
        )
    }
}

/// True if `bytes` starts with the encrypted-image header magic.
pub fn is_encrypted_dmg_magic(bytes: &[u8]) -> bool {
    bytes.len() >= ENCRYPTED_DMG_MAGIC.len() && bytes[..8] == ENCRYPTED_DMG_MAGIC
}

fn parse_checksum(b: &[u8], type_off: usize) -> DmgChecksum {
    let mut bytes = [0u8; 128];
    bytes.copy_from_slice(&b[type_off + 8..type_off + 8 + 128]);
    DmgChecksum {
        checksum_type: DmgChecksumType::from_raw(be_u32(b, type_off)),
        size_bits: be_u32(b, type_off + 4),
        bytes,
    }
}

/// Parse a UDIF trailer from exactly its 512 bytes (extra trailing
/// bytes are ignored; fewer is an error).
pub fn parse_koly_trailer(bytes: &[u8]) -> Result<KolyTrailer> {
    if bytes.len() < KOLY_TRAILER_SIZE {
        return Err(PkgDmgError::TooShort {
            what: "UDIF koly trailer",
            need: KOLY_TRAILER_SIZE,
            got: bytes.len(),
        });
    }
    let b = &bytes[..KOLY_TRAILER_SIZE];
    if b[..4] != KOLY_SIGNATURE {
        return Err(PkgDmgError::BadMagic {
            what: "UDIF koly trailer",
            expected: "\"koly\"",
            found: describe_magic(b),
        });
    }
    let version = be_u32(b, 4);
    let header_size = be_u32(b, 8);
    let segment_count = be_u32(b, 60);
    let data_checksum = parse_checksum(b, 80);
    let master_checksum = parse_checksum(b, 352);
    let mut segment_id = [0u8; 16];
    segment_id.copy_from_slice(&b[64..80]);

    let mut warnings = Vec::new();
    if version != KOLY_VERSION_KNOWN {
        warnings.push(format!(
            "koly version {version} is not the known version {KOLY_VERSION_KNOWN}; fields reported as-is"
        ));
    }
    if header_size as usize != KOLY_TRAILER_SIZE {
        warnings.push(format!(
            "koly header_size {header_size} is not {KOLY_TRAILER_SIZE}; trailer layout may differ"
        ));
    }
    if segment_count == 0 {
        warnings.push("koly segment_count is 0; expected at least 1".to_string());
    }
    if segment_count > 1 {
        warnings.push(format!(
            "koly segment_count {segment_count}: multi-segment image, other segments are required and not present here"
        ));
    }
    for (what, sum) in [("data", &data_checksum), ("master", &master_checksum)] {
        if sum.size_bits > 128 * 8 {
            warnings.push(format!(
                "koly {what} checksum size {} bits exceeds the 128-byte field",
                sum.size_bits
            ));
        }
        if let DmgChecksumType::Unknown(raw) = sum.checksum_type {
            warnings.push(format!(
                "koly {what} checksum type {raw} is not named here; raw value preserved, integrity not assessed"
            ));
        }
    }

    Ok(KolyTrailer {
        signature: KOLY_SIGNATURE,
        version,
        header_size,
        flags: be_u32(b, 12),
        running_data_fork_offset: be_u64(b, 16),
        data_fork_offset: be_u64(b, 24),
        data_fork_length: be_u64(b, 32),
        rsrc_fork_offset: be_u64(b, 40),
        rsrc_fork_length: be_u64(b, 48),
        segment_number: be_u32(b, 56),
        segment_count,
        segment_id,
        data_checksum,
        xml_offset: be_u64(b, 216),
        xml_length: be_u64(b, 224),
        master_checksum,
        image_variant: be_u32(b, 488),
        sector_count: be_u64(b, 492),
        warnings,
    })
}

/// Parse the trailer from a whole file's bytes (last 512 bytes).
pub fn parse_dmg_trailer(file_bytes: &[u8]) -> Result<KolyTrailer> {
    if file_bytes.len() < KOLY_TRAILER_SIZE {
        return Err(PkgDmgError::TooShort {
            what: "UDIF koly trailer",
            need: KOLY_TRAILER_SIZE,
            got: file_bytes.len(),
        });
    }
    parse_koly_trailer(&file_bytes[file_bytes.len() - KOLY_TRAILER_SIZE..])
}

// ------------------------------------------------------------ inspect

/// Lowercased file extension without the dot, if any.
pub fn extension_of(path: &Path) -> Option<String> {
    path.extension()
        .map(|e| e.to_string_lossy().to_ascii_lowercase())
}

/// True for a `.mpkg` name (case-insensitive).
pub fn is_mpkg_name(path: &Path) -> bool {
    extension_of(path).as_deref() == Some("mpkg")
}

/// Evidence that something is a distribution metapackage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MpkgDetection {
    pub is_mpkg: bool,
    pub evidence: Vec<String>,
}

impl MpkgDetection {
    pub fn to_json(&self) -> String {
        format!(
            "{{\"is_mpkg\":{},\"evidence\":{}}}",
            self.is_mpkg,
            json_string_array(&self.evidence)
        )
    }
}

/// Detect `.mpkg` from name/shape/magic without opening component
/// packages. Extension is decisive (a `.mpkg` is a metapackage even
/// if its bytes are broken — that is reported, not reclassified);
/// a bundle directory or flat xar only corroborates.
pub fn detect_mpkg(path: &Path, is_dir: bool, head: &[u8]) -> MpkgDetection {
    let mut evidence = Vec::new();
    let named = is_mpkg_name(path);
    if named {
        evidence.push(".mpkg extension".to_string());
    }
    if is_dir {
        if path.join("Contents").is_dir() {
            evidence.push("bundle directory with Contents/".to_string());
        }
        if path.join("Contents").join("Packages").is_dir() {
            evidence.push("Contents/Packages/ component-package directory".to_string());
        }
        if path.join("Contents").join("distribution.dist").is_file()
            || path.join("Contents").join("Distribution").is_file()
        {
            evidence.push("distribution definition file present".to_string());
        }
    } else if is_xar_magic(head) {
        evidence.push("flat xar archive magic".to_string());
    }
    MpkgDetection {
        is_mpkg: named,
        evidence,
    }
}

/// Aggregate inspection result. `xar`/`koly` carry the parsed
/// structure when present; `blockers` say plainly why handling
/// stops where it does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Inspection {
    pub kind: ContainerKind,
    pub status: InspectStatus,
    pub path: Option<PathBuf>,
    pub file_len: Option<u64>,
    pub extension: Option<String>,
    pub xar: Option<XarHeader>,
    pub koly: Option<KolyTrailer>,
    pub evidence: Vec<String>,
    pub warnings: Vec<String>,
    pub blockers: Vec<String>,
    pub next_steps: Vec<String>,
}

impl Inspection {
    fn new(kind: ContainerKind, status: InspectStatus) -> Self {
        Inspection {
            kind,
            status,
            path: None,
            file_len: None,
            extension: None,
            xar: None,
            koly: None,
            evidence: Vec::new(),
            warnings: Vec::new(),
            blockers: Vec::new(),
            next_steps: Vec::new(),
        }
    }

    pub fn to_json(&self) -> String {
        format!(
            "{{\"kind\":{},\"status\":{},\"path\":{},\"file_len\":{},\"extension\":{},\
             \"xar\":{},\"koly\":{},\"evidence\":{},\"warnings\":{},\"blockers\":{},\
             \"next_steps\":{},\"guardian_note\":{}}}",
            json_str(self.kind.as_str()),
            json_str(self.status.as_str()),
            opt_json_str(
                self.path
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .as_deref()
            ),
            opt_u64_json(self.file_len),
            opt_json_str(self.extension.as_deref()),
            self.xar
                .as_ref()
                .map(|x| x.to_json())
                .unwrap_or_else(|| "null".to_string()),
            self.koly
                .as_ref()
                .map(|k| k.to_json())
                .unwrap_or_else(|| "null".to_string()),
            json_string_array(&self.evidence),
            json_string_array(&self.warnings),
            json_string_array(&self.blockers),
            json_string_array(&self.next_steps),
            json_str(GUARDIAN_NOTE),
        )
    }
}

/// Inspect in-memory bytes. `extension_hint` is the lowercased
/// extension without dot (e.g. `"pkg"`), used only as a naming hint:
/// magic/trailer evidence decides the kind, and a mismatch is
/// reported rather than papered over.
pub fn inspect_bytes(bytes: &[u8], extension_hint: Option<&str>) -> Inspection {
    let ext = extension_hint.map(|e| e.trim_start_matches('.').to_ascii_lowercase());
    let mut insp = inspect_head_tail(bytes, bytes, ext.as_deref());
    insp.file_len = Some(bytes.len() as u64);
    if let (Some(xar), Some(len)) = (&insp.xar, insp.file_len) {
        insp.warnings.extend(xar.validate_against_file_len(len));
    }
    if let (Some(koly), Some(len)) = (&insp.koly, insp.file_len) {
        insp.warnings.extend(koly.validate_against_file_len(len));
    }
    insp
}

/// Shared core: `head` is the first bytes, `tail_or_all` ends with
/// the last 512 bytes when the file is that large.
fn inspect_head_tail(head: &[u8], tail_or_all: &[u8], ext: Option<&str>) -> Inspection {
    // Encrypted wins over everything: a koly-looking tail inside an
    // encrypted image must not produce an extraction plan.
    if is_encrypted_dmg_magic(head) {
        let mut i = Inspection::new(ContainerKind::DmgEncrypted, InspectStatus::Encrypted);
        i.extension = ext.map(str::to_string);
        i.evidence
            .push("encrypted disk-image header magic \"encrcdsa\"".to_string());
        i.blockers.push(
            "encrypted .dmg: contents cannot be inspected without the password and a real dmg tool; this library accepts no password"
                .to_string(),
        );
        i.next_steps.push(
            "on macOS the user may open it with hdiutil/Finder themselves, then re-plan the extracted .app; never put the password in argv"
                .to_string(),
        );
        return i;
    }

    if ext == Some("mpkg") {
        let mut i = Inspection::new(ContainerKind::Mpkg, InspectStatus::Unsupported);
        i.extension = ext.map(str::to_string);
        i.evidence.push(".mpkg extension".to_string());
        if is_xar_magic(head) {
            i.evidence.push("flat xar archive magic".to_string());
            match parse_xar_header(head) {
                Ok(xar) => {
                    i.warnings.extend(xar.warnings.iter().cloned());
                    i.xar = Some(xar);
                }
                Err(e) => i.warnings.push(format!("xar header unparsable: {e}")),
            }
        }
        i.blockers.push(
            "distribution metapackage: component choices and installer scripts are not attempted"
                .to_string(),
        );
        i.next_steps.push(
            "extract with a xar tool under user approval, then inspect each component .pkg separately; never run its scripts"
                .to_string(),
        );
        return i;
    }

    if is_xar_magic(head) {
        let mut i = Inspection::new(ContainerKind::PkgXar, InspectStatus::InspectOnly);
        i.extension = ext.map(str::to_string);
        i.evidence.push("xar archive magic \"xar!\"".to_string());
        if ext != Some("pkg") {
            i.warnings.push(format!(
                "xar archive with extension {:?}, not .pkg; treated as a flat package by magic",
                ext.unwrap_or("<none>")
            ));
        }
        match parse_xar_header(head) {
            Ok(xar) => {
                i.warnings.extend(xar.warnings.iter().cloned());
                i.xar = Some(xar);
            }
            Err(e) => {
                i.status = InspectStatus::Invalid;
                i.blockers.push(format!("malformed xar header: {e}"));
            }
        }
        i.blockers.push(
            "payload/signature/receipt handling and installer scripts are not performed; TOC contents are not listed by std-only code"
                .to_string(),
        );
        i.next_steps.push(
            "extract with a xar tool under user approval, validate extracted entries, then re-plan the inner .app/Mach-O"
                .to_string(),
        );
        return i;
    }

    if tail_or_all.len() >= KOLY_TRAILER_SIZE {
        if let Ok(koly) = parse_dmg_trailer(tail_or_all) {
            let mut i = Inspection::new(ContainerKind::DmgUdIF, InspectStatus::InspectOnly);
            i.extension = ext.map(str::to_string);
            i.evidence.push("UDIF koly trailer".to_string());
            if ext != Some("dmg") {
                i.warnings.push(format!(
                    "UDIF image with extension {:?}, not .dmg; treated as a disk image by trailer",
                    ext.unwrap_or("<none>")
                ));
            }
            i.warnings.extend(koly.warnings.iter().cloned());
            i.koly = Some(koly);
            i.blockers.push(
                "UDIF image is not mounted or extracted by std-only code (compressed block chunks, HFS+/APFS filesystem)"
                    .to_string(),
            );
            i.next_steps.push(
                "extract with a dmg tool under user approval, validate extracted entries, then re-plan the inner .app"
                    .to_string(),
            );
            return i;
        }
    }

    // Named like a container but the bytes do not back it up.
    let mut i = Inspection::new(ContainerKind::Unknown, InspectStatus::Unknown);
    i.extension = ext.map(str::to_string);
    match ext {
        Some("pkg") => {
            i.status = InspectStatus::Invalid;
            i.evidence.push(".pkg extension".to_string());
            i.blockers.push(
                "no xar magic: not a flat .pkg (corrupt, truncated, or a legacy bundle saved as a file)"
                    .to_string(),
            );
        }
        Some("dmg") => {
            i.evidence.push(".dmg extension".to_string());
            i.blockers.push(
                "no UDIF koly trailer and no encrypted-image header: could be a raw/NDIF/ISO image or a renamed file; not guessed"
                    .to_string(),
            );
        }
        _ => {
            i.blockers.push(
                "bytes match no supported container (xar .pkg, UDIF .dmg, encrypted .dmg)"
                    .to_string(),
            );
        }
    }
    i.next_steps
        .push("identify the file by other means before planning anything".to_string());
    i
}

/// Inspect a path, reading only the head and the 512-byte tail.
/// Directories are classified by bundle shape (`.mpkg`/legacy
/// `.pkg`); their contents are not walked beyond `Contents/` probes.
pub fn inspect_path(path: &Path) -> Result<Inspection> {
    let ext = extension_of(path);
    let meta = fs::metadata(path).map_err(|e| PkgDmgError::Io {
        path: path.to_path_buf(),
        message: e.to_string(),
    })?;

    if meta.is_dir() {
        let mpkg = detect_mpkg(path, true, &[]);
        let mut i = if mpkg.is_mpkg {
            let mut i = Inspection::new(ContainerKind::Mpkg, InspectStatus::Unsupported);
            i.evidence = mpkg.evidence;
            i.blockers.push(
                "distribution metapackage bundle: component choices and installer scripts are not attempted"
                    .to_string(),
            );
            i.next_steps.push(
                "inspect each component .pkg under Contents/Packages separately; never run its scripts"
                    .to_string(),
            );
            i
        } else if ext.as_deref() == Some("pkg") {
            let mut i = Inspection::new(ContainerKind::PkgBundleDir, InspectStatus::Unsupported);
            i.evidence
                .push(".pkg bundle directory (legacy installer)".to_string());
            if path.join("Contents").is_dir() {
                i.evidence.push("Contents/ directory present".to_string());
            }
            i.blockers.push(
                "legacy bundle installer: Archive payload and installer scripts are not extracted or run"
                    .to_string(),
            );
            i.next_steps.push(
                "extract the payload archive manually under user approval, then re-plan the inner .app"
                    .to_string(),
            );
            i
        } else {
            let mut i = Inspection::new(ContainerKind::Unknown, InspectStatus::Unknown);
            i.blockers
                .push("directory is not a .pkg/.mpkg bundle".to_string());
            i
        };
        i.path = Some(path.to_path_buf());
        i.extension = ext;
        return Ok(i);
    }

    let file_len = meta.len();
    let mut file = fs::File::open(path).map_err(|e| PkgDmgError::Io {
        path: path.to_path_buf(),
        message: e.to_string(),
    })?;
    let mut head = vec![0u8; (file_len.min(4096)) as usize];
    file.read_exact(&mut head).map_err(|e| PkgDmgError::Io {
        path: path.to_path_buf(),
        message: e.to_string(),
    })?;
    let tail = if file_len >= KOLY_TRAILER_SIZE as u64 {
        file.seek(SeekFrom::End(-(KOLY_TRAILER_SIZE as i64)))
            .map_err(|e| PkgDmgError::Io {
                path: path.to_path_buf(),
                message: e.to_string(),
            })?;
        let mut tail = vec![0u8; KOLY_TRAILER_SIZE];
        file.read_exact(&mut tail).map_err(|e| PkgDmgError::Io {
            path: path.to_path_buf(),
            message: e.to_string(),
        })?;
        tail
    } else {
        head.clone()
    };

    let mut i = inspect_head_tail(&head, &tail, ext.as_deref());
    i.path = Some(path.to_path_buf());
    i.file_len = Some(file_len);
    if let Some(xar) = &i.xar {
        i.warnings.extend(xar.validate_against_file_len(file_len));
    }
    if let Some(koly) = &i.koly {
        i.warnings.extend(koly.validate_against_file_len(file_len));
    }
    Ok(i)
}

// ------------------------------------------------------- extraction plan

/// One candidate external tool invocation. A plan, never a run:
/// `argv[0]` is the tool name, the rest are literal arguments with
/// the caller's source/destination substituted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractionCandidate {
    pub tool: &'static str,
    /// 1 = open the container, 2 = open an archive found inside it.
    pub stage: u8,
    /// Where the tool exists: `"linux"`, `"macos"`, or `"any"`.
    pub platform: &'static str,
    pub purpose: &'static str,
    pub argv: Vec<String>,
    pub notes: Vec<String>,
}

impl ExtractionCandidate {
    pub fn to_json(&self) -> String {
        format!(
            "{{\"tool\":{},\"stage\":{},\"platform\":{},\"purpose\":{},\"argv\":{},\"notes\":{}}}",
            json_str(self.tool),
            self.stage,
            json_str(self.platform),
            json_str(self.purpose),
            json_string_array(&self.argv),
            json_string_array(&self.notes),
        )
    }
}

/// Extraction plan for one container. `never_execute_in_library` is
/// always true and `scripts_auto_run` always false; they are fields
/// so JSON consumers see the contract, not just the docs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractionPlan {
    pub kind: ContainerKind,
    pub status: InspectStatus,
    pub source: PathBuf,
    pub dest_dir: PathBuf,
    pub candidates: Vec<ExtractionCandidate>,
    pub preconditions: Vec<String>,
    pub postconditions: Vec<String>,
    pub blockers: Vec<String>,
    pub never_execute_in_library: bool,
    pub scripts_auto_run: bool,
    pub guardian_note: &'static str,
}

impl ExtractionPlan {
    pub fn to_json(&self) -> String {
        let candidates: Vec<String> = self.candidates.iter().map(|c| c.to_json()).collect();
        format!(
            "{{\"kind\":{},\"status\":{},\"source\":{},\"dest_dir\":{},\"candidates\":[{}],\
             \"preconditions\":{},\"postconditions\":{},\"blockers\":{},\
             \"never_execute_in_library\":{},\"scripts_auto_run\":{},\"guardian_note\":{}}}",
            json_str(self.kind.as_str()),
            json_str(self.status.as_str()),
            json_str(&self.source.display().to_string()),
            json_str(&self.dest_dir.display().to_string()),
            candidates.join(","),
            json_string_array(&self.preconditions),
            json_string_array(&self.postconditions),
            json_string_array(&self.blockers),
            self.never_execute_in_library,
            self.scripts_auto_run,
            json_str(self.guardian_note),
        )
    }
}

fn candidate(
    tool: &'static str,
    stage: u8,
    platform: &'static str,
    purpose: &'static str,
    argv: Vec<String>,
    notes: &[&str],
) -> ExtractionCandidate {
    ExtractionCandidate {
        tool,
        stage,
        platform,
        purpose,
        argv,
        notes: notes.iter().map(|s| s.to_string()).collect(),
    }
}

/// Build the extraction plan for an inspected container. Pure: it
/// substitutes paths into argv templates and executes nothing.
/// Relative source/destination paths are flagged, since an external
/// tool's working directory is the caller's problem to pin down.
pub fn extraction_plan(inspection: &Inspection, source: &Path, dest_dir: &Path) -> ExtractionPlan {
    let src = source.display().to_string();
    let dst = dest_dir.display().to_string();
    let mut plan = ExtractionPlan {
        kind: inspection.kind,
        status: inspection.status,
        source: source.to_path_buf(),
        dest_dir: dest_dir.to_path_buf(),
        candidates: Vec::new(),
        preconditions: vec![
            "user approves spawning the chosen external tool (guardian spawn-process=deny by default)"
                .to_string(),
            format!("destination {dst} is a fresh, empty directory owned by the user"),
        ],
        postconditions: vec![
            "validate every extracted entry with validate_entries before trusting any path"
                .to_string(),
            "classify the result with classify_install_plan; scripts are never auto-run"
                .to_string(),
            "re-plan the inner .app/Mach-O through the bundle/Darling path".to_string(),
            "verify no in-bundle symlinks were dropped by the extractor (7z 'dangerous link' loss broke Audacity QML); recreate in-bundle links only, never escaping ones".to_string(),
        ],
        blockers: inspection.blockers.clone(),
        never_execute_in_library: true,
        scripts_auto_run: false,
        guardian_note: GUARDIAN_NOTE,
    };
    if !source.is_absolute() {
        plan.preconditions.push(format!(
            "source {src} is relative; pin the external tool's working directory or absolutise it first"
        ));
    }
    if !dest_dir.is_absolute() {
        plan.preconditions.push(format!(
            "destination {dst} is relative; pin the external tool's working directory or absolutise it first"
        ));
    }
    if dest_dir == Path::new("/") {
        plan.blockers.push(
            "destination is the filesystem root; refusing to plan extraction there".to_string(),
        );
        return plan;
    }

    let xar_candidates = |plan: &mut ExtractionPlan| {
        plan.candidates.push(candidate(
            "xar",
            1,
            "any",
            "extract the xar archive (Payload, Scripts, PackageInfo, ...)",
            vec![
                "xar".into(),
                "-x".into(),
                "-f".into(),
                src.clone(),
                "-C".into(),
                dst.clone(),
            ],
            &["reference xar tool; may need building on Linux"],
        ));
        plan.candidates.push(candidate(
            "bsdtar",
            1,
            "linux",
            "extract the xar archive via libarchive",
            vec![
                "bsdtar".into(),
                "-xvf".into(),
                src.clone(),
                "-C".into(),
                dst.clone(),
            ],
            &["libarchive reads xar; listing first with -tvf is safer"],
        ));
        plan.candidates.push(candidate(
            "7z",
            1,
            "any",
            "extract the xar archive",
            vec!["7z".into(), "x".into(), src.clone(), format!("-o{dst}")],
            &["p7zip/7-Zip xar support varies by build; verify the listing"],
        ));
        // Stage 2: the Payload inside is usually a cpio archive,
        // often gzip/bzip2/xz-compressed; Scripts is similar and is
        // extracted for inspection only, never executed.
        plan.candidates.push(candidate(
            "bsdtar",
            2,
            "linux",
            "extract the inner Payload archive found at stage 1",
            vec![
                "bsdtar".into(),
                "-xvf".into(),
                format!("{dst}/Payload"),
                "-C".into(),
                format!("{dst}/payload-root"),
            ],
            &[
                "Payload may be named Payload with no extension; check the stage-1 listing",
                "extract Scripts the same way for inspection only; never run preinstall/postinstall",
            ],
        ));
    };

    match inspection.kind {
        ContainerKind::PkgXar => xar_candidates(&mut plan),
        ContainerKind::Mpkg => {
            xar_candidates(&mut plan);
            plan.preconditions.push(
                "metapackage: extraction only exposes component .pkg files and the Distribution definition; choices are not honoured and each component is re-inspected separately"
                    .to_string(),
            );
        }
        ContainerKind::DmgUdIF => {
            plan.candidates.push(candidate(
                "7z",
                1,
                "any",
                "extract the UDIF image filesystem directly",
                vec!["7z".into(), "x".into(), src.clone(), format!("-o{dst}")],
                &[
                    "handles many UDIF compression types and HFS+; APFS support varies by build",
                    "symlinks in the image must still pass validate_entries",
                    "WARNING (Audacity 4.0.2, 2026-12-30): 7z drops in-bundle symlinks it calls 'dangerous link' (QML plugin links, framework soname links), breaking Qt apps at QML load; extraction must preserve or recreate every in-bundle symlink and verify none were dropped before launching",
                ],
            ));
            plan.candidates.push(candidate(
                "dmg2img",
                1,
                "linux",
                "convert the UDIF image to a raw disk image",
                vec![
                    "dmg2img".into(),
                    src.clone(),
                    format!("{dst}/image.img"),
                ],
                &[
                    "stage 2 (not planned here): read image.img with 7z or a user-approved mount; this library never mounts",
                ],
            ));
            plan.candidates.push(candidate(
                "hdiutil",
                1,
                "macos",
                "attach the image read-only at a mount point",
                vec![
                    "hdiutil".into(),
                    "attach".into(),
                    "-readonly".into(),
                    "-nobrowse".into(),
                    "-mountpoint".into(),
                    dst.clone(),
                    src.clone(),
                ],
                &[
                    "macOS only; not available on the Linux host",
                    "detach with hdiutil detach afterwards; copy the .app out before detaching",
                ],
            ));
        }
        ContainerKind::DmgEncrypted => {
            plan.candidates.push(candidate(
                "hdiutil",
                1,
                "macos",
                "attach the encrypted image (user supplies the password interactively)",
                vec![
                    "hdiutil".into(),
                    "attach".into(),
                    "-readonly".into(),
                    "-nobrowse".into(),
                    "-mountpoint".into(),
                    dst.clone(),
                    src.clone(),
                ],
                &[
                    "macOS only; hdiutil prompts for the password itself",
                    "never pass the password via argv, environment, or this library",
                ],
            ));
            plan.blockers.push(
                "no Linux candidate is planned for an encrypted image; decrypting is the user's action on a platform with a real dmg tool"
                    .to_string(),
            );
        }
        ContainerKind::PkgBundleDir => {
            plan.blockers.push(
                "legacy .pkg bundle: no container extraction candidate; its Contents/Archive payload archive needs manual, user-approved handling"
                    .to_string(),
            );
        }
        ContainerKind::Unknown => {
            plan.blockers.push(
                "unknown container: no extraction candidate is planned for unidentified bytes"
                    .to_string(),
            );
        }
    }
    plan
}

// ------------------------------------------------- entry path validation

/// Kind of an extracted entry, as reported by whatever listed it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EntryKind {
    File,
    Directory,
    Symlink,
    Hardlink,
    DeviceNode,
    Fifo,
    Socket,
    Other,
}

impl EntryKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            EntryKind::File => "file",
            EntryKind::Directory => "directory",
            EntryKind::Symlink => "symlink",
            EntryKind::Hardlink => "hardlink",
            EntryKind::DeviceNode => "device-node",
            EntryKind::Fifo => "fifo",
            EntryKind::Socket => "socket",
            EntryKind::Other => "other",
        }
    }
    /// Classify from a Unix mode's file-type bits (`S_IFMT`).
    pub fn from_unix_mode(mode: u32) -> Self {
        match mode & 0o170000 {
            0o100000 => EntryKind::File,
            0o040000 => EntryKind::Directory,
            0o120000 => EntryKind::Symlink,
            0o020000 | 0o060000 => EntryKind::DeviceNode, // char / block
            0o010000 => EntryKind::Fifo,
            0o140000 => EntryKind::Socket,
            _ => EntryKind::Other,
        }
    }
    pub fn is_special(&self) -> bool {
        matches!(
            self,
            EntryKind::DeviceNode | EntryKind::Fifo | EntryKind::Socket
        )
    }
}

/// One entry from an extracted/listed container. Paths use `/`
/// separators as stored in xar/cpio/UDIF listings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractedEntry {
    pub path: String,
    pub kind: EntryKind,
    pub link_target: Option<String>,
    pub mode: Option<u32>,
    pub size: Option<u64>,
}

impl ExtractedEntry {
    pub fn file(path: impl Into<String>) -> Self {
        Self::new(path, EntryKind::File)
    }
    pub fn directory(path: impl Into<String>) -> Self {
        Self::new(path, EntryKind::Directory)
    }
    pub fn symlink(path: impl Into<String>, target: impl Into<String>) -> Self {
        let mut e = Self::new(path, EntryKind::Symlink);
        e.link_target = Some(target.into());
        e
    }
    pub fn hardlink(path: impl Into<String>, target: impl Into<String>) -> Self {
        let mut e = Self::new(path, EntryKind::Hardlink);
        e.link_target = Some(target.into());
        e
    }
    pub fn device_node(path: impl Into<String>) -> Self {
        Self::new(path, EntryKind::DeviceNode)
    }
    pub fn new(path: impl Into<String>, kind: EntryKind) -> Self {
        ExtractedEntry {
            path: path.into(),
            kind,
            link_target: None,
            mode: None,
            size: None,
        }
    }
    pub fn with_mode(mut self, mode: u32) -> Self {
        self.mode = Some(mode);
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IssueSeverity {
    Error,
    Warning,
}

impl IssueSeverity {
    pub fn as_str(&self) -> &'static str {
        match self {
            IssueSeverity::Error => "error",
            IssueSeverity::Warning => "warning",
        }
    }
}

/// One validation finding. `code` is stable for JSON consumers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryIssue {
    pub code: &'static str,
    pub severity: IssueSeverity,
    pub message: String,
}

impl EntryIssue {
    fn error(code: &'static str, message: String) -> Self {
        EntryIssue {
            code,
            severity: IssueSeverity::Error,
            message,
        }
    }
    fn warning(code: &'static str, message: String) -> Self {
        EntryIssue {
            code,
            severity: IssueSeverity::Warning,
            message,
        }
    }
    pub fn to_json(&self) -> String {
        format!(
            "{{\"code\":{},\"severity\":{},\"message\":{}}}",
            json_str(self.code),
            json_str(self.severity.as_str()),
            json_str(&self.message),
        )
    }
}

/// Validation outcome for one entry. `normalized` is the lexical
/// destination-relative path (`.`/duplicate separators removed) when
/// the path itself is usable; it is `None` on any path error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryValidation {
    pub path: String,
    pub kind: EntryKind,
    pub ok: bool,
    pub normalized: Option<PathBuf>,
    pub issues: Vec<EntryIssue>,
}

impl EntryValidation {
    pub fn to_json(&self) -> String {
        let issues: Vec<String> = self.issues.iter().map(|i| i.to_json()).collect();
        format!(
            "{{\"path\":{},\"kind\":{},\"ok\":{},\"normalized\":{},\"issues\":[{}]}}",
            json_str(&self.path),
            json_str(self.kind.as_str()),
            self.ok,
            opt_json_str(
                self.normalized
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .as_deref()
            ),
            issues.join(","),
        )
    }
}

/// Lexically normalise a `/`-separated archive path. Returns the
/// component list, or the issue that makes it unusable. Any `..`
/// component is rejected outright, even one that would net out
/// inside the destination: extractors and later tools do not all
/// resolve paths the same way, so the safe rule is the strict one.
fn normalize_archive_path(path: &str) -> std::result::Result<Vec<String>, EntryIssue> {
    if path.is_empty() {
        return Err(EntryIssue::error(
            "empty-path",
            "entry path is empty".to_string(),
        ));
    }
    if path.contains('\0') {
        return Err(EntryIssue::error(
            "nul-byte",
            "entry path contains a NUL byte".to_string(),
        ));
    }
    if path.starts_with('/') {
        return Err(EntryIssue::error(
            "absolute-path",
            format!("entry path {path:?} is absolute; extraction must stay under the destination"),
        ));
    }
    if path.contains('\\') {
        return Err(EntryIssue::error(
            "backslash-separator",
            format!("entry path {path:?} contains a backslash; separator confusion is rejected"),
        ));
    }
    let bytes = path.as_bytes();
    if bytes.len() >= 2 && bytes[1] == b':' && bytes[0].is_ascii_alphabetic() {
        return Err(EntryIssue::error(
            "drive-prefix",
            format!("entry path {path:?} carries a drive prefix"),
        ));
    }
    let mut parts: Vec<String> = Vec::new();
    for comp in path.split('/') {
        match comp {
            "" | "." => {}
            ".." => {
                return Err(EntryIssue::error(
                    "traversal",
                    format!("entry path {path:?} contains a .. component"),
                ));
            }
            other => parts.push(other.to_string()),
        }
    }
    if parts.is_empty() {
        return Err(EntryIssue::error(
            "empty-path",
            format!("entry path {path:?} names the destination itself, not an entry in it"),
        ));
    }
    Ok(parts)
}

/// Resolve a symlink target lexically against the link's parent
/// components. `None` means it escapes the destination root.
fn resolve_link_target(parent: &[String], target: &str) -> Option<Vec<String>> {
    let mut parts: Vec<String> = parent.to_vec();
    for comp in target.split('/') {
        match comp {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            other => parts.push(other.to_string()),
        }
    }
    Some(parts)
}

/// Validate one extracted entry against a destination root. Purely
/// lexical: the filesystem is not touched, so a caller must still
/// extract without following symlinks and re-validate on disk.
pub fn validate_entry(entry: &ExtractedEntry, dest_root: &Path) -> EntryValidation {
    let mut issues: Vec<EntryIssue> = Vec::new();
    let mut normalized: Option<PathBuf> = None;
    let mut parts: Vec<String> = Vec::new();

    match normalize_archive_path(&entry.path) {
        Ok(p) => {
            parts = p;
            let mut joined = PathBuf::new();
            for part in &parts {
                joined.push(part);
            }
            // Defence in depth: the lexical join must stay relative
            // and component-for-component equal to what we checked.
            debug_assert!(joined
                .components()
                .all(|c| matches!(c, Component::Normal(_))));
            normalized = Some(joined);
        }
        Err(issue) => issues.push(issue),
    }

    if entry.path.chars().any(|c| c.is_control() && c != '\0') {
        issues.push(EntryIssue::warning(
            "control-character",
            format!("entry path {:?} contains control characters", entry.path),
        ));
    }

    // Special files are never extracted, whatever the listing claims.
    let mode_kind = entry.mode.map(EntryKind::from_unix_mode);
    if entry.kind.is_special() || mode_kind.is_some_and(|k| k.is_special()) {
        let what = if entry.kind.is_special() {
            entry.kind
        } else {
            mode_kind.unwrap()
        };
        issues.push(EntryIssue::error(
            "special-file",
            format!(
                "entry {:?} is a {} ; device nodes, fifos and sockets are never extracted",
                entry.path,
                what.as_str()
            ),
        ));
    }
    if let (Some(mk), true) = (mode_kind, entry.mode.is_some()) {
        if mk != entry.kind && mk != EntryKind::Other && entry.kind != EntryKind::Hardlink {
            issues.push(EntryIssue::warning(
                "kind-mode-mismatch",
                format!(
                    "entry {:?} is listed as {} but its mode says {}",
                    entry.path,
                    entry.kind.as_str(),
                    mk.as_str()
                ),
            ));
        }
    }
    if let Some(mode) = entry.mode {
        if mode & 0o6000 != 0 {
            issues.push(EntryIssue::warning(
                "setuid-setgid",
                format!(
                    "entry {:?} carries setuid/setgid bits ({mode:o}); strip them on extraction",
                    entry.path
                ),
            ));
        }
    }

    match entry.kind {
        EntryKind::Symlink => match &entry.link_target {
            None => issues.push(EntryIssue::error(
                "missing-link-target",
                format!("symlink {:?} has no target", entry.path),
            )),
            Some(target) => {
                if target.starts_with('/') {
                    issues.push(EntryIssue::error(
                        "symlink-absolute",
                        format!(
                            "symlink {:?} points at absolute target {target:?}, outside the destination {}",
                            entry.path,
                            dest_root.display()
                        ),
                    ));
                } else if target.contains('\\') || target.contains('\0') {
                    issues.push(EntryIssue::error(
                        "symlink-escape",
                        format!(
                            "symlink {:?} target {target:?} is not a clean relative path",
                            entry.path
                        ),
                    ));
                } else {
                    let parent = if parts.is_empty() {
                        &[][..]
                    } else {
                        &parts[..parts.len() - 1]
                    };
                    match resolve_link_target(parent, target) {
                        None => issues.push(EntryIssue::error(
                            "symlink-escape",
                            format!(
                                "symlink {:?} target {target:?} escapes the destination {}",
                                entry.path,
                                dest_root.display()
                            ),
                        )),
                        Some(_) => issues.push(EntryIssue::warning(
                            "symlink-internal",
                            format!(
                                "symlink {:?} stays inside the destination lexically; do not follow it during extraction and re-validate on disk",
                                entry.path
                            ),
                        )),
                    }
                }
            }
        },
        EntryKind::Hardlink => match &entry.link_target {
            None => issues.push(EntryIssue::error(
                "missing-link-target",
                format!("hardlink {:?} has no target", entry.path),
            )),
            Some(target) => {
                // Hardlink targets in archives name another archive
                // entry, i.e. they are destination-root-relative.
                if let Err(mut issue) = normalize_archive_path(target) {
                    issue.code = if issue.code == "absolute-path" {
                        "hardlink-absolute"
                    } else {
                        "hardlink-escape"
                    };
                    issue.message = format!(
                        "hardlink {:?} target {target:?} is not a safe in-archive path: {}",
                        entry.path, issue.message
                    );
                    issues.push(issue);
                }
            }
        },
        _ => {
            if entry.link_target.is_some() {
                issues.push(EntryIssue::warning(
                    "unexpected-link-target",
                    format!(
                        "entry {:?} is a {} but carries a link target",
                        entry.path,
                        entry.kind.as_str()
                    ),
                ));
            }
        }
    }

    let ok = !issues.iter().any(|i| i.severity == IssueSeverity::Error);
    if !ok
        && issues.iter().any(|i| {
            matches!(
                i.code,
                "empty-path"
                    | "absolute-path"
                    | "traversal"
                    | "backslash-separator"
                    | "drive-prefix"
                    | "nul-byte"
            )
        })
    {
        normalized = None;
    }
    EntryValidation {
        path: entry.path.clone(),
        kind: entry.kind,
        ok,
        normalized,
        issues,
    }
}

/// Batch validation result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryReport {
    pub dest_root: PathBuf,
    pub validations: Vec<EntryValidation>,
    pub ok_count: usize,
    pub rejected_count: usize,
}

impl EntryReport {
    pub fn all_ok(&self) -> bool {
        self.rejected_count == 0
    }
    pub fn to_json(&self) -> String {
        let validations: Vec<String> = self.validations.iter().map(|v| v.to_json()).collect();
        format!(
            "{{\"dest_root\":{},\"all_ok\":{},\"ok_count\":{},\"rejected_count\":{},\"validations\":[{}]}}",
            json_str(&self.dest_root.display().to_string()),
            self.all_ok(),
            self.ok_count,
            self.rejected_count,
            validations.join(","),
        )
    }
}

/// Validate a whole listing. Beyond per-entry checks this catches
/// duplicate normalised paths and the symlink-then-write-through
/// attack: an entry whose path passes *through* an earlier symlink
/// entry is rejected even if both look fine alone.
pub fn validate_entries(entries: &[ExtractedEntry], dest_root: &Path) -> EntryReport {
    let mut validations: Vec<EntryValidation> = entries
        .iter()
        .map(|e| validate_entry(e, dest_root))
        .collect();

    let mut seen: Vec<(String, usize)> = Vec::new();
    for (idx, v) in validations.iter_mut().enumerate() {
        if let Some(norm) = &v.normalized {
            let key = norm.display().to_string();
            if let Some((_, first)) = seen.iter().find(|(k, _)| *k == key) {
                let first = *first;
                v.issues.push(EntryIssue::error(
                    "duplicate-path",
                    format!(
                        "entry {:?} duplicates the normalised path of entry {first}",
                        v.path
                    ),
                ));
                v.ok = false;
            } else {
                seen.push((key, idx));
            }
        }
    }

    let symlink_paths: Vec<String> = entries
        .iter()
        .zip(validations.iter())
        .filter(|(e, _)| e.kind == EntryKind::Symlink)
        .filter_map(|(_, v)| v.normalized.as_ref().map(|p| p.display().to_string()))
        .collect();
    for v in validations.iter_mut() {
        if let Some(norm) = &v.normalized {
            let key = norm.display().to_string();
            for link in &symlink_paths {
                if key.len() > link.len()
                    && key.starts_with(link.as_str())
                    && key.as_bytes()[link.len()] == b'/'
                {
                    v.issues.push(EntryIssue::error(
                        "path-through-symlink",
                        format!(
                            "entry {:?} is written through symlink entry {link:?}; extraction order could redirect it outside the destination",
                            v.path
                        ),
                    ));
                    v.ok = false;
                }
            }
        }
    }

    let ok_count = validations.iter().filter(|v| v.ok).count();
    EntryReport {
        dest_root: dest_root.to_path_buf(),
        rejected_count: validations.len() - ok_count,
        ok_count,
        validations,
    }
}

// ---------------------------------------------- install-plan classification

/// Role of one extracted path in an installer/disk-image layout.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EntryRole {
    /// Inside (or the root of) a `.app` bundle payload.
    AppPayload,
    /// preinstall/postinstall/preupgrade/postupgrade, `Scripts/…`,
    /// or a script file in an installer position.
    InstallerScript,
    /// A nested component `.pkg`/`.mpkg`.
    ComponentPackage,
    /// `Distribution` / `distribution.dist` metapackage definition.
    Distribution,
    /// `PackageInfo` component metadata.
    PackageInfo,
    /// `Payload` / `Bom` / `Archive.pax.gz` payload archives.
    PayloadArchive,
    /// `Library/LaunchDaemons/…` — root persistence.
    LaunchDaemon,
    /// `Library/LaunchAgents/…` — user-session persistence.
    LaunchAgent,
    /// `.kext` kernel extension.
    KernelExtension,
    /// `Library/PrivilegedHelperTools/…` and friends.
    PrivilegedHelper,
    OrdinaryFile,
}

impl EntryRole {
    pub fn as_str(&self) -> &'static str {
        match self {
            EntryRole::AppPayload => "app-payload",
            EntryRole::InstallerScript => "installer-script",
            EntryRole::ComponentPackage => "component-package",
            EntryRole::Distribution => "distribution",
            EntryRole::PackageInfo => "package-info",
            EntryRole::PayloadArchive => "payload-archive",
            EntryRole::LaunchDaemon => "launch-daemon",
            EntryRole::LaunchAgent => "launch-agent",
            EntryRole::KernelExtension => "kernel-extension",
            EntryRole::PrivilegedHelper => "privileged-helper",
            EntryRole::OrdinaryFile => "ordinary-file",
        }
    }
}

fn path_components(path: &str) -> Vec<String> {
    path.split('/')
        .filter(|c| !c.is_empty() && *c != ".")
        .map(|c| c.to_string())
        .collect()
}

fn has_suffix_ci(name: &str, suffix: &str) -> bool {
    name.len() >= suffix.len() && name[name.len() - suffix.len()..].eq_ignore_ascii_case(suffix)
}

/// Classify one extracted path by layout conventions. Order matters:
/// a script *inside* an `.app` is app payload (it ships with the
/// app and only runs if the app runs it), while `Scripts/…` beside
/// a `Payload` is an installer script and is never auto-run.
pub fn classify_entry_role(path: &str) -> EntryRole {
    let comps = path_components(path);
    if comps.is_empty() {
        return EntryRole::OrdinaryFile;
    }
    let base = comps[comps.len() - 1].as_str();
    let lower: Vec<String> = comps.iter().map(|c| c.to_ascii_lowercase()).collect();

    // Installer positions win over app payload only outside a .app:
    // `Foo.app/Contents/Resources/postinstall` is the app's business.
    let in_app = lower.iter().any(|c| c.ends_with(".app"));
    if !in_app {
        const SCRIPT_NAMES: &[&str] = &[
            "preinstall",
            "postinstall",
            "preupgrade",
            "postupgrade",
            "preflight",
            "postflight",
        ];
        if SCRIPT_NAMES.contains(&base.to_ascii_lowercase().as_str()) {
            return EntryRole::InstallerScript;
        }
        if lower.iter().any(|c| c == "scripts") {
            return EntryRole::InstallerScript;
        }
    }

    if lower.iter().any(|c| c == "launchdaemons") {
        return EntryRole::LaunchDaemon;
    }
    if lower.iter().any(|c| c == "launchagents") {
        return EntryRole::LaunchAgent;
    }
    if lower.iter().any(|c| c.ends_with(".kext")) {
        return EntryRole::KernelExtension;
    }
    if lower.iter().any(|c| c == "privilegedhelpertools") {
        return EntryRole::PrivilegedHelper;
    }
    if base.eq_ignore_ascii_case("distribution") || base.eq_ignore_ascii_case("distribution.dist") {
        return EntryRole::Distribution;
    }
    if base.eq_ignore_ascii_case("packageinfo") {
        return EntryRole::PackageInfo;
    }
    if base.eq_ignore_ascii_case("payload")
        || base.eq_ignore_ascii_case("bom")
        || has_suffix_ci(base, ".pax.gz")
        || has_suffix_ci(base, ".cpio")
        || has_suffix_ci(base, ".cpio.gz")
    {
        return EntryRole::PayloadArchive;
    }
    if has_suffix_ci(base, ".pkg") || has_suffix_ci(base, ".mpkg") {
        return EntryRole::ComponentPackage;
    }
    if in_app {
        return EntryRole::AppPayload;
    }
    // A bare script outside an app and outside Scripts/ still gets
    // the cautious label: nothing here will run it either way.
    if [".sh", ".bash", ".zsh", ".pl", ".py", ".rb", ".command"]
        .iter()
        .any(|s| has_suffix_ci(base, s))
    {
        return EntryRole::InstallerScript;
    }
    EntryRole::OrdinaryFile
}

/// Overall shape of an extracted installer/image listing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum InstallClassification {
    /// `.app` payload, no installer scripts found.
    AppPayloadOnly,
    /// `.app` payload plus installer scripts (scripts refused).
    AppPayloadWithScripts,
    /// Scripts but no app payload: nothing launchable to re-plan.
    ScriptsOnly,
    /// Nested component packages (metapackage shape).
    ComponentPackages,
    /// System-level payload: launch daemons, kexts, privileged
    /// helpers — not a user app install.
    SystemPayload,
    /// Payload archives/metadata only; needs another extraction
    /// stage before classification can see the app.
    PayloadArchiveOnly,
    UnknownPayload,
    Empty,
}

impl InstallClassification {
    pub fn as_str(&self) -> &'static str {
        match self {
            InstallClassification::AppPayloadOnly => "app-payload-only",
            InstallClassification::AppPayloadWithScripts => "app-payload-with-scripts",
            InstallClassification::ScriptsOnly => "scripts-only",
            InstallClassification::ComponentPackages => "component-packages",
            InstallClassification::SystemPayload => "system-payload",
            InstallClassification::PayloadArchiveOnly => "payload-archive-only",
            InstallClassification::UnknownPayload => "unknown-payload",
            InstallClassification::Empty => "empty",
        }
    }
}

/// Install plan over an extracted listing. `scripts_auto_run` is
/// always false; scripts are listed so a human can read them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallPlan {
    pub classification: InstallClassification,
    /// Rootmost `.app` bundle paths found.
    pub app_payloads: Vec<String>,
    pub scripts: Vec<String>,
    pub component_packages: Vec<String>,
    pub system_entries: Vec<String>,
    pub payload_archives: Vec<String>,
    pub ordinary_file_count: usize,
    pub scripts_auto_run: bool,
    pub guardian_note: &'static str,
    pub blockers: Vec<String>,
    pub next_steps: Vec<String>,
}

impl InstallPlan {
    pub fn to_json(&self) -> String {
        format!(
            "{{\"classification\":{},\"app_payloads\":{},\"scripts\":{},\
             \"component_packages\":{},\"system_entries\":{},\"payload_archives\":{},\
             \"ordinary_file_count\":{},\"scripts_auto_run\":{},\"guardian_note\":{},\
             \"blockers\":{},\"next_steps\":{}}}",
            json_str(self.classification.as_str()),
            json_string_array(&self.app_payloads),
            json_string_array(&self.scripts),
            json_string_array(&self.component_packages),
            json_string_array(&self.system_entries),
            json_string_array(&self.payload_archives),
            self.ordinary_file_count,
            self.scripts_auto_run,
            json_str(self.guardian_note),
            json_string_array(&self.blockers),
            json_string_array(&self.next_steps),
        )
    }
}

/// Classify an extracted listing (entry paths, any order). Pure
/// name/layout analysis: file contents are not read, so a payload
/// that is really a script under an innocent name is out of scope —
/// which is exactly why nothing extracted is ever executed here.
pub fn classify_install_plan<'a, I>(paths: I) -> InstallPlan
where
    I: IntoIterator<Item = &'a str>,
{
    let mut app_payloads: Vec<String> = Vec::new();
    let mut scripts = Vec::new();
    let mut component_packages = Vec::new();
    let mut system_entries = Vec::new();
    let mut payload_archives = Vec::new();
    let mut ordinary_file_count = 0usize;
    let mut saw_any = false;
    let mut saw_distribution = false;

    for path in paths {
        saw_any = true;
        // Record each .app root once, at its shallowest occurrence.
        let comps = path_components(path);
        if let Some(idx) = comps.iter().position(|c| has_suffix_ci(c, ".app")) {
            let root = comps[..=idx].join("/");
            if !app_payloads.contains(&root) {
                app_payloads.push(root);
            }
        }
        match classify_entry_role(path) {
            EntryRole::AppPayload => {}
            EntryRole::InstallerScript => scripts.push(path.to_string()),
            EntryRole::ComponentPackage => component_packages.push(path.to_string()),
            EntryRole::Distribution => saw_distribution = true,
            EntryRole::PackageInfo => {}
            EntryRole::PayloadArchive => payload_archives.push(path.to_string()),
            EntryRole::LaunchDaemon
            | EntryRole::LaunchAgent
            | EntryRole::KernelExtension
            | EntryRole::PrivilegedHelper => system_entries.push(path.to_string()),
            EntryRole::OrdinaryFile => ordinary_file_count += 1,
        }
    }

    let classification = if !saw_any {
        InstallClassification::Empty
    } else if !system_entries.is_empty() && app_payloads.is_empty() {
        InstallClassification::SystemPayload
    } else if !app_payloads.is_empty() && !scripts.is_empty() {
        InstallClassification::AppPayloadWithScripts
    } else if !app_payloads.is_empty() {
        InstallClassification::AppPayloadOnly
    } else if !component_packages.is_empty() || saw_distribution {
        InstallClassification::ComponentPackages
    } else if !scripts.is_empty() && payload_archives.is_empty() {
        InstallClassification::ScriptsOnly
    } else if !payload_archives.is_empty() {
        InstallClassification::PayloadArchiveOnly
    } else {
        InstallClassification::UnknownPayload
    };

    let mut blockers = Vec::new();
    let mut next_steps = Vec::new();
    if !scripts.is_empty() {
        blockers.push(format!(
            "{} installer script(s) present; scripts are never auto-run (guardian spawn-process=deny) — read them manually if at all",
            scripts.len()
        ));
    }
    if !system_entries.is_empty() {
        blockers.push(format!(
            "{} system-level entr{} (launch daemon/agent, kext, or privileged helper); not installed by this engine",
            system_entries.len(),
            if system_entries.len() == 1 { "y" } else { "ies" }
        ));
    }
    match classification {
        InstallClassification::AppPayloadOnly | InstallClassification::AppPayloadWithScripts => {
            next_steps.push(
                "re-plan the .app payload through the bundle/Darling path; ignore installer scripts"
                    .to_string(),
            );
        }
        InstallClassification::ComponentPackages => {
            next_steps.push(
                "inspect each component .pkg separately with inspect_path; Distribution choices are not honoured"
                    .to_string(),
            );
        }
        InstallClassification::PayloadArchiveOnly => {
            next_steps.push(
                "extract the Payload archive (stage 2 of the extraction plan), validate entries, then classify again"
                    .to_string(),
            );
        }
        InstallClassification::ScriptsOnly => {
            blockers.push(
                "no app payload found; an installer that is only scripts has nothing to launch"
                    .to_string(),
            );
        }
        InstallClassification::Empty => {
            blockers.push("empty listing; nothing to classify".to_string());
        }
        InstallClassification::SystemPayload | InstallClassification::UnknownPayload => {
            next_steps.push(
                "no user .app payload identified; do not install system payload or unknown files"
                    .to_string(),
            );
        }
    }

    InstallPlan {
        classification,
        app_payloads,
        scripts,
        component_packages,
        system_entries,
        payload_archives,
        ordinary_file_count,
        scripts_auto_run: false,
        guardian_note: GUARDIAN_NOTE,
        blockers,
        next_steps,
    }
}

// ------------------------------------------------------------------ JSON

/// JSON-escape a string body (no surrounding quotes).
pub fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

/// Quoted, escaped JSON string.
pub fn json_str(s: &str) -> String {
    format!("\"{}\"", json_escape(s))
}

/// JSON string or `null`.
pub fn opt_json_str(s: Option<&str>) -> String {
    match s {
        Some(s) => json_str(s),
        None => "null".to_string(),
    }
}

/// JSON number or `null`.
pub fn opt_u64_json(v: Option<u64>) -> String {
    match v {
        Some(v) => v.to_string(),
        None => "null".to_string(),
    }
}

/// JSON array of strings.
pub fn json_string_array(items: &[String]) -> String {
    let inner: Vec<String> = items.iter().map(|s| json_str(s)).collect();
    format!("[{}]", inner.join(","))
}
