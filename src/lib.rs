//! engine-darling: inspect macOS Mach-O binaries and build a launch plan
//! for running them on amd64 Linux (Debian Trixie) via Darling.
//!
//! Std-only. This crate does NOT emulate anything itself: Darling is the
//! runtime. We parse just enough Mach-O to answer "is there an x86_64
//! or i386 slice we could hand to Darling?" (AI-SPEC §4 rule 3:
//! `macho` + `x86_64`/`i386` -> `darling`/`macos-macho`, matching
//! router and guardian; a fat binary prefers its x86_64 slice and
//! falls back to i386. Known format on a non-x86 arch (arm64, ppc,
//! ...) -> `vm-later` / `wrong-arch`, never a plan; unknown bytes ->
//! `deny` / `unknown-format`; `qemu`/`wasm` are later engines and
//! never approvable here),
//! probe for `darling` on PATH / in known install locations
//! (`/opt/darling/bin`, …), and emit a dry-run-by-default
//! launch plan as JSON (AI-SPEC §6 fields, §5 guardian defaults).
//!
//! Vocabulary: spec names are normative (`format:"macho"`,
//! `arch:"aarch64"`). The guardian crate still spells these
//! `mach-o` / `arm64`, so descriptors also carry `guardian_format` /
//! `guardian_arch` for it; do not feed spec names to guardian yet.
//! Headless engine: probe/plan JSON is surfaced by the launcher
//! and GUI; this crate draws no UI.

use std::ffi::OsStr;
use std::fmt;
use std::path::{Path, PathBuf};

pub mod app_matrix;
pub mod bundle;
pub mod bundled_pack;
pub mod diag;
pub mod gui_detect;
pub mod host_libs;
pub mod pkg_dmg;

// Mach-O magics, as read little-endian from the first 4 bytes.
pub const MH_MAGIC_64_LE: u32 = 0xfeed_facf; // bytes CF FA ED FE (native LE thin64)
pub const MH_CIGAM_64_LE: u32 = 0xcffa_edfe; // bytes FE ED FA CF (BE thin64)
pub const MH_MAGIC_LE: u32 = 0xfeed_face; // bytes CE FA ED FE (native LE thin32)
pub const MH_CIGAM_LE: u32 = 0xcefa_edfe; // bytes FE ED FA CE (BE thin32)
pub const FAT_MAGIC_LE: u32 = 0xbeba_feca; // bytes CA FE BA BE (BE fat header)
pub const FAT_CIGAM_LE: u32 = 0xcafe_babe; // bytes BE BA FE CA (LE fat header)
pub const FAT_MAGIC_64_LE: u32 = 0xbfba_feca; // bytes CA FE BA BF (BE fat64)
pub const FAT_CIGAM_64_LE: u32 = 0xcafe_babf; // bytes BF BA FE CA (LE fat64)

// cputype values (CPU_ARCH_ABI64 = 0x0100_0000).
pub const CPU_TYPE_X86: u32 = 7;
pub const CPU_TYPE_X86_64: u32 = 0x0100_0007;
pub const CPU_TYPE_ARM: u32 = 12;
pub const CPU_TYPE_ARM64: u32 = 0x0100_000c;
pub const CPU_TYPE_ARM64_32: u32 = 0x0200_000c;
pub const CPU_TYPE_POWERPC: u32 = 18;
pub const CPU_TYPE_POWERPC64: u32 = 0x0100_0012;

/// Sanity cap on fat slice count; real universal binaries have a handful.
pub const MAX_FAT_SLICES: u32 = 64;

/// Spec arch name (AI-SPEC §4): only `x86_64`/`i386`/`aarch64`/`arm`/
/// `other`/`none` exist there, so ppc/unknown collapse to `other`.
pub fn arch_name(cputype: u32) -> &'static str {
    match cputype {
        CPU_TYPE_X86 => "i386",
        CPU_TYPE_X86_64 => "x86_64",
        CPU_TYPE_ARM | CPU_TYPE_ARM64_32 => "arm",
        CPU_TYPE_ARM64 => "aarch64",
        _ => "other",
    }
}

/// Guardian-crate arch spelling for the same cputype (`arm64`, not
/// `aarch64`; it has no `other`, so unknown cputypes stay `unknown`
/// and guardian will deny them, which is the safe direction).
pub fn guardian_arch_name(cputype: u32) -> &'static str {
    match cputype {
        CPU_TYPE_X86 => "i386",
        CPU_TYPE_X86_64 => "x86_64",
        CPU_TYPE_ARM | CPU_TYPE_ARM64_32 => "arm",
        CPU_TYPE_ARM64 => "arm64",
        _ => "unknown",
    }
}

/// Address width in bits for a Mach-O CPU type.
pub fn arch_bits(cputype: u32) -> u32 {
    match cputype {
        CPU_TYPE_X86_64 | CPU_TYPE_ARM64 | CPU_TYPE_POWERPC64 => 64,
        CPU_TYPE_X86 | CPU_TYPE_ARM | CPU_TYPE_ARM64_32 | CPU_TYPE_POWERPC => 32,
        _ => 0,
    }
}

/// Spec §5 foreign-engine guardian defaults (assumption in the spec,
/// maintainer confirmation pending), in spec capability/verdict vocabulary. Note the
/// guardian crate's own vocabulary differs (`fs-home`/`net`/
/// `exec-child`, `allow`/`warn`/`deny`); these verdicts are the
/// plan's §6 record, not a guardian-crate request.
pub const GUARDIAN_DEFAULTS: &[(&str, &str)] = &[
    ("display", "allow"),
    ("audio", "allow"),
    ("fs-read-home", "ask"),
    ("fs-write-home", "ask"),
    ("network", "ask"),
    ("clipboard", "ask"),
    ("devices", "ask"),
    ("fs-read-system", "deny"),
    ("spawn-process", "deny"),
];

/// Guardian capabilities whose §5 default verdict is `ask` for
/// `darling`. An unresolved `ask` must never be silently approved
/// by `--execute`: the CLI requires `--accept-guardian-ask` (the
/// user's explicit allow-once answer), mirroring engine-dos.
/// This does not decide the defaults — maintainer confirmation is
/// still open — it only refuses to pre-answer them.
pub fn guardian_ask_capabilities() -> Vec<&'static str> {
    GUARDIAN_DEFAULTS
        .iter()
        .filter(|(_, verdict)| *verdict == "ask")
        .map(|(cap, _)| *cap)
        .collect()
}

/// Guardian capability request as JSON, consumed by the guardian/UI ask flow.
pub fn guardian_json() -> String {
    let inner: Vec<String> = GUARDIAN_DEFAULTS
        .iter()
        .map(|(k, v)| format!("{}:{}", json_str(k), json_str(v)))
        .collect();
    format!("{{{}}}", inner.join(","))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    TooShort {
        len: usize,
    },
    BadMagic {
        magic: u32,
    },
    Truncated {
        what: &'static str,
    },
    TooManySlices {
        n: u32,
    },
    SliceOutOfBounds {
        arch: &'static str,
        offset: u64,
        size: u64,
        file_len: u64,
    },
    /// No x86_64 or i386 slice: non-x86 (e.g. aarch64-only Apple
    /// Silicon, ppc) is `vm-later`/`wrong-arch`. Refused, not
    /// emulated and never planned. Use [`descriptor_prefix`] to
    /// report that route instead of treating it as a parse failure.
    NoRoutableSlice {
        found: Vec<&'static str>,
    },
    /// A manually assembled [`MachO`] whose selected slice is not
    /// x86_64/i386 reached plan building. Guardian approves darling
    /// on Mach-O x86_64 and i386 only, so this is refused, never
    /// planned (and never rerouted to `qemu`/`wasm`).
    UnsupportedArch {
        arch: &'static str,
    },
    RelativePrefix {
        prefix: PathBuf,
    },
    RelativeBinaryPath {
        path: PathBuf,
    },
    /// Prefix has no parent directory to ensure (e.g. `/`): refusing
    /// is safer than handing Darling the filesystem root as DPREFIX.
    InvalidPrefix {
        prefix: PathBuf,
    },
    /// Creating the container's parent directory failed (a path
    /// component is a file, permission denied, ...). The prefix
    /// itself was not created and nothing was spawned.
    CreateContainerParent {
        path: PathBuf,
        message: String,
    },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::TooShort { len } => {
                write!(f, "file too short for a Mach-O header ({len} bytes)")
            }
            Error::BadMagic { magic } => write!(f, "not a Mach-O file (magic {magic:#010x})"),
            Error::Truncated { what } => {
                write!(f, "truncated Mach-O: {what} runs past end of data")
            }
            Error::TooManySlices { n } => write!(f, "implausible fat slice count {n}"),
            Error::SliceOutOfBounds {
                arch,
                offset,
                size,
                file_len,
            } => write!(
                f,
                "{arch} slice at offset {offset} size {size} exceeds file length {file_len}"
            ),
            Error::NoRoutableSlice { found } => write!(
                f,
                "no x86_64/i386 slice (found: {}); non-x86 is \
                 vm-later/wrong-arch, no launch plan",
                found.join(", ")
            ),
            Error::UnsupportedArch { arch } => write!(
                f,
                "Mach-O arch {arch} is not approvable by darling \
                 (x86_64/i386 only); no launch plan"
            ),
            Error::RelativePrefix { prefix } => {
                write!(
                    f,
                    "DPREFIX must be an absolute path, got {}",
                    prefix.display()
                )
            }
            Error::RelativeBinaryPath { path } => {
                write!(
                    f,
                    "binary path must be absolute for guest mapping, got {}",
                    path.display()
                )
            }
            Error::InvalidPrefix { prefix } => {
                write!(
                    f,
                    "DPREFIX {} has no parent directory; refusing it as a container",
                    prefix.display()
                )
            }
            Error::CreateContainerParent { path, message } => {
                write!(
                    f,
                    "cannot create container parent directory {}: {message}",
                    path.display()
                )
            }
        }
    }
}

impl std::error::Error for Error {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Thin32,
    Thin64,
    Fat,
    Fat64,
}

impl Kind {
    /// Stable string form used in JSON reports and the UI.
    pub fn as_str(&self) -> &'static str {
        match self {
            Kind::Thin32 => "thin32",
            Kind::Thin64 => "thin64",
            Kind::Fat => "fat",
            Kind::Fat64 => "fat64",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Slice {
    pub cputype: u32,
    pub cpusubtype: u32,
    pub offset: u64,
    pub size: u64,
    /// log2 alignment from the fat header (0 for thin).
    pub align: u32,
}

impl Slice {
    /// Architecture name for JSON reports and the UI.
    pub fn arch(&self) -> &'static str {
        arch_name(self.cputype)
    }
    /// Whether this slice is x86_64.
    pub fn is_x86_64(&self) -> bool {
        self.cputype == CPU_TYPE_X86_64
    }
    /// Whether this slice is i386.
    pub fn is_i386(&self) -> bool {
        self.cputype == CPU_TYPE_X86
    }
    /// Approvable arch for Darling (AI-SPEC §4 rule 3, matching
    /// router/guardian): x86_64 and i386 Mach-O.
    pub fn is_routable(&self) -> bool {
        self.is_x86_64() || self.is_i386()
    }
    /// Address width in bits.
    pub fn bits(&self) -> u32 {
        arch_bits(self.cputype)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MachO {
    pub kind: Kind,
    pub slices: Vec<Slice>,
    /// Index into `slices` of the selected slice (x86_64 preferred,
    /// else i386).
    pub selected: usize,
}

impl MachO {
    /// The slice selected for routing.
    pub fn selected_slice(&self) -> &Slice {
        &self.slices[self.selected]
    }

    /// Render as JSON; this is the contract the launcher and GUI consume.
    pub fn to_json(&self) -> String {
        let slices: Vec<String> = self
            .slices
            .iter()
            .map(|s| {
                format!(
                    "{{\"arch\":{},\"bits\":{},\"cputype\":{},\"cpusubtype\":{},\"offset\":{},\"size\":{},\"align\":{}}}",
                    json_str(s.arch()),
                    s.bits(),
                    s.cputype,
                    s.cpusubtype,
                    s.offset,
                    s.size,
                    s.align
                )
            })
            .collect();
        format!(
            "{{\"format\":\"macho\",\"guardian_format\":\"mach-o\",\"arch\":{},\"guardian_arch\":{},\"bits\":{},\"route\":\"darling\",\"reason\":\"macos-macho\",\"kind\":{},\"slices\":[{}],\"selected_arch\":{},\"selected_index\":{}}}",
            json_str(self.selected_slice().arch()),
            json_str(guardian_arch_name(self.selected_slice().cputype)),
            self.selected_slice().bits(),
            json_str(self.kind.as_str()),
            slices.join(","),
            json_str(self.selected_slice().arch()),
            self.selected
        )
    }
}

/// Read a 32-bit integer at an offset, honouring byte order.
fn u32_at(bytes: &[u8], off: usize, big_endian: bool) -> Result<u32, Error> {
    let b = bytes.get(off..off + 4).ok_or(Error::Truncated {
        what: "header field",
    })?;
    let a = [b[0], b[1], b[2], b[3]];
    Ok(if big_endian {
        u32::from_be_bytes(a)
    } else {
        u32::from_le_bytes(a)
    })
}

/// Read a 64-bit integer at an offset, honouring byte order.
fn u64_at(bytes: &[u8], off: usize, big_endian: bool) -> Result<u64, Error> {
    let b = bytes.get(off..off + 8).ok_or(Error::Truncated {
        what: "header field",
    })?;
    let a = [b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]];
    Ok(if big_endian {
        u64::from_be_bytes(a)
    } else {
        u64::from_le_bytes(a)
    })
}

/// Spec §4 descriptor for any input, routable or not. This is what
/// `inspect` reports: a wrong-arch Mach-O is `vm-later`/`wrong-arch`
/// and unrecognized bytes are `deny`/`unknown-format`, not errors.
/// Only a truncated/implausible Mach-O header is an `Err`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Descriptor {
    pub format: &'static str, // "macho" | "unknown"
    pub arch: &'static str,   // spec arch of the selected/first slice, or "none"
    pub bits: u32,
    pub route: &'static str,  // "darling" | "vm-later" | "deny"
    pub reason: &'static str, // "macos-macho" | "wrong-arch" | "unknown-format" | "unsupported-arch"
    pub kind: Option<Kind>,
    pub slices: Vec<Slice>,
    /// Index of the slice that would run; `Some` only when routable.
    pub selected: Option<usize>,
}

impl Descriptor {
    /// Whether this binary may proceed to a launch plan.
    pub fn routable(&self) -> bool {
        self.route == "darling"
    }
    /// Format name in guardian vocabulary.
    pub fn guardian_format(&self) -> &'static str {
        if self.format == "macho" {
            "mach-o"
        } else {
            "unknown"
        }
    }
    /// Architecture name in guardian vocabulary.
    pub fn guardian_arch(&self) -> &'static str {
        // Guardian darling rule takes Mach-O x86_64 and i386; this
        // engine matches it. Name the same slice the descriptor
        // arch names: the selected slice, else the first
        // (wrong-arch) slice.
        let named = self.selected.or(if self.slices.is_empty() {
            None
        } else {
            Some(0)
        });
        match named {
            Some(i) => guardian_arch_name(self.slices[i].cputype),
            None => "unknown",
        }
    }
    /// Render as JSON; this is the contract the launcher and GUI consume.
    pub fn to_json(&self) -> String {
        let slices: Vec<String> = self
            .slices
            .iter()
            .map(|s| {
                format!(
                    "{{\"arch\":{},\"bits\":{},\"cputype\":{},\"cpusubtype\":{},\"offset\":{},\"size\":{},\"align\":{}}}",
                    json_str(s.arch()), s.bits(), s.cputype, s.cpusubtype, s.offset, s.size, s.align
                )
            })
            .collect();
        format!(
            "{{\"format\":{},\"guardian_format\":{},\"arch\":{},\"guardian_arch\":{},\"bits\":{},\"route\":{},\"reason\":{},\"kind\":{},\"slices\":[{}],\"selected_index\":{}}}",
            json_str(self.format),
            json_str(self.guardian_format()),
            json_str(self.arch),
            json_str(self.guardian_arch()),
            self.bits,
            json_str(self.route),
            json_str(self.reason),
            self.kind.map(|k| json_str(k.as_str())).unwrap_or_else(|| "null".into()),
            slices.join(","),
            self.selected.map(|i| i.to_string()).unwrap_or_else(|| "null".into()),
        )
    }
}

/// Parse a full Mach-O descriptor from file bytes.
pub fn descriptor(bytes: &[u8]) -> Result<Descriptor, Error> {
    descriptor_prefix(bytes, bytes.len() as u64)
}

/// Parse a Mach-O descriptor from a file prefix plus total length.
pub fn descriptor_prefix(bytes: &[u8], file_len: u64) -> Result<Descriptor, Error> {
    match parse_all(bytes, file_len) {
        Ok((kind, slices)) => {
            // §4 rule 3: x86_64/i386 slices are approvable, x86_64
            // preferred in a fat binary. Without either, the first
            // slice names the wrong arch (vm-later/wrong-arch:
            // arm64/ppc/...). No slices = inconsistent descriptor.
            let selected = preferred_slice(&slices);
            let (arch, bits, route, reason) = match (selected, slices.first()) {
                (Some(i), _) => (slices[i].arch(), slices[i].bits(), "darling", "macos-macho"),
                (None, Some(first)) => (first.arch(), first.bits(), "vm-later", "wrong-arch"),
                (None, None) => ("none", 0, "deny", "unsupported-arch"),
            };
            Ok(Descriptor {
                format: "macho",
                arch,
                bits,
                route,
                reason,
                kind: Some(kind),
                slices,
                selected,
            })
        }
        Err(Error::BadMagic { .. }) | Err(Error::TooShort { .. }) => Ok(Descriptor {
            format: "unknown",
            arch: "none",
            bits: 0,
            route: "deny",
            reason: "unknown-format",
            kind: None,
            slices: Vec::new(),
            selected: None,
        }),
        Err(e) => Err(e),
    }
}

/// Index of the slice that would run: x86_64 if present, else i386
/// (§4 rule 3), else `None` (vm-later/deny, never a plan).
fn preferred_slice(slices: &[Slice]) -> Option<usize> {
    slices
        .iter()
        .position(|s| s.is_x86_64())
        .or_else(|| slices.iter().position(|s| s.is_i386()))
}

/// Parse a complete in-memory Mach-O image. Only approvable
/// (x86_64- or i386-slice) binaries parse; see [`descriptor`] for
/// the rest.
pub fn parse(bytes: &[u8]) -> Result<MachO, Error> {
    parse_prefix(bytes, bytes.len() as u64)
}

/// Parse from a header prefix of a file whose total length is `file_len`
/// (so callers need not read a huge binary whole). Slice bounds are
/// validated against `file_len`; the fat table must fit in `bytes`.
pub fn parse_prefix(bytes: &[u8], file_len: u64) -> Result<MachO, Error> {
    let (kind, slices) = parse_all(bytes, file_len)?;
    select_routable(kind, slices)
}

/// Parse all slices of a Mach-O file.
fn parse_all(bytes: &[u8], file_len: u64) -> Result<(Kind, Vec<Slice>), Error> {
    if bytes.len() < 4 {
        return Err(Error::TooShort { len: bytes.len() });
    }
    let magic = u32_at(bytes, 0, false)?;
    match magic {
        MH_MAGIC_64_LE => parse_thin(bytes, file_len, false, true),
        MH_CIGAM_64_LE => parse_thin(bytes, file_len, true, true),
        MH_MAGIC_LE => parse_thin(bytes, file_len, false, false),
        MH_CIGAM_LE => parse_thin(bytes, file_len, true, false),
        FAT_MAGIC_LE => parse_fat(bytes, file_len, true, false),
        FAT_CIGAM_LE => parse_fat(bytes, file_len, false, false),
        FAT_MAGIC_64_LE => parse_fat(bytes, file_len, true, true),
        FAT_CIGAM_64_LE => parse_fat(bytes, file_len, false, true),
        other => Err(Error::BadMagic { magic: other }),
    }
}

/// Select the routable slice, or explain why none is.
fn select_routable(kind: Kind, slices: Vec<Slice>) -> Result<MachO, Error> {
    // Prefer x86_64, fall back to i386; arm64/ppc-only binaries are
    // refused (vm-later via descriptor, never planned here).
    let selected = preferred_slice(&slices);
    match selected {
        Some(selected) => Ok(MachO {
            kind,
            slices,
            selected,
        }),
        None => Err(Error::NoRoutableSlice {
            found: slices.iter().map(|s| s.arch()).collect(),
        }),
    }
}

/// Parse a thin Mach-O header.
fn parse_thin(
    bytes: &[u8],
    file_len: u64,
    big_endian: bool,
    is64: bool,
) -> Result<(Kind, Vec<Slice>), Error> {
    // mach_header is 28 bytes, mach_header_64 is 32 (extra reserved):
    // magic, cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags.
    let need = if is64 { 32 } else { 28 };
    if bytes.len() < need {
        return Err(Error::Truncated {
            what: if is64 {
                "mach_header_64"
            } else {
                "mach_header"
            },
        });
    }
    let slice = Slice {
        cputype: u32_at(bytes, 4, big_endian)?,
        cpusubtype: u32_at(bytes, 8, big_endian)?,
        offset: 0,
        size: file_len,
        align: 0,
    };
    Ok((if is64 { Kind::Thin64 } else { Kind::Thin32 }, vec![slice]))
}

/// Parse a fat Mach-O header and its slice table.
fn parse_fat(
    bytes: &[u8],
    file_len: u64,
    big_endian: bool,
    is64: bool,
) -> Result<(Kind, Vec<Slice>), Error> {
    // fat_header: magic, nfat_arch. Then fat_arch entries (20 bytes) or
    // fat_arch_64 entries (32 bytes: cputype, subtype, offset u64,
    // size u64, align, reserved).
    let n = u32_at(bytes, 4, big_endian)?;
    if n > MAX_FAT_SLICES {
        return Err(Error::TooManySlices { n });
    }
    let entry = if is64 { 32 } else { 20 };
    let mut slices = Vec::with_capacity(n as usize);
    for i in 0..n as usize {
        let off = 8 + i * entry;
        if bytes.len() < off + entry {
            return Err(Error::Truncated {
                what: "fat_arch table",
            });
        }
        let (offset, size, align) = if is64 {
            (
                u64_at(bytes, off + 8, big_endian)?,
                u64_at(bytes, off + 16, big_endian)?,
                u32_at(bytes, off + 24, big_endian)?,
            )
        } else {
            (
                u32_at(bytes, off + 8, big_endian)? as u64,
                u32_at(bytes, off + 12, big_endian)? as u64,
                u32_at(bytes, off + 16, big_endian)?,
            )
        };
        let slice = Slice {
            cputype: u32_at(bytes, off, big_endian)?,
            cpusubtype: u32_at(bytes, off + 4, big_endian)?,
            offset,
            size,
            align,
        };
        if !matches!(slice.offset.checked_add(slice.size), Some(end) if end <= file_len) {
            return Err(Error::SliceOutOfBounds {
                arch: slice.arch(),
                offset: slice.offset,
                size: slice.size,
                file_len,
            });
        }
        slices.push(slice);
    }
    Ok((if is64 { Kind::Fat64 } else { Kind::Fat }, slices))
}

/// One linked library from a Mach-O load command (LC_LOAD_DYLIB & kin).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkedLibrary {
    pub path: String,
    pub weak: bool,
    pub command: u32,
}

/// Extract linked-library paths from the selected slice's load
/// commands. Bounded/adversarial-safe: caps commands, sizes, strings;
/// malformed trailing commands stop parsing, never panic/OOB.
pub fn linked_libraries(bytes: &[u8]) -> Vec<LinkedLibrary> {
    let Ok(macho) = parse(bytes) else {
        return Vec::new();
    };
    let slice = macho.selected_slice();
    let base = slice.offset as usize;
    let Some(hdr) = bytes.get(base..) else {
        return Vec::new();
    };
    if hdr.len() < 28 {
        return Vec::new();
    }
    // Endianness from magic bytes: FE ED FA CF/CE = big-endian header.
    let be = hdr[0] == 0xfe && hdr[1] == 0xed;
    let rd = |o: usize| -> Option<u32> {
        hdr.get(o..o + 4).map(|b| {
            if be {
                u32::from_be_bytes([b[0], b[1], b[2], b[3]])
            } else {
                u32::from_le_bytes([b[0], b[1], b[2], b[3]])
            }
        })
    };
    let is64 = slice.bits() == 64;
    let (Some(ncmds), Some(sizeofcmds)) = (rd(16), rd(20)) else {
        return Vec::new();
    };
    let mut off = if is64 { 32usize } else { 28usize };
    let end = off.saturating_add(sizeofcmds as usize).min(hdr.len());
    let mut out = Vec::new();
    for _ in 0..ncmds.min(4096) {
        if off + 8 > end {
            break;
        }
        let (Some(cmd), Some(cmdsize)) = (rd(off), rd(off + 4)) else {
            break;
        };
        if cmdsize < 8 || off + (cmdsize as usize) > end {
            break;
        }
        let weak = cmd == 0x8000_0018;
        if matches!(cmd, 0xc | 0xd | 0x8000_0018 | 0x1f | 0x20 | 0x23) && cmdsize >= 24 {
            if let Some(name_off) = rd(off + 8) {
                let start = off + (name_off as usize);
                let limit = (off + cmdsize as usize).min(start + 4096);
                if start < limit {
                    if let Some(raw) = hdr.get(start..limit) {
                        let nul = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
                        let path = String::from_utf8_lossy(&raw[..nul]).into_owned();
                        if !path.is_empty() {
                            out.push(LinkedLibrary {
                                path,
                                weak,
                                command: cmd,
                            });
                        }
                    }
                }
            }
        }
        off += cmdsize as usize;
    }
    out
}

/// Result of looking for Darling on PATH and in known install
/// locations. Absence is normal, not an error: the plan still
/// builds, marked not-runnable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DarlingProbe {
    /// Path to the `darling` launcher, if found.
    pub darling: Option<PathBuf>,
    /// `darling shell` is a subcommand of the launcher, so it is
    /// available exactly when the launcher is. A stray `darling-shell`
    /// binary is also reported if present.
    pub darling_shell_binary: Option<PathBuf>,
}

impl DarlingProbe {
    /// Whether the probed component was found.
    pub fn found(&self) -> bool {
        self.darling.is_some()
    }
    /// Whether the Darling shell entry point is available.
    pub fn shell_available(&self) -> bool {
        self.darling.is_some() || self.darling_shell_binary.is_some()
    }
    /// Render as JSON; this is the contract the launcher and GUI consume.
    pub fn to_json(&self) -> String {
        format!(
            "{{\"darling\":{},\"darling_shell\":{},\"shell_available\":{}}}",
            opt_path_json(&self.darling),
            opt_path_json(&self.darling_shell_binary),
            self.shell_available()
        )
    }
}

/// Find an executable by name on a PATH value.
fn find_on_path(name: &str, path_env: &OsStr) -> Option<PathBuf> {
    for dir in std::env::split_paths(path_env) {
        let cand = dir.join(name);
        if is_executable_file(&cand) {
            return Some(cand);
        }
    }
    None
}

/// Find an executable by name in the given directories.
fn find_in_dirs(name: &str, dirs: &[PathBuf]) -> Option<PathBuf> {
    dirs.iter()
        .map(|dir| dir.join(name))
        .find(|cand| is_executable_file(cand))
}

/// Directories probed when `darling`/`darling-shell` are not on
/// PATH. Darling's own packages install under `/opt/darling/bin`
/// (seen on the reference Trixie system, 2026-12-29: `command -v darling`
/// found it there while a PATH-only probe returned null — the
/// interactive shell had it on PATH, the probe process did not
/// reliably). The rest are the usual system/local bin dirs, plus
/// `$HOME/.local/bin` for per-user installs.
pub fn known_darling_dirs() -> Vec<PathBuf> {
    // Explicit override replaces the fallback list entirely
    // (empty = no fallback, PATH only). Hermetic seam for tests
    // on a box where Darling really is installed under /opt —
    // without it, a "no darling" test spawns the real thing
    // (the reference system, 2026-12-30) — and a user escape hatch.
    if let Some(dirs) = std::env::var_os("UNIVERSAL_DARLING_DIRS") {
        return std::env::split_paths(&dirs)
            .filter(|p| !p.as_os_str().is_empty())
            .collect();
    }
    let mut dirs: Vec<PathBuf> = [
        "/opt/darling/bin",
        "/usr/local/bin",
        "/usr/bin",
        "/bin",
        "/opt/local/bin",
    ]
    .iter()
    .map(PathBuf::from)
    .collect();
    if let Some(home) = std::env::var_os("HOME") {
        if !home.is_empty() {
            dirs.push(PathBuf::from(home).join(".local/bin"));
        }
    }
    dirs
}

#[cfg(unix)]
/// Whether the path is a regular file with an execute bit.
fn is_executable_file(p: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(p)
        .map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
        .unwrap_or(false)
}

#[cfg(not(unix))]
/// Whether the path is a regular file with an execute bit.
fn is_executable_file(p: &Path) -> bool {
    p.is_file()
}

/// Probe for Darling: PATH first (the process PATH when
/// `path_env` is None), then the known install locations in
/// `known_darling_dirs()`. An explicit `path_env` still gets the
/// known-location fallback — that is the point of the fix — so
/// tests that need a hermetic probe use `probe_darling_in` with
/// their own fallback dirs.
pub fn probe_darling(path_env: Option<&OsStr>) -> DarlingProbe {
    probe_darling_in(path_env, &known_darling_dirs())
}

/// `probe_darling` with caller-supplied fallback directories
/// (searched after PATH, in order). Hermetic seam for tests with
/// a fake install layout.
pub fn probe_darling_in(path_env: Option<&OsStr>, fallback_dirs: &[PathBuf]) -> DarlingProbe {
    let owned;
    let path_env: &OsStr = match path_env {
        Some(p) => p,
        None => {
            owned = std::env::var_os("PATH").unwrap_or_default();
            return probe_darling_in(Some(&owned), fallback_dirs);
        }
    };
    DarlingProbe {
        darling: find_on_path("darling", path_env)
            .or_else(|| find_in_dirs("darling", fallback_dirs)),
        darling_shell_binary: find_on_path("darling-shell", path_env)
            .or_else(|| find_in_dirs("darling-shell", fallback_dirs)),
    }
}

/// Environment variables allowed through to the Darling child (spec
/// §6: `PATH`, `LANG`/`LC_*`, display vars while `display` is allowed;
/// `HOME` is mapped into the container by the plan, never inherited).
/// Everything else (tokens, secrets, host tooling vars, `USER`,
/// `TZ`) is dropped. `DPREFIX` is set explicitly by the plan, never
/// inherited blindly. Display/session vars pass through because HOME
/// is remapped into the container: without `XAUTHORITY` the default
/// `~/.Xauthority` lookup misses the real cookie ("Authorization
/// required", no window — engine-dos on the reference system 2026-12-29), and
/// without `XDG_RUNTIME_DIR` the Wayland/Pulse sockets are
/// unreachable. `PULSE_SERVER` passes only when already set.
pub const ENV_ALLOWLIST: &[&str] = &[
    "PATH",
    "TERM",
    "LANG",
    "DISPLAY",
    "WAYLAND_DISPLAY",
    "XAUTHORITY",
    "XDG_RUNTIME_DIR",
    "XDG_SESSION_TYPE",
    "PULSE_SERVER",
];

/// Whether an environment variable may pass to the guest process.
pub fn env_allowed(name: &str) -> bool {
    ENV_ALLOWLIST.contains(&name) || name.starts_with("LC_")
}

/// FNV-1a 64-bit, hex. Identity hash for container naming only
/// (spec §8 leaves the exact hash open; guardian uses the same
/// non-cryptographic hash for its audit chain). Not a security hash.
pub fn fnv1a64_hex(bytes: &[u8]) -> String {
    let mut h = Fnv1a64::new();
    h.update(bytes);
    h.finish_hex()
}

/// Incremental FNV-1a, so the CLI can hash a huge binary in chunks
/// without reading it whole just to name its container.
#[derive(Debug, Clone, Copy)]
pub struct Fnv1a64 {
    hash: u64,
}

impl Default for Fnv1a64 {
    fn default() -> Self {
        Self::new()
    }
}

impl Fnv1a64 {
    /// Construct a new value with the given fields.
    pub fn new() -> Self {
        Fnv1a64 {
            hash: 0xcbf2_9ce4_8422_2325,
        }
    }
    /// Feed more bytes into the running hash.
    pub fn update(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.hash ^= b as u64;
            self.hash = self.hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
    }
    /// Finish the hash and render it as hex.
    pub fn finish_hex(&self) -> String {
        format!("{:016x}", self.hash)
    }
}

/// Make an app name safe for use in prefix paths.
fn sanitize_app(app: &str) -> String {
    let cleaned: String = app
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches(['-', '.']);
    if trimmed.is_empty() {
        "app".to_string()
    } else {
        trimmed.to_string()
    }
}

/// Per-app+hash container name, `<app>-<hash>` — the naming spec §6
/// settles for Wine prefixes, applied to Darling so foreign binaries
/// do not all share one prefix/world (§5). Same app + same binary
/// hash share a container; a new version or app gets a new one.
pub fn container_name(app: &str, hash_hex: &str) -> String {
    format!("{}-{}", sanitize_app(app), hash_hex)
}

/// Default Darling container (DPREFIX):
/// `$HOME/.universal/containers/darling/<app>-<hash>`, mirroring the
/// Wine example's `$HOME/.universal/prefixes/<app>-<hash>`. This
/// replaces the old shared `$HOME/.darling` default; `--prefix`
/// still overrides explicitly.
pub fn default_container_dir(home: &Path, app: &str, hash_hex: &str) -> PathBuf {
    home.join(".universal")
        .join("containers")
        .join("darling")
        .join(container_name(app, hash_hex))
}

/// Default container, shortened when the standard layout would
/// bust the darlingserver socket limit (long HOME / long app
/// name): `$HOME/.u/d/<app>-<hash>`, then `$HOME/.u/d/<hash>`.
/// Homes where the standard path fits keep it exactly, so
/// existing containers do not move. If even the shortest form
/// is too long it is returned anyway and `--execute` refuses
/// with the socket-path message.
pub fn default_container_dir_fitting(home: &Path, app: &str, hash_hex: &str) -> PathBuf {
    let standard = default_container_dir(home, app, hash_hex);
    if prefix_socket_too_long(&standard).is_none() {
        return standard;
    }
    let short = home
        .join(".u")
        .join("d")
        .join(container_name(app, hash_hex));
    if prefix_socket_too_long(&short).is_none() {
        return short;
    }
    home.join(".u").join("d").join(hash_hex)
}

/// Back-compat name for the old shared default. Prefer
/// [`default_container_dir`]; a shared prefix mixes every foreign
/// binary's world together.
pub fn default_prefix(home: &Path) -> PathBuf {
    home.join(".darling")
}

/// Darling's server socket inside the prefix. Unix `sun_path` is
/// 108 bytes including the NUL, so the socket path must fit in
/// 107 bytes or darlingserver exits during prefix setup (reference system,
///  2026-12-30: 119-byte test prefix). Detect before spawning
/// — and before creating anything — instead of letting Darling
/// half-create a prefix and die.
pub const DARLING_SOCKET_NAME: &str = ".darlingserver.sock";
pub const MAX_SOCKET_PATH_BYTES: usize = 107;

/// Server socket path inside a prefix (subject to the `sun_path` limit).
pub fn darling_socket_path(prefix: &Path) -> PathBuf {
    prefix.join(DARLING_SOCKET_NAME)
}

/// `Some((socket_path, byte_len))` when the prefix is too long
/// for the darlingserver socket, else `None`.
pub fn prefix_socket_too_long(prefix: &Path) -> Option<(PathBuf, usize)> {
    let socket = darling_socket_path(prefix);
    #[cfg(unix)]
    let len = {
        use std::os::unix::ffi::OsStrExt;
        socket.as_os_str().as_bytes().len()
    };
    #[cfg(not(unix))]
    let len = socket.display().to_string().len();
    (len > MAX_SOCKET_PATH_BYTES).then_some((socket, len))
}

/// Ensure the parent directory of the container (`DPREFIX`) exists,
/// creating it (and any missing ancestors) if needed, and return it.
///
/// On-box proof (the reference system, 2026-12-28): `plan --execute` failed
/// because Darling cannot create
/// `~/.universal/containers/darling/echo-<hash>` when
/// `~/.universal/containers/darling/` does not exist yet; creating
/// the parent by hand fixed it (`HELLO UNIVERSAL`, exit 0).
///
/// Only the parent is created, never the prefix itself: Darling
/// creates/initialises the prefix on first use, and a pre-made
/// empty directory could be mistaken for an existing prefix. The
/// plan's `cwd` is the prefix, so it likewise must not be created
/// or chdir'd into before Darling has made it. Call this only on
/// the execute path, immediately before spawning — a dry run must
/// create nothing. Idempotent when the parent (or a prefix Darling
/// already made) exists; an existing prefix is left untouched.
pub fn ensure_container_parent(prefix: &Path) -> Result<PathBuf, Error> {
    if !prefix.is_absolute() {
        return Err(Error::RelativePrefix {
            prefix: prefix.to_path_buf(),
        });
    }
    // `/` and `..`-ending paths have no final component: never a
    // container (`/x/echo/..` would otherwise "ensure" `/x/echo`
    // as the parent of a prefix that resolves to `/x`).
    if prefix.file_name().is_none() {
        return Err(Error::InvalidPrefix {
            prefix: prefix.to_path_buf(),
        });
    }
    let parent = match prefix.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => {
            return Err(Error::InvalidPrefix {
                prefix: prefix.to_path_buf(),
            })
        }
    };
    std::fs::create_dir_all(&parent).map_err(|e| Error::CreateContainerParent {
        path: parent.clone(),
        message: e.to_string(),
    })?;
    // create_dir_all can report success while a racing/non-directory
    // entry sits there on some paths; verify before handing Darling
    // a parent it cannot create the prefix inside.
    if !parent.is_dir() {
        return Err(Error::CreateContainerParent {
            path: parent,
            message: "exists but is not a directory".to_string(),
        });
    }
    Ok(parent)
}

/// Guest-side path of a host binary inside Darling: the host root
/// filesystem is mounted at `/Volumes/SystemRoot` in the prefix
/// (per Darling docs), so `/home/u/app` is `/Volumes/SystemRoot/home/u/app`.
pub fn guest_path(host_abs: &Path) -> Result<String, Error> {
    if !host_abs.is_absolute() {
        return Err(Error::RelativeBinaryPath {
            path: host_abs.to_path_buf(),
        });
    }
    Ok(format!("/Volumes/SystemRoot{}", host_abs.display()))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchPlan {
    /// Dry-run is the default; execution requires explicit opt-in.
    pub dry_run: bool,
    pub binary: PathBuf,
    pub guest_path: String,
    pub macho: MachO,
    /// Absolute DPREFIX (Darling rejects relative prefixes). This is
    /// also the spec §6 `container_dir`; the two never diverge.
    pub prefix: PathBuf,
    /// Spec §6 cwd, inside the container.
    pub cwd: PathBuf,
    /// Spec §6 limits; 0 = none.
    pub timeout_secs: u64,
    pub memory_mb: u64,
    /// Full argv, e.g. ["darling", "shell", "/Volumes/SystemRoot/...", args...].
    pub argv: Vec<String>,
    /// Allowlisted environment for the child, sorted by name, DPREFIX last-set.
    pub env: Vec<(String, String)>,
    pub probe: DarlingProbe,
    pub warnings: Vec<String>,
}

impl LaunchPlan {
    /// Whether this plan can execute as built.
    pub fn runnable(&self) -> bool {
        self.probe.found()
    }

    /// Execute-path only: ensure this plan's container parent
    /// directory exists before spawning (see
    /// [`ensure_container_parent`]). Creates the parent of
    /// `prefix`/`cwd`, never the prefix/`cwd` itself — Darling
    /// creates that. Never call this for a dry run.
    pub fn ensure_container_parent(&self) -> Result<PathBuf, Error> {
        ensure_container_parent(&self.prefix)
    }

    /// Build a plan from an already-parsed Mach-O. `env_source` is the
    /// host environment to filter through the allowlist (pass
    /// `std::env::vars()` in the CLI).
    pub fn build(
        binary: PathBuf,
        macho: MachO,
        args: &[String],
        prefix: PathBuf,
        env_source: impl IntoIterator<Item = (String, String)>,
        probe: DarlingProbe,
    ) -> Result<LaunchPlan, Error> {
        // Defense in depth: `MachO` fields are public, so a caller can
        // hand-assemble an arm64/ppc value `parse` would have refused.
        // Guardian approves darling on Mach-O x86_64/i386 (foreign
        // §5 defaults, same plan either arch); qemu/wasm are later
        // engines and are never a fallback here.
        if !macho.selected_slice().is_routable() {
            return Err(Error::UnsupportedArch {
                arch: macho.selected_slice().arch(),
            });
        }
        if !prefix.is_absolute() {
            return Err(Error::RelativePrefix { prefix });
        }
        if prefix.file_name().is_none() {
            return Err(Error::InvalidPrefix { prefix });
        }
        let guest = guest_path(&binary)?;
        Ok(Self::assemble(
            binary, guest, macho, args, prefix, env_source, probe,
        ))
    }

    /// Assemble the launch plan from its parts.
    fn assemble(
        binary: PathBuf,
        guest: String,
        macho: MachO,
        args: &[String],
        prefix: PathBuf,
        env_source: impl IntoIterator<Item = (String, String)>,
        probe: DarlingProbe,
    ) -> LaunchPlan {
        // Deterministic env: allowlist only, last value wins on
        // duplicates, sorted by name. HOME is mapped into the
        // container (spec §6), not inherited from the host.
        let mut map = std::collections::BTreeMap::new();
        for (k, v) in env_source {
            if env_allowed(&k) {
                map.insert(k, v);
            }
        }
        map.insert("HOME".to_string(), prefix.display().to_string());
        map.insert("DPREFIX".to_string(), prefix.display().to_string());
        let env: Vec<(String, String)> = map.into_iter().collect();

        // argv[0] is the probed launcher when known (spec §6: exact
        // argv), else the bare name the executor would look up.
        let launcher = probe
            .darling
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "darling".to_string());
        let mut argv = vec![launcher, "shell".to_string(), guest.clone()];
        argv.extend(args.iter().cloned());

        let mut warnings = Vec::new();
        if !probe.found() {
            warnings.push(
                "darling not found on PATH: plan is not runnable until Darling is installed"
                    .to_string(),
            );
        }
        if let Some((socket, len)) = prefix_socket_too_long(&prefix) {
            warnings.push(format!(
                "darlingserver socket path is {len} bytes, over the {MAX_SOCKET_PATH_BYTES}-byte limit: {}; --execute will refuse, use a shorter --prefix",
                socket.display()
            ));
        }
        warnings.push(
            "guest path mapping via /Volumes/SystemRoot is per Darling docs, unverified on this host"
                .to_string(),
        );
        warnings.push(
            "prefix is created/initialised by Darling on first use; --execute first creates its parent directory (dry-run creates nothing); overlayfs-backed, so keep it off NFS/eCryptfs"
                .to_string(),
        );
        warnings.push(
            "guardian verdicts are the spec §5 foreign defaults; enforcement is cooperative only — Darling mounts the host root at /Volumes/SystemRoot, so this plan is not a sandbox"
                .to_string(),
        );
        LaunchPlan {
            dry_run: true,
            binary,
            guest_path: guest,
            macho,
            cwd: prefix.clone(),
            prefix,
            timeout_secs: 0,
            memory_mb: 0,
            argv,
            env,
            probe,
            warnings,
        }
    }

    /// Render as JSON; this is the contract the launcher and GUI consume.
    pub fn to_json(&self) -> String {
        let argv: Vec<String> = self.argv.iter().map(|a| json_str(a)).collect();
        let env: Vec<String> = self
            .env
            .iter()
            .map(|(k, v)| format!("{}:{}", json_str(k), json_str(v)))
            .collect();
        let warnings: Vec<String> = self.warnings.iter().map(|w| json_str(w)).collect();
        // Spec §6 fields first (route/engine/argv/env/cwd/
        // container_dir/guardian/limits), engine extras after.
        format!(
            "{{\"route\":\"darling\",\"engine\":\"darling\",\"format\":\"macho\",\"guardian_format\":\"mach-o\",\"arch\":{},\"guardian_arch\":{},\"bits\":{},\"reason\":\"macos-macho\",\"argv\":[{}],\"env\":{{{}}},\"cwd\":{},\"container_dir\":{},\"guardian\":{},\"limits\":{{\"timeout_secs\":{},\"memory_mb\":{}}},\"dry_run\":{},\"runnable\":{},\"binary\":{},\"guest_path\":{},\"macho\":{},\"prefix\":{},\"probe\":{},\"warnings\":[{}]}}",
            json_str(self.macho.selected_slice().arch()),
            json_str(guardian_arch_name(self.macho.selected_slice().cputype)),
            self.macho.selected_slice().bits(),
            argv.join(","),
            env.join(","),
            json_str(&self.cwd.display().to_string()),
            json_str(&self.prefix.display().to_string()),
            guardian_json(),
            self.timeout_secs,
            self.memory_mb,
            self.dry_run,
            self.runnable(),
            json_str(&self.binary.display().to_string()),
            json_str(&self.guest_path),
            self.macho.to_json(),
            json_str(&self.prefix.display().to_string()),
            self.probe.to_json(),
            warnings.join(",")
        )
    }
}

/// Render an optional path as JSON (string or null).
fn opt_path_json(p: &Option<PathBuf>) -> String {
    match p {
        Some(p) => json_str(&p.display().to_string()),
        None => "null".to_string(),
    }
}

/// Minimal JSON string escaping (std-only, no serde).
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
