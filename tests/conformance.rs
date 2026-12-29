//! Round-4 cross-repo conformance vectors for engine-darling.
//!
//! Each vector pins the verdict in three vocabularies, read
//! read-only from the sibling repos (no cross-crate dependency):
//!
//! - router (`universal-router` / AI-SPEC §4): descriptor
//!   `format`/`arch`/`bits` -> `route`/`reason`;
//! - guardian (`guardian` ENGINES table): engine `darling` approves
//!   format `mach-o` on arches `amd64`/`x86_64` and `i386` (§5
//!   foreign defaults) and denies arm64/ppc/everything else;
//! - this engine: descriptor + parse/plan accept-reject.
//!
//! Settled verdict (AI-SPEC §4 rule 3): x86_64 and i386 Mach-O
//! accept -> `darling`/`macos-macho` (fat prefers x86_64, falls
//! back to i386); arm64/ppc reject `vm-later`/`wrong-arch`;
//! unknown bytes `deny`/`unknown-format`. `qemu`/`wasm` are later
//! engines, not approvable: no vector routes to them and no plan
//! names them.

use engine_darling::*;
use std::ffi::OsString;
use std::path::PathBuf;

fn thin64(cputype: u32) -> Vec<u8> {
    let mut b = vec![0u8; 128];
    b[0..4].copy_from_slice(&0xfeed_facfu32.to_le_bytes());
    b[4..8].copy_from_slice(&cputype.to_le_bytes());
    b[8..12].copy_from_slice(&3u32.to_le_bytes());
    b
}

fn thin32(cputype: u32) -> Vec<u8> {
    let mut b = vec![0u8; 128];
    b[0..4].copy_from_slice(&0xfeed_faceu32.to_le_bytes());
    b[4..8].copy_from_slice(&cputype.to_le_bytes());
    b[8..12].copy_from_slice(&3u32.to_le_bytes());
    b
}

fn fat(cputypes: &[u32]) -> Vec<u8> {
    let header = 8 + cputypes.len() * 20;
    let mut b = vec![0u8; header];
    b[0..4].copy_from_slice(&[0xca, 0xfe, 0xba, 0xbe]);
    b[4..8].copy_from_slice(&(cputypes.len() as u32).to_be_bytes());
    for (i, &cpu) in cputypes.iter().enumerate() {
        let off = header + i * 64;
        let e = 8 + i * 20;
        b[e..e + 4].copy_from_slice(&cpu.to_be_bytes());
        b[e + 4..e + 8].copy_from_slice(&3u32.to_be_bytes());
        b[e + 8..e + 12].copy_from_slice(&(off as u32).to_be_bytes());
        b[e + 12..e + 16].copy_from_slice(&64u32.to_be_bytes());
        b[e + 16..e + 20].copy_from_slice(&2u32.to_be_bytes());
        b.resize(off + 64, 0);
        b[off..off + 32].copy_from_slice(&thin64(cpu)[..32]);
    }
    b
}

/// One vector: bytes -> spec descriptor + engine route/reason +
/// guardian verdict for engine `darling` + parse acceptance.
struct Vector {
    name: &'static str,
    bytes: Vec<u8>,
    format: &'static str,
    arch: &'static str,
    bits: u32,
    route: &'static str,
    reason: &'static str,
    guardian_format: &'static str,
    guardian_arch: &'static str,
    guardian: &'static str, // "allow" | "deny"
    accepted: bool,
}

fn vectors() -> Vec<Vector> {
    vec![
        Vector {
            name: "macho64-x64",
            bytes: thin64(CPU_TYPE_X86_64),
            format: "macho",
            arch: "x86_64",
            bits: 64,
            route: "darling",
            reason: "macos-macho",
            guardian_format: "mach-o",
            guardian_arch: "x86_64",
            guardian: "allow",
            accepted: true,
        },
        Vector {
            // Fat universal: x86_64 slice wins over arm64/i386.
            name: "macho-fat-x64-arm64-i386",
            bytes: fat(&[CPU_TYPE_ARM64, CPU_TYPE_X86, CPU_TYPE_X86_64]),
            format: "macho",
            arch: "x86_64",
            bits: 64,
            route: "darling",
            reason: "macos-macho",
            guardian_format: "mach-o",
            guardian_arch: "x86_64",
            guardian: "allow",
            accepted: true,
        },
        Vector {
            // §4 rule 3: thin32 i386 accepts, guardian foreign
            // defaults, plan builds.
            name: "macho32-i386",
            bytes: thin32(CPU_TYPE_X86),
            format: "macho",
            arch: "i386",
            bits: 32,
            route: "darling",
            reason: "macos-macho",
            guardian_format: "mach-o",
            guardian_arch: "i386",
            guardian: "allow",
            accepted: true,
        },
        Vector {
            // Fat without x86_64: i386 slice selected over arm64.
            name: "macho-fat-i386-arm64-no-x64",
            bytes: fat(&[CPU_TYPE_ARM64, CPU_TYPE_X86]),
            format: "macho",
            arch: "i386",
            bits: 32,
            route: "darling",
            reason: "macos-macho",
            guardian_format: "mach-o",
            guardian_arch: "i386",
            guardian: "allow",
            accepted: true,
        },
        Vector {
            name: "macho64-arm64-wrong-arch",
            bytes: thin64(CPU_TYPE_ARM64),
            format: "macho",
            arch: "aarch64",
            bits: 64,
            route: "vm-later",
            reason: "wrong-arch",
            guardian_format: "mach-o",
            guardian_arch: "arm64",
            guardian: "deny",
            accepted: false,
        },
        Vector {
            name: "macho-fat-arm64-only",
            bytes: fat(&[CPU_TYPE_ARM64]),
            format: "macho",
            arch: "aarch64",
            bits: 64,
            route: "vm-later",
            reason: "wrong-arch",
            guardian_format: "mach-o",
            guardian_arch: "arm64",
            guardian: "deny",
            accepted: false,
        },
        Vector {
            name: "macho-ppc-wrong-arch",
            bytes: fat(&[CPU_TYPE_POWERPC]),
            format: "macho",
            arch: "other",
            bits: 32,
            route: "vm-later",
            reason: "wrong-arch",
            guardian_format: "mach-o",
            guardian_arch: "unknown",
            guardian: "deny",
            accepted: false,
        },
        Vector {
            name: "unknown-elf",
            bytes: b"\x7fELF\x02\x01\x01\0".to_vec(),
            format: "unknown",
            arch: "none",
            bits: 0,
            route: "deny",
            reason: "unknown-format",
            guardian_format: "unknown",
            guardian_arch: "unknown",
            guardian: "deny",
            accepted: false,
        },
        Vector {
            // Wasm module magic is not a Mach-O and never routes to
            // a wasm engine here (later engine, not approvable).
            name: "unknown-wasm-module",
            bytes: b"\0asm\x01\0\0\0".to_vec(),
            format: "unknown",
            arch: "none",
            bits: 0,
            route: "deny",
            reason: "unknown-format",
            guardian_format: "unknown",
            guardian_arch: "unknown",
            guardian: "deny",
            accepted: false,
        },
    ]
}

#[test]
fn darling_vectors_match_guardian_approvable_set() {
    for v in vectors() {
        let d = descriptor(&v.bytes).unwrap();
        assert_eq!(
            (d.format, d.arch, d.bits, d.route, d.reason),
            (v.format, v.arch, v.bits, v.route, v.reason),
            "{} descriptor",
            v.name
        );
        assert_eq!(d.guardian_format(), v.guardian_format, "{}", v.name);
        assert_eq!(d.guardian_arch(), v.guardian_arch, "{}", v.name);
        assert_eq!(d.routable(), v.accepted, "{} routable", v.name);
        assert_eq!(d.selected.is_some(), v.accepted, "{} selected", v.name);
        // Guardian allow <=> engine accept, for every vector.
        assert_eq!(v.guardian == "allow", v.accepted, "{} guardian", v.name);
        assert_eq!(parse(&v.bytes).is_ok(), v.accepted, "{} parse", v.name);
        let j = d.to_json();
        assert!(!j.contains("qemu") && !j.contains("wasm"), "{} {j}", v.name);
        assert!(
            !j.contains("\"route\":\"qemu\"") && !j.contains("\"route\":\"wasm\""),
            "{} {j}",
            v.name
        );
    }
}

#[test]
fn darling_plan_for_x86_64_and_i386_never_later_engines() {
    for (bytes, arch, bits) in [
        (thin64(CPU_TYPE_X86_64), "x86_64", 64),
        (thin32(CPU_TYPE_X86), "i386", 32),
        (fat(&[CPU_TYPE_ARM64, CPU_TYPE_X86]), "i386", 32),
    ] {
        let macho = parse(&bytes).unwrap();
        assert_eq!(macho.selected_slice().arch(), arch);
        let plan = LaunchPlan::build(
            PathBuf::from("/home/u/app"),
            macho,
            &[],
            PathBuf::from("/home/u/.universal/containers/darling/app-0123456789abcdef"),
            [],
            probe_darling_in(Some(&OsString::from("/nonexistent-dir-xyz")), &[]),
        )
        .unwrap();
        let j = plan.to_json();
        for needle in [
            "\"route\":\"darling\"".to_string(),
            "\"engine\":\"darling\"".to_string(),
            "\"format\":\"macho\"".to_string(),
            "\"guardian_format\":\"mach-o\"".to_string(),
            format!("\"arch\":\"{arch}\""),
            format!("\"guardian_arch\":\"{arch}\""),
            format!("\"bits\":{bits}"),
            "\"reason\":\"macos-macho\"".to_string(),
            // §5 foreign defaults, identical for x86_64 and i386.
            "\"guardian\":{\"display\":\"allow\",\"audio\":\"allow\"".to_string(),
            "\"fs-read-home\":\"ask\"".to_string(),
            "\"network\":\"ask\"".to_string(),
            "\"fs-read-system\":\"deny\"".to_string(),
            "\"spawn-process\":\"deny\"".to_string(),
            "\"limits\":{\"timeout_secs\":0,\"memory_mb\":0}".to_string(),
        ] {
            assert!(j.contains(&needle), "missing {needle} in {j}");
        }
        assert!(!j.contains("qemu") && !j.contains("wasm"), "{j}");
    }
}

#[test]
fn hand_assembled_non_x86_macho_cannot_plan() {
    // MachO fields are public: bypassing parse must not bypass the
    // guardian approvable set (arm64/ppc deny, no qemu/wasm
    // fallback; hand-assembled i386 is approvable, see plan test).
    for cputype in [CPU_TYPE_ARM64, CPU_TYPE_POWERPC, CPU_TYPE_POWERPC64] {
        let macho = MachO {
            kind: Kind::Thin64,
            slices: vec![Slice {
                cputype,
                cpusubtype: 3,
                offset: 0,
                size: 128,
                align: 0,
            }],
            selected: 0,
        };
        let err = LaunchPlan::build(
            PathBuf::from("/home/u/app"),
            macho,
            &[],
            PathBuf::from("/home/u/.universal/containers/darling/app-0123456789abcdef"),
            [],
            probe_darling_in(Some(&OsString::from("/nonexistent-dir-xyz")), &[]),
        )
        .unwrap_err();
        assert!(
            matches!(err, Error::UnsupportedArch { .. }),
            "{cputype:#x}: {err}"
        );
    }
}
