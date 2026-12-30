//! Integration-style tests for `src/pkg_dmg.rs` (inspect-only
//! `.pkg`/`.mpkg`/`.dmg` planning).
//!
//! The module is not wired into `lib.rs` yet (that edit belongs to
//! whoever integrates it), so this file includes it by path, the
//! same pattern as `tests/host_libs.rs`. All fixtures are synthetic
//! byte buffers built here — no real installer/disk image, no
//! downloads, and nothing is extracted or executed.

#[path = "../src/pkg_dmg.rs"]
mod pkg_dmg;

use pkg_dmg::*;
use std::fs;
use std::path::{Path, PathBuf};

// ---------------------------------------------------------- fixtures

/// Synthetic xar header + dummy TOC/heap bytes.
fn xar_fixture(header_size: u16, version: u16, toc_c: u64, toc_u: u64, alg: u32) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(b"xar!");
    b.extend_from_slice(&header_size.to_be_bytes());
    b.extend_from_slice(&version.to_be_bytes());
    b.extend_from_slice(&toc_c.to_be_bytes());
    b.extend_from_slice(&toc_u.to_be_bytes());
    b.extend_from_slice(&alg.to_be_bytes());
    assert_eq!(b.len(), 28);
    if header_size > 28 {
        b.resize(header_size as usize, 0);
    }
    b.resize(b.len() + toc_c as usize, 0xAB); // fake compressed TOC
    b.extend_from_slice(b"fake-heap-payload");
    b
}

fn put_u32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_be_bytes());
}
fn put_u64(b: &mut [u8], off: usize, v: u64) {
    b[off..off + 8].copy_from_slice(&v.to_be_bytes());
}

/// Synthetic UDIF image: data fork + XML area + 512-byte koly trailer.
fn dmg_fixture() -> Vec<u8> {
    let mut b = vec![0u8; 4096];
    // XML plist area at 2048, length 256.
    b[2048..2048 + 5].copy_from_slice(b"<?xml");
    let t = 4096 - KOLY_TRAILER_SIZE;
    b[t..t + 4].copy_from_slice(b"koly");
    put_u32(&mut b, t + 4, 1); // version
    put_u32(&mut b, t + 8, 512); // header size
    put_u32(&mut b, t + 12, 1); // flags
    put_u64(&mut b, t + 16, 0); // running data fork offset
    put_u64(&mut b, t + 24, 0); // data fork offset
    put_u64(&mut b, t + 32, 2048); // data fork length
    put_u64(&mut b, t + 40, 0); // rsrc fork offset
    put_u64(&mut b, t + 48, 0); // rsrc fork length
    put_u32(&mut b, t + 56, 1); // segment number
    put_u32(&mut b, t + 60, 1); // segment count
    b[t + 64..t + 80].copy_from_slice(&[0x11; 16]); // segment id
    put_u32(&mut b, t + 80, 2); // data checksum type: md5
    put_u32(&mut b, t + 84, 128); // size in bits
    b[t + 88..t + 88 + 16].copy_from_slice(&[0x22; 16]);
    put_u64(&mut b, t + 216, 2048); // xml offset
    put_u64(&mut b, t + 224, 256); // xml length
    put_u32(&mut b, t + 352, 1); // master checksum type: crc32
    put_u32(&mut b, t + 356, 32);
    b[t + 360..t + 364].copy_from_slice(&[0x33; 4]);
    put_u32(&mut b, t + 488, 1); // image variant
    put_u64(&mut b, t + 492, 8192); // sector count
    b
}

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "engine-darling-pkg-dmg-{}-{tag}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

// ---------------------------------------------------------------- xar

#[test]
fn xar_header_parses_all_fields() {
    let bytes = xar_fixture(28, 1, 100, 400, 1);
    let h = parse_xar_header(&bytes).unwrap();
    assert_eq!(h.magic, XAR_MAGIC_U32);
    assert_eq!(h.header_size, 28);
    assert_eq!(h.version, 1);
    assert_eq!(h.toc_compressed_len, 100);
    assert_eq!(h.toc_uncompressed_len, 400);
    assert_eq!(h.checksum_alg, XarChecksumAlg::Sha1);
    assert_eq!(h.toc_offset, 28);
    assert_eq!(h.heap_offset, Some(128));
    assert!(h.warnings.is_empty(), "{:?}", h.warnings);
    assert!(h.validate_against_file_len(bytes.len() as u64).is_empty());
    let json = h.to_json();
    assert!(json.contains("\"checksum_alg\":\"sha1\""), "{json}");
    assert!(json.contains("\"heap_offset\":128"), "{json}");
}

#[test]
fn xar_checksum_alg_names_and_unknown_preserved() {
    for (raw, alg, name) in [
        (0, XarChecksumAlg::None, "none"),
        (1, XarChecksumAlg::Sha1, "sha1"),
        (2, XarChecksumAlg::Md5, "md5"),
        (3, XarChecksumAlg::Sha256, "sha256"),
    ] {
        assert_eq!(XarChecksumAlg::from_raw(raw), alg);
        assert_eq!(alg.as_str(), name);
        assert_eq!(alg.raw(), raw);
    }
    let h = parse_xar_header(&xar_fixture(28, 1, 10, 40, 99)).unwrap();
    assert_eq!(h.checksum_alg, XarChecksumAlg::Unknown(99));
    assert!(
        h.warnings.iter().any(|w| w.contains("99")),
        "{:?}",
        h.warnings
    );
}

#[test]
fn xar_rejects_short_bad_magic_and_small_header() {
    assert!(matches!(
        parse_xar_header(b"xar!"),
        Err(PkgDmgError::TooShort {
            need: 28,
            got: 4,
            ..
        })
    ));
    let mut bad = xar_fixture(28, 1, 10, 40, 1);
    bad[0] = b'z';
    assert!(matches!(
        parse_xar_header(&bad),
        Err(PkgDmgError::BadMagic { .. })
    ));
    let small = xar_fixture(20, 1, 10, 40, 1);
    // Fixture still writes 28 bytes; the declared size is the lie.
    assert!(matches!(
        parse_xar_header(&small),
        Err(PkgDmgError::InvalidHeaderSize {
            header_size: 20,
            ..
        })
    ));
}

#[test]
fn xar_larger_header_and_odd_fields_warn_not_fail() {
    let bytes = xar_fixture(32, 2, 0, 0, 1);
    let h = parse_xar_header(&bytes).unwrap();
    assert_eq!(h.toc_offset, 32);
    assert!(h.warnings.iter().any(|w| w.contains("version 2")));
    assert!(h.warnings.iter().any(|w| w.contains("header_size 32")));
    assert!(h.warnings.iter().any(|w| w.contains("length is 0")));
    // TOC running past EOF is a validation warning, values kept.
    let h = parse_xar_header(&xar_fixture(28, 1, 10_000, 40_000, 1)).unwrap();
    let problems = h.validate_against_file_len(200);
    assert!(
        problems.iter().any(|p| p.contains("past end of file")),
        "{problems:?}"
    );
    // Uncompressed smaller than compressed is suspicious.
    let h = parse_xar_header(&xar_fixture(28, 1, 400, 100, 1)).unwrap();
    assert!(h.warnings.iter().any(|w| w.contains("suspicious")));
}

// ---------------------------------------------------------------- koly

#[test]
fn koly_trailer_parses_all_fields() {
    let bytes = dmg_fixture();
    let k = parse_dmg_trailer(&bytes).unwrap();
    assert_eq!(&k.signature, b"koly");
    assert_eq!(k.version, 1);
    assert_eq!(k.header_size, 512);
    assert_eq!(k.flags, 1);
    assert_eq!(k.data_fork_offset, 0);
    assert_eq!(k.data_fork_length, 2048);
    assert_eq!(k.rsrc_fork_length, 0);
    assert_eq!(k.segment_number, 1);
    assert_eq!(k.segment_count, 1);
    assert_eq!(k.segment_id_hex(), "11".repeat(16));
    assert_eq!(k.data_checksum.checksum_type, DmgChecksumType::Md5);
    assert_eq!(k.data_checksum.size_bits, 128);
    assert_eq!(k.data_checksum.hex().unwrap(), "22".repeat(16));
    assert_eq!(k.xml_offset, 2048);
    assert_eq!(k.xml_length, 256);
    assert_eq!(k.master_checksum.checksum_type, DmgChecksumType::Crc32);
    assert_eq!(k.master_checksum.hex().unwrap(), "33333333");
    assert_eq!(k.image_variant, 1);
    assert_eq!(k.sector_count, 8192);
    assert!(k.warnings.is_empty(), "{:?}", k.warnings);
    assert!(k.validate_against_file_len(bytes.len() as u64).is_empty());
    let json = k.to_json();
    assert!(json.contains("\"signature\":\"koly\""), "{json}");
    assert!(json.contains("\"xml_offset\":2048"), "{json}");
    // Direct trailer parse agrees.
    let direct = parse_koly_trailer(&bytes[bytes.len() - 512..]).unwrap();
    assert_eq!(direct, k);
}

#[test]
fn koly_rejects_short_and_bad_signature() {
    assert!(matches!(
        parse_koly_trailer(&[0u8; 100]),
        Err(PkgDmgError::TooShort { need: 512, .. })
    ));
    assert!(matches!(
        parse_dmg_trailer(&[0u8; 4096]),
        Err(PkgDmgError::BadMagic { .. })
    ));
}

#[test]
fn koly_odd_fields_warn_and_ranges_validate() {
    let mut bytes = dmg_fixture();
    let t = bytes.len() - 512;
    put_u32(&mut bytes, t + 4, 7); // version
    put_u32(&mut bytes, t + 8, 256); // header size
    put_u32(&mut bytes, t + 60, 3); // segment count
    put_u32(&mut bytes, t + 80, 42); // unknown checksum type
    put_u32(&mut bytes, t + 84, 8192); // size bits > field
    put_u64(&mut bytes, t + 224, 999_999); // xml length past EOF
    let k = parse_dmg_trailer(&bytes).unwrap();
    assert_eq!(k.data_checksum.checksum_type, DmgChecksumType::Unknown(42));
    assert_eq!(k.data_checksum.hex(), None);
    for needle in [
        "version 7",
        "header_size 256",
        "segment_count 3",
        "type 42",
        "8192 bits",
    ] {
        assert!(
            k.warnings.iter().any(|w| w.contains(needle)),
            "missing {needle:?} in {:?}",
            k.warnings
        );
    }
    let problems = k.validate_against_file_len(bytes.len() as u64);
    assert!(
        problems.iter().any(|p| p.contains("XML plist")),
        "{problems:?}"
    );
}

// ------------------------------------------------------------- inspect

#[test]
fn inspect_bytes_classifies_pkg_dmg_encrypted_unknown() {
    let pkg = inspect_bytes(&xar_fixture(28, 1, 100, 400, 3), Some("pkg"));
    assert_eq!(pkg.kind, ContainerKind::PkgXar);
    assert_eq!(pkg.status, InspectStatus::InspectOnly);
    assert!(pkg.xar.is_some());
    assert!(pkg.to_json().contains("\"kind\":\"pkg-xar\""));

    let dmg = inspect_bytes(&dmg_fixture(), Some("dmg"));
    assert_eq!(dmg.kind, ContainerKind::DmgUdIF);
    assert_eq!(dmg.status, InspectStatus::InspectOnly);
    assert!(dmg.koly.is_some());

    let mut enc = b"encrcdsa".to_vec();
    enc.extend_from_slice(&dmg_fixture()); // koly tail must not win
    let enc = inspect_bytes(&enc, Some("dmg"));
    assert_eq!(enc.kind, ContainerKind::DmgEncrypted);
    assert_eq!(enc.status, InspectStatus::Encrypted);
    assert!(enc.koly.is_none());
    assert!(enc.blockers.iter().any(|b| b.contains("password")));

    let unknown = inspect_bytes(b"just some text, honestly", Some("dmg"));
    assert_eq!(unknown.kind, ContainerKind::Unknown);
    assert_eq!(unknown.status, InspectStatus::Unknown);
    assert!(unknown.blockers.iter().any(|b| b.contains("no UDIF koly")));

    let fake_pkg = inspect_bytes(b"not a xar archive at all......", Some("pkg"));
    assert_eq!(fake_pkg.kind, ContainerKind::Unknown);
    assert_eq!(fake_pkg.status, InspectStatus::Invalid);
}

#[test]
fn inspect_bytes_magic_wins_over_extension_with_warning() {
    let i = inspect_bytes(&xar_fixture(28, 1, 10, 40, 1), Some("dmg"));
    assert_eq!(i.kind, ContainerKind::PkgXar);
    assert!(
        i.warnings.iter().any(|w| w.contains("not .pkg")),
        "{:?}",
        i.warnings
    );
}

#[test]
fn mpkg_detected_flat_and_bundle() {
    let flat = inspect_bytes(&xar_fixture(28, 1, 100, 400, 1), Some("mpkg"));
    assert_eq!(flat.kind, ContainerKind::Mpkg);
    assert_eq!(flat.status, InspectStatus::Unsupported);
    assert!(flat.xar.is_some());

    let dir = temp_dir("mpkg");
    let bundle = dir.join("Suite.MPKG");
    fs::create_dir_all(bundle.join("Contents/Packages")).unwrap();
    fs::write(
        bundle.join("Contents/distribution.dist"),
        b"<installer-gui-script/>",
    )
    .unwrap();
    let det = detect_mpkg(&bundle, true, &[]);
    assert!(det.is_mpkg);
    assert!(det.evidence.iter().any(|e| e.contains("Packages")));
    assert!(det.to_json().contains("\"is_mpkg\":true"));
    let i = inspect_path(&bundle).unwrap();
    assert_eq!(i.kind, ContainerKind::Mpkg);
    assert_eq!(i.status, InspectStatus::Unsupported);
    assert!(!is_mpkg_name(Path::new("Widget.pkg")));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn inspect_path_reads_head_and_tail_only() {
    let dir = temp_dir("inspect-path");
    let pkg = dir.join("Widget.pkg");
    fs::write(&pkg, xar_fixture(28, 1, 100, 400, 1)).unwrap();
    let i = inspect_path(&pkg).unwrap();
    assert_eq!(i.kind, ContainerKind::PkgXar);
    assert_eq!(i.path.as_deref(), Some(pkg.as_path()));

    let dmg = dir.join("Widget.dmg");
    fs::write(&dmg, dmg_fixture()).unwrap();
    assert_eq!(inspect_path(&dmg).unwrap().kind, ContainerKind::DmgUdIF);

    let legacy = dir.join("Old.pkg");
    fs::create_dir_all(legacy.join("Contents")).unwrap();
    let i = inspect_path(&legacy).unwrap();
    assert_eq!(i.kind, ContainerKind::PkgBundleDir);
    assert_eq!(i.status, InspectStatus::Unsupported);

    assert!(matches!(
        inspect_path(&dir.join("missing.pkg")),
        Err(PkgDmgError::Io { .. })
    ));
    let _ = fs::remove_dir_all(&dir);
}

// -------------------------------------------------------- extraction plan

#[test]
fn extraction_plan_pkg_candidates_are_argv_only() {
    let insp = inspect_bytes(&xar_fixture(28, 1, 100, 400, 1), Some("pkg"));
    let plan = extraction_plan(
        &insp,
        Path::new("/home/user/Downloads/Widget.pkg"),
        Path::new("/home/user/universal-extract/widget"),
    );
    assert!(plan.never_execute_in_library);
    assert!(!plan.scripts_auto_run);
    let tools: Vec<&str> = plan.candidates.iter().map(|c| c.tool).collect();
    assert_eq!(tools, ["xar", "bsdtar", "7z", "bsdtar"]);
    assert_eq!(plan.candidates[0].argv[0], "xar");
    assert!(plan.candidates[0].argv.iter().any(|a| a == "-C"));
    assert_eq!(plan.candidates[3].stage, 2);
    assert!(plan.candidates[3].argv[2].ends_with("/Payload"));
    assert!(plan.guardian_note.contains("never auto-run"));
    let json = plan.to_json();
    assert!(json.contains("\"never_execute_in_library\":true"), "{json}");
    assert!(json.contains("\"scripts_auto_run\":false"), "{json}");
}

#[test]
fn extraction_plan_dmg_encrypted_and_unknown() {
    let dmg = inspect_bytes(&dmg_fixture(), Some("dmg"));
    let plan = extraction_plan(&dmg, Path::new("/x/Widget.dmg"), Path::new("/x/out"));
    let tools: Vec<&str> = plan.candidates.iter().map(|c| c.tool).collect();
    assert_eq!(tools, ["7z", "dmg2img", "hdiutil"]);
    let hdiutil = &plan.candidates[2];
    assert_eq!(hdiutil.platform, "macos");
    assert!(hdiutil.argv.iter().any(|a| a == "-readonly"));

    let mut enc_bytes = b"encrcdsa".to_vec();
    enc_bytes.extend_from_slice(&[0u8; 1024]);
    let enc = inspect_bytes(&enc_bytes, Some("dmg"));
    let plan = extraction_plan(&enc, Path::new("/x/Secret.dmg"), Path::new("/x/out"));
    assert_eq!(plan.status, InspectStatus::Encrypted);
    // No argv anywhere may carry a password flag/value.
    for c in &plan.candidates {
        assert!(
            !c.argv
                .iter()
                .any(|a| a.contains("password") || a == "-passphrase"),
            "{:?}",
            c.argv
        );
    }
    assert!(plan
        .blockers
        .iter()
        .any(|b| b.contains("no Linux candidate")));

    let unknown = inspect_bytes(b"???", Some("dmg"));
    let plan = extraction_plan(&unknown, Path::new("/x/mystery.dmg"), Path::new("/x/out"));
    assert!(plan.candidates.is_empty());

    // Root destination and relative paths are called out.
    let plan = extraction_plan(&dmg, Path::new("rel.dmg"), Path::new("/"));
    assert!(plan.candidates.is_empty());
    assert!(plan.blockers.iter().any(|b| b.contains("filesystem root")));
    assert!(plan.preconditions.iter().any(|p| p.contains("relative")));
}

// ------------------------------------------------------- entry validation

#[test]
fn entry_validation_accepts_clean_paths() {
    let dest = Path::new("/x/out");
    let v = validate_entry(
        &ExtractedEntry::file("./Widget.app/Contents/MacOS/Widget"),
        dest,
    );
    assert!(v.ok, "{:?}", v.issues);
    assert_eq!(
        v.normalized.as_deref(),
        Some(Path::new("Widget.app/Contents/MacOS/Widget"))
    );
    assert!(validate_entry(&ExtractedEntry::directory("Widget.app/"), dest).ok);
    // Internal symlink: ok, but warned.
    let v = validate_entry(
        &ExtractedEntry::symlink("Widget.app/Contents/Frameworks/Current", "Versions/A"),
        dest,
    );
    assert!(v.ok, "{:?}", v.issues);
    assert!(v.issues.iter().any(|i| i.code == "symlink-internal"));
    // In-archive hardlink.
    assert!(validate_entry(&ExtractedEntry::hardlink("a/b", "a/c"), dest).ok);
}

#[test]
fn entry_validation_rejects_traversal_absolute_and_special() {
    let dest = Path::new("/x/out");
    for (entry, code) in [
        (ExtractedEntry::file("../escape"), "traversal"),
        (ExtractedEntry::file("a/../../escape"), "traversal"),
        (ExtractedEntry::file("/etc/passwd"), "absolute-path"),
        (ExtractedEntry::file(""), "empty-path"),
        (ExtractedEntry::file("."), "empty-path"),
        (ExtractedEntry::file("a\\..\\escape"), "backslash-separator"),
        (ExtractedEntry::file("C:/escape"), "drive-prefix"),
        (ExtractedEntry::device_node("dev/null"), "special-file"),
        (
            ExtractedEntry::file("dev/sda").with_mode(0o060600),
            "special-file",
        ),
        (ExtractedEntry::new("pipe", EntryKind::Fifo), "special-file"),
    ] {
        let v = validate_entry(&entry, dest);
        assert!(!v.ok, "{entry:?} unexpectedly ok");
        assert!(
            v.issues.iter().any(|i| i.code == code),
            "{entry:?}: expected {code} in {:?}",
            v.issues
        );
    }
    // Path errors clear the normalised path.
    assert!(validate_entry(&ExtractedEntry::file("../x"), dest)
        .normalized
        .is_none());
}

#[test]
fn entry_validation_rejects_link_escapes() {
    let dest = Path::new("/x/out");
    for (entry, code) in [
        (
            ExtractedEntry::symlink("link", "/etc/passwd"),
            "symlink-absolute",
        ),
        (
            ExtractedEntry::symlink("a/link", "../../escape"),
            "symlink-escape",
        ),
        (
            ExtractedEntry::symlink("link", "../escape"),
            "symlink-escape",
        ),
        (
            ExtractedEntry::hardlink("a", "/etc/passwd"),
            "hardlink-absolute",
        ),
        (
            ExtractedEntry::hardlink("a", "../escape"),
            "hardlink-escape",
        ),
        (
            ExtractedEntry::new("link", EntryKind::Symlink),
            "missing-link-target",
        ),
    ] {
        let v = validate_entry(&entry, dest);
        assert!(!v.ok, "{entry:?} unexpectedly ok");
        assert!(
            v.issues.iter().any(|i| i.code == code),
            "{entry:?}: expected {code} in {:?}",
            v.issues
        );
    }
    // A symlink that climbs but stays inside is fine.
    assert!(validate_entry(&ExtractedEntry::symlink("a/b/link", "../c"), dest).ok);
}

#[test]
fn entry_report_catches_duplicates_and_write_through_symlink() {
    let dest = Path::new("/x/out");
    let entries = vec![
        ExtractedEntry::file("Widget.app/Contents/Info.plist"),
        ExtractedEntry::file("./Widget.app/Contents/Info.plist"),
        ExtractedEntry::symlink("evil", "Widget.app"),
        ExtractedEntry::file("evil/Contents/MacOS/pwned"),
        ExtractedEntry::file("fine.txt"),
    ];
    let report = validate_entries(&entries, dest);
    assert!(!report.all_ok());
    assert_eq!(report.ok_count, 3); // first file, symlink (warned), fine.txt
    assert_eq!(report.rejected_count, 2);
    assert!(report.validations[1]
        .issues
        .iter()
        .any(|i| i.code == "duplicate-path"));
    assert!(report.validations[3]
        .issues
        .iter()
        .any(|i| i.code == "path-through-symlink"));
    let json = report.to_json();
    assert!(json.contains("\"all_ok\":false"), "{json}");
    assert!(json.contains("\"rejected_count\":2"), "{json}");
}

#[test]
fn entry_kind_from_unix_mode() {
    assert_eq!(EntryKind::from_unix_mode(0o100644), EntryKind::File);
    assert_eq!(EntryKind::from_unix_mode(0o040755), EntryKind::Directory);
    assert_eq!(EntryKind::from_unix_mode(0o120777), EntryKind::Symlink);
    assert_eq!(EntryKind::from_unix_mode(0o020666), EntryKind::DeviceNode);
    assert_eq!(EntryKind::from_unix_mode(0o060660), EntryKind::DeviceNode);
    assert_eq!(EntryKind::from_unix_mode(0o010644), EntryKind::Fifo);
    assert_eq!(EntryKind::from_unix_mode(0o140755), EntryKind::Socket);
    // setuid warning, not a rejection.
    let v = validate_entry(
        &ExtractedEntry::file("helper").with_mode(0o104755),
        Path::new("/x/out"),
    );
    assert!(v.ok);
    assert!(v.issues.iter().any(|i| i.code == "setuid-setgid"));
}

// ---------------------------------------------------- install classification

#[test]
fn install_plan_app_only_vs_app_with_scripts() {
    let app_only = classify_install_plan([
        "Widget.app/Contents/Info.plist",
        "Widget.app/Contents/MacOS/Widget",
        // A script inside the app is app payload, not installer script.
        "Widget.app/Contents/Resources/postinstall",
    ]);
    assert_eq!(
        app_only.classification,
        InstallClassification::AppPayloadOnly
    );
    assert_eq!(app_only.app_payloads, ["Widget.app"]);
    assert!(app_only.scripts.is_empty());
    assert!(!app_only.scripts_auto_run);

    let with_scripts = classify_install_plan([
        "Payload",
        "PackageInfo",
        "Scripts/preinstall",
        "Scripts/postinstall",
        "Widget.app/Contents/MacOS/Widget",
    ]);
    assert_eq!(
        with_scripts.classification,
        InstallClassification::AppPayloadWithScripts
    );
    assert_eq!(with_scripts.scripts.len(), 2);
    assert!(!with_scripts.scripts_auto_run);
    assert!(with_scripts
        .blockers
        .iter()
        .any(|b| b.contains("never auto-run")));
    assert!(with_scripts.guardian_note.contains("spawn-process=deny"));
    let json = with_scripts.to_json();
    assert!(
        json.contains("\"classification\":\"app-payload-with-scripts\""),
        "{json}"
    );
    assert!(json.contains("\"scripts_auto_run\":false"), "{json}");
}

#[test]
fn install_plan_other_shapes() {
    assert_eq!(
        classify_install_plan([] as [&str; 0]).classification,
        InstallClassification::Empty
    );
    assert_eq!(
        classify_install_plan(["Scripts/postinstall"]).classification,
        InstallClassification::ScriptsOnly
    );
    let components = classify_install_plan([
        "Distribution",
        "Contents/Packages/Core.pkg",
        "Contents/Packages/Extras.pkg",
    ]);
    assert_eq!(
        components.classification,
        InstallClassification::ComponentPackages
    );
    assert_eq!(components.component_packages.len(), 2);

    let system = classify_install_plan([
        "Library/LaunchDaemons/com.example.helper.plist",
        "Library/Extensions/Example.kext/Contents/Info.plist",
        "Library/PrivilegedHelperTools/com.example.helper",
    ]);
    assert_eq!(system.classification, InstallClassification::SystemPayload);
    assert_eq!(system.system_entries.len(), 3);

    let payload = classify_install_plan(["Payload", "Bom", "PackageInfo"]);
    assert_eq!(
        payload.classification,
        InstallClassification::PayloadArchiveOnly
    );
    assert_eq!(payload.payload_archives.len(), 2);

    assert_eq!(
        classify_install_plan(["readme.txt"]).classification,
        InstallClassification::UnknownPayload
    );
}

#[test]
fn entry_roles_are_layout_aware() {
    assert_eq!(
        classify_entry_role("Scripts/postinstall"),
        EntryRole::InstallerScript
    );
    assert_eq!(
        classify_entry_role("postinstall"),
        EntryRole::InstallerScript
    );
    assert_eq!(
        classify_entry_role("Widget.app/Contents/Resources/setup.sh"),
        EntryRole::AppPayload
    );
    assert_eq!(classify_entry_role("setup.sh"), EntryRole::InstallerScript);
    assert_eq!(
        classify_entry_role("Library/LaunchAgents/com.example.agent.plist"),
        EntryRole::LaunchAgent
    );
    assert_eq!(
        classify_entry_role("Contents/Packages/Core.pkg"),
        EntryRole::ComponentPackage
    );
    assert_eq!(classify_entry_role("Distribution"), EntryRole::Distribution);
    assert_eq!(classify_entry_role("Payload"), EntryRole::PayloadArchive);
    assert_eq!(EntryRole::InstallerScript.as_str(), "installer-script");
}

// ------------------------------------------------------------------ JSON

#[test]
fn json_helpers_escape() {
    assert_eq!(json_str("a\"b\\c\nd"), "\"a\\\"b\\\\c\\nd\"");
    assert_eq!(json_escape("\u{1}"), "\\u0001");
    assert_eq!(opt_json_str(None), "null");
    assert_eq!(opt_u64_json(Some(7)), "7");
    assert_eq!(opt_u64_json(None), "null");
    assert_eq!(
        json_string_array(&["x".to_string(), "y\"z".to_string()]),
        "[\"x\",\"y\\\"z\"]"
    );
    assert_eq!(bytes_to_hex(&[0xde, 0xad, 0x00, 0xff]), "dead00ff");
}
