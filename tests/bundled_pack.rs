//! Standalone tests for `src/bundled_pack.rs` (not yet wired into
//! lib.rs; the parent integrates). The module is included by path so
//! `cargo test --test bundled_pack` works without touching lib.rs.

#[path = "../src/bundled_pack.rs"]
mod bundled_pack;

use bundled_pack::*;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

static COUNTER: AtomicUsize = AtomicUsize::new(0);

fn temp_dir(tag: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!(
        "bundled-pack-test-{}-{tag}-{n}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn write(path: &Path, bytes: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, bytes).unwrap();
}

fn entry(soname: &str, contents: &[u8]) -> ManifestEntry {
    ManifestEntry {
        soname: soname.to_string(),
        package: "libfoo1".to_string(),
        version: "1.2.3-1".to_string(),
        license: "LGPL-2.1-or-later".to_string(),
        sha256: sha256_hex(contents),
        size: contents.len() as u64,
    }
}

fn meta(soname: &str) -> SourceMeta {
    SourceMeta {
        soname: soname.to_string(),
        package: "libfoo1".to_string(),
        version: "1.2.3-1".to_string(),
        license: "LGPL-2.1-or-later".to_string(),
    }
}

// ---------------------------------------------------------------------
// SHA-256 known vectors (FIPS 180-4 / NIST examples)
// ---------------------------------------------------------------------

#[test]
fn sha256_empty() {
    assert_eq!(
        sha256_hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
}

#[test]
fn sha256_abc() {
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}

#[test]
fn sha256_two_block_message() {
    // 56-byte NIST message: exercises the padding boundary.
    assert_eq!(
        sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );
}

#[test]
fn sha256_million_a() {
    let data = vec![b'a'; 1_000_000];
    assert_eq!(
        sha256_hex(&data),
        "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
    );
}

#[test]
fn sha256_streaming_matches_one_shot() {
    let data: Vec<u8> = (0..10_000u32).map(|i| (i % 251) as u8).collect();
    let mut h = Sha256::new();
    for chunk in data.chunks(63) {
        h.update(chunk);
    }
    assert_eq!(h.finalize_hex(), sha256_hex(&data));
    // Byte-at-a-time across block boundaries.
    let mut h = Sha256::new();
    for b in &data[..200] {
        h.update(&[*b]);
    }
    assert_eq!(h.finalize_hex(), sha256_hex(&data[..200]));
}

#[test]
fn sha256_file_matches_bytes() {
    let dir = temp_dir("hashfile");
    let path = dir.join("libfoo.so.1");
    write(&path, b"hello bundled world");
    assert_eq!(
        sha256_file_hex(&path).unwrap(),
        sha256_hex(b"hello bundled world")
    );
    assert!(sha256_file_hex(&dir.join("nope.so.1")).is_err());
    let _ = fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------
// Soname / path / license validation
// ---------------------------------------------------------------------

#[test]
fn soname_validation() {
    for ok in [
        "libavcodec.so.60",
        "libjpeg.so.62",
        "libstdc++.so.6",
        "libgtk-3.so.0",
        "ld-linux-x86-64.so.2",
        "libfoo.so",
        "libfoo.so.1.2.3",
    ] {
        assert!(is_valid_soname(ok), "{ok}");
    }
    for bad in [
        "",
        "libfoo.a",
        "libfoo.so.bak",
        "libfoo.so.",
        "libfoo.so.x",
        ".libfoo.so.1",
        "../libfoo.so.1",
        "usr/lib/libfoo.so.1",
        "lib foo.so.1",
        ".so.1",
        "lib..foo.so.1",
    ] {
        assert!(!is_valid_soname(bad), "{bad}");
    }
}

#[test]
fn relative_path_validation() {
    assert!(validate_relative_path(Path::new("libfoo.so.1")).is_ok());
    assert!(validate_relative_path(Path::new("lib/libfoo.so.1")).is_ok());
    for bad in ["", "..", "../etc/passwd", "a/../../b", "/etc/passwd", "./x"] {
        assert!(
            matches!(
                validate_relative_path(Path::new(bad)),
                Err(PackError::TraversalRefused(_))
            ),
            "{bad}"
        );
    }
}

#[test]
fn license_required() {
    assert!(validate_license("libfoo.so.1", "MIT").is_ok());
    assert!(validate_license("libfoo.so.1", "LGPL-2.1-or-later AND GPL-2.0-or-later").is_ok());
    for bad in ["", "  ", "unknown", "UNKNOWN", "none", "NOASSERTION", "n/a"] {
        assert!(
            matches!(
                validate_license("libfoo.so.1", bad),
                Err(PackError::MissingLicense(_))
            ),
            "{bad:?}"
        );
    }
}

// ---------------------------------------------------------------------
// Manifest parse / render
// ---------------------------------------------------------------------

#[test]
fn manifest_round_trip_sorted() {
    let manifest = Manifest::new(
        "0.1.20260201",
        vec![
            entry("libjpeg.so.62", b"jpeg"),
            entry("libavcodec.so.60", b"av"),
        ],
    )
    .unwrap();
    assert_eq!(manifest.entries[0].soname, "libavcodec.so.60");
    let text = manifest.render();
    assert!(text.starts_with("# universal-darling-bundled-libs manifest\nschema\t1\n"));
    assert!(text.contains("darling-version\t0.1.20260201\n"));
    assert!(text.contains(&format!(
        "file\tlibavcodec.so.60\tlibfoo1\t1.2.3-1\tLGPL-2.1-or-later\t{}\t2\n",
        sha256_hex(b"av")
    )));
    let parsed = Manifest::parse(&text).unwrap();
    assert_eq!(parsed, manifest);
    assert_eq!(parsed.render(), text);
    assert_eq!(parsed.total_bytes(), 6);
    assert!(parsed.entry("libjpeg.so.62").is_some());
    assert!(parsed.entry("libnope.so.1").is_none());
}

#[test]
fn manifest_parse_tolerates_comments_blanks_crlf_and_upper_hex() {
    let hash = sha256_hex(b"x").to_uppercase();
    let text = format!(
        "# comment\r\n\r\nschema\t1\r\ndarling-version\t9.9\r\nfile\tlibfoo.so.1\tpkg\t1\tMIT OR Apache-2.0\t{hash}\t1\r\n"
    );
    let m = Manifest::parse(&text).unwrap();
    assert_eq!(m.entries[0].license, "MIT OR Apache-2.0");
    assert_eq!(m.entries[0].sha256, sha256_hex(b"x"));
}

#[test]
fn manifest_parse_refusals() {
    let good_file = format!("file\tlibfoo.so.1\tpkg\t1\tMIT\t{}\t1\n", sha256_hex(b"x"));
    let cases: Vec<String> = vec![
        // wrong / missing schema
        format!("schema\t2\ndarling-version\t1\n{good_file}"),
        format!("darling-version\t1\n{good_file}"),
        format!("schema\t1\n{good_file}"), // missing darling-version
        format!("schema\t1\nschema\t1\ndarling-version\t1\n{good_file}"),
        format!("schema\t1\ndarling-version\t1\ndarling-version\t2\n{good_file}"),
        format!("schema\t1\ndarling-version\t1\nbogus\t1\n{good_file}"),
        // duplicate soname
        format!("schema\t1\ndarling-version\t1\n{good_file}{good_file}"),
        // bad hash / size / soname / license / field count
        "schema\t1\ndarling-version\t1\nfile\tlibfoo.so.1\tpkg\t1\tMIT\tzz\t1\n".into(),
        format!(
            "schema\t1\ndarling-version\t1\nfile\tlibfoo.so.1\tpkg\t1\tMIT\t{}\t-1\n",
            sha256_hex(b"x")
        ),
        format!(
            "schema\t1\ndarling-version\t1\nfile\t../libfoo.so.1\tpkg\t1\tMIT\t{}\t1\n",
            sha256_hex(b"x")
        ),
        format!(
            "schema\t1\ndarling-version\t1\nfile\tlibfoo.so.1\tpkg\t1\tunknown\t{}\t1\n",
            sha256_hex(b"x")
        ),
        "schema\t1\ndarling-version\t1\nfile\tlibfoo.so.1\tpkg\t1\n".into(),
        "schema\t1\ndarling-version\thas space\n".into(),
    ];
    for text in &cases {
        assert!(Manifest::parse(text).is_err(), "should refuse: {text:?}");
    }
    // Duplicate is reported as such, with the soname.
    let dup = format!("schema\t1\ndarling-version\t1\n{good_file}{good_file}");
    assert_eq!(
        Manifest::parse(&dup),
        Err(PackError::DuplicateSoname("libfoo.so.1".to_string()))
    );
    // Line numbers are 1-based.
    match Manifest::parse("schema\t1\ndarling-version\t1\nbogus\t1\n") {
        Err(PackError::Invalid { line, .. }) => assert_eq!(line, 3),
        other => panic!("expected Invalid at line 3, got {other:?}"),
    }
}

#[test]
fn manifest_new_refuses_duplicates_and_bad_fields() {
    assert!(matches!(
        Manifest::new(
            "1",
            vec![entry("libfoo.so.1", b"a"), entry("libfoo.so.1", b"b")]
        ),
        Err(PackError::DuplicateSoname(_))
    ));
    let mut bad = entry("libfoo.so.1", b"a");
    bad.license = String::new();
    assert!(matches!(
        Manifest::new("1", vec![bad]),
        Err(PackError::MissingLicense(_))
    ));
}

// ---------------------------------------------------------------------
// Verify bundled dir
// ---------------------------------------------------------------------

fn bundle_fixture() -> (PathBuf, Manifest) {
    let dir = temp_dir("bundle");
    write(&dir.join("libavcodec.so.60"), b"av-bytes");
    write(&dir.join("libjpeg.so.62"), b"jpeg-bytes");
    let manifest = Manifest::new(
        "0.1.20260201",
        vec![
            entry("libavcodec.so.60", b"av-bytes"),
            entry("libjpeg.so.62", b"jpeg-bytes"),
        ],
    )
    .unwrap();
    write(&dir.join(MANIFEST_FILENAME), manifest.render().as_bytes());
    (dir, manifest)
}

#[test]
fn verify_ok_bundle() {
    let (dir, manifest) = bundle_fixture();
    let report = verify_bundled_dir(&dir, &manifest).unwrap();
    assert!(report.ok(), "{report:?}");
    assert_eq!(report.checked, 2);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn verify_missing_extra_and_hash_mismatch() {
    let (dir, manifest) = bundle_fixture();
    fs::remove_file(dir.join("libjpeg.so.62")).unwrap();
    write(&dir.join("libevil.so.1"), b"surprise");
    write(&dir.join("libavcodec.so.60"), b"tampered!");
    let report = verify_bundled_dir(&dir, &manifest).unwrap();
    assert!(!report.ok());
    assert_eq!(report.missing, vec!["libjpeg.so.62"]);
    assert_eq!(report.extra, vec!["libevil.so.1"]);
    assert_eq!(report.hash_mismatch.len(), 1);
    let m = &report.hash_mismatch[0];
    assert_eq!(m.soname, "libavcodec.so.60");
    assert_eq!(m.expected_sha256, sha256_hex(b"av-bytes"));
    assert_eq!(m.actual_sha256, sha256_hex(b"tampered!"));
    assert_eq!(m.actual_size, 9);
    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn verify_symlink_escape_and_inside() {
    let (dir, manifest) = bundle_fixture();
    let outside = temp_dir("outside");
    write(&outside.join("libjpeg.so.62"), b"jpeg-bytes");
    fs::remove_file(dir.join("libjpeg.so.62")).unwrap();
    std::os::unix::fs::symlink(outside.join("libjpeg.so.62"), dir.join("libjpeg.so.62")).unwrap();
    // Inside-pointing symlink under an extra name.
    std::os::unix::fs::symlink("libavcodec.so.60", dir.join("libavcodec.so")).unwrap();
    // Dangling symlink counts as escape (unresolvable).
    std::os::unix::fs::symlink("no-such-target.so.9", dir.join("libgone.so.9")).unwrap();
    let report = verify_bundled_dir(&dir, &manifest).unwrap();
    assert!(!report.ok());
    assert_eq!(report.symlink_escape, vec!["libgone.so.9", "libjpeg.so.62"]);
    assert_eq!(report.symlink_inside, vec!["libavcodec.so"]);
    assert!(report.missing.is_empty(), "symlink still counts present");
    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&outside);
}

#[test]
fn verify_duplicate_manifest_entries_and_missing_dir() {
    let (dir, mut manifest) = bundle_fixture();
    manifest.entries.push(entry("libjpeg.so.62", b"jpeg-bytes"));
    let report = verify_bundled_dir(&dir, &manifest).unwrap();
    assert!(!report.ok());
    assert_eq!(report.duplicates, vec!["libjpeg.so.62"]);
    assert!(verify_bundled_dir(&dir.join("nope"), &manifest).is_err());
    let _ = fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------
// Pack plan
// ---------------------------------------------------------------------

#[test]
fn plan_pack_sorted_copies_and_manifest() {
    let staging = temp_dir("staging");
    let dest = temp_dir("dest-parent").join("bundled");
    write(
        &staging.join("usr/lib/x86_64-linux-gnu/libjpeg.so.62"),
        b"jpeg-bytes",
    );
    write(
        &staging.join("usr/lib/x86_64-linux-gnu/libavcodec.so.60"),
        b"av-bytes",
    );
    let plan = plan_pack(
        &staging,
        &dest,
        "0.1.20260201",
        &[meta("libjpeg.so.62"), meta("libavcodec.so.60")],
    )
    .unwrap();
    let sonames: Vec<&str> = plan.copies.iter().map(|c| c.soname.as_str()).collect();
    assert_eq!(sonames, vec!["libavcodec.so.60", "libjpeg.so.62"]);
    assert_eq!(plan.copies[0].dest, dest.join("libavcodec.so.60"));
    assert_eq!(plan.copies[0].sha256, sha256_hex(b"av-bytes"));
    assert_eq!(plan.total_bytes(), 18);
    assert_eq!(plan.manifest.entries.len(), 2);
    // Plan only: dest was not created, staging untouched.
    assert!(!dest.exists());
    // The manifest verifies against a bundle built per the plan.
    let bundle = temp_dir("planned-bundle");
    for copy in &plan.copies {
        fs::copy(&copy.source, bundle.join(&copy.soname)).unwrap();
    }
    assert!(verify_bundled_dir(&bundle, &plan.manifest).unwrap().ok());
    let _ = fs::remove_dir_all(&staging);
    let _ = fs::remove_dir_all(&bundle);
}

#[test]
fn plan_pack_refuses_non_library_and_empty() {
    let staging = temp_dir("staging-nonlib");
    write(&staging.join("libfoo.so.1"), b"x");
    write(&staging.join("README"), b"docs");
    assert!(matches!(
        plan_pack(
            &staging,
            Path::new("/tmp/dest-x"),
            "1",
            &[meta("libfoo.so.1")]
        ),
        Err(PackError::NonLibraryFile(_))
    ));
    let empty = temp_dir("staging-empty");
    assert!(plan_pack(&empty, Path::new("/tmp/dest-x"), "1", &[]).is_err());
    let _ = fs::remove_dir_all(&staging);
    let _ = fs::remove_dir_all(&empty);
}

#[cfg(unix)]
#[test]
fn plan_pack_refuses_symlinks() {
    let staging = temp_dir("staging-symlink");
    write(&staging.join("libfoo.so.1.2"), b"x");
    std::os::unix::fs::symlink("libfoo.so.1.2", staging.join("libfoo.so.1")).unwrap();
    assert!(matches!(
        plan_pack(
            &staging,
            Path::new("/tmp/dest-x"),
            "1",
            &[meta("libfoo.so.1"), meta("libfoo.so.1.2")]
        ),
        Err(PackError::SymlinkRefused(_))
    ));
    let _ = fs::remove_dir_all(&staging);
}

#[test]
fn plan_pack_refuses_duplicate_soname_across_subdirs() {
    let staging = temp_dir("staging-dup");
    write(&staging.join("a/libfoo.so.1"), b"one");
    write(&staging.join("b/libfoo.so.1"), b"two");
    assert_eq!(
        plan_pack(
            &staging,
            Path::new("/tmp/dest-x"),
            "1",
            &[meta("libfoo.so.1")]
        ),
        Err(PackError::DuplicateSoname("libfoo.so.1".to_string()))
    );
    let _ = fs::remove_dir_all(&staging);
}

#[test]
fn plan_pack_license_and_metadata_rules() {
    let staging = temp_dir("staging-license");
    write(&staging.join("libfoo.so.1"), b"x");
    // No metadata at all.
    assert!(matches!(
        plan_pack(&staging, Path::new("/tmp/dest-x"), "1", &[]),
        Err(PackError::MissingLicense(_))
    ));
    // Metadata with unknown license.
    let mut m = meta("libfoo.so.1");
    m.license = "unknown".to_string();
    assert!(matches!(
        plan_pack(&staging, Path::new("/tmp/dest-x"), "1", &[m]),
        Err(PackError::MissingLicense(_))
    ));
    // Metadata for a library that is not staged (typo guard).
    assert!(plan_pack(
        &staging,
        Path::new("/tmp/dest-x"),
        "1",
        &[meta("libfoo.so.1"), meta("libbar.so.2")]
    )
    .is_err());
    // Duplicate metadata.
    assert!(matches!(
        plan_pack(
            &staging,
            Path::new("/tmp/dest-x"),
            "1",
            &[meta("libfoo.so.1"), meta("libfoo.so.1")]
        ),
        Err(PackError::DuplicateSoname(_))
    ));
    let _ = fs::remove_dir_all(&staging);
}

#[test]
fn plan_pack_refuses_dest_overlap() {
    let staging = temp_dir("staging-overlap");
    write(&staging.join("libfoo.so.1"), b"x");
    for dest in [staging.clone(), staging.join("bundled")] {
        assert!(
            matches!(
                plan_pack(&staging, &dest, "1", &[meta("libfoo.so.1")]),
                Err(PackError::TraversalRefused(_))
            ),
            "dest {dest:?}"
        );
    }
    // Staging inside dest is also refused.
    let parent = staging.parent().unwrap().to_path_buf();
    assert!(matches!(
        plan_pack(&staging, &parent, "1", &[meta("libfoo.so.1")]),
        Err(PackError::TraversalRefused(_))
    ));
    let _ = fs::remove_dir_all(&staging);
}

// ---------------------------------------------------------------------
// JSON helpers
// ---------------------------------------------------------------------

#[test]
fn json_escaping_and_shapes() {
    assert_eq!(
        json_escape("a\"b\\c\nd\te\u{1}"),
        "a\\\"b\\\\c\\nd\\te\\u0001"
    );
    assert_eq!(json_string("x"), "\"x\"");
    assert_eq!(
        json_string_array(&["a".to_string(), "b\"".to_string()]),
        "[\"a\",\"b\\\"\"]"
    );
    assert_eq!(json_string_array(&[]), "[]");

    let manifest = Manifest::new("1.0", vec![entry("libfoo.so.1", b"x")]).unwrap();
    let json = manifest.to_json();
    assert!(json.contains("\"schema\":1"), "{json}");
    assert!(json.contains("\"darling_version\":\"1.0\""), "{json}");
    assert!(json.contains("\"soname\":\"libfoo.so.1\""), "{json}");
    assert!(json.contains("\"size\":1"), "{json}");

    let (dir, manifest) = bundle_fixture();
    let report_json = verify_bundled_dir(&dir, &manifest).unwrap().to_json();
    assert!(report_json.contains("\"ok\":true"), "{report_json}");
    assert!(report_json.contains("\"checked\":2"), "{report_json}");
    assert!(report_json.contains("\"missing\":[]"), "{report_json}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn pack_plan_json_shape() {
    let staging = temp_dir("staging-json");
    write(&staging.join("libfoo.so.1"), b"x");
    let plan = plan_pack(
        &staging,
        Path::new("/tmp/bundled-out"),
        "1.0",
        &[meta("libfoo.so.1")],
    )
    .unwrap();
    let json = plan.to_json();
    assert!(json.contains("\"file_count\":1"), "{json}");
    assert!(
        json.contains("\"dest\":\"/tmp/bundled-out/libfoo.so.1\""),
        "{json}"
    );
    assert!(json.contains("\"manifest\":{"), "{json}");
    let _ = fs::remove_dir_all(&staging);
}
