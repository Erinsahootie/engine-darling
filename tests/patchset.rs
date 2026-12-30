//! Local Darling patchset hygiene: series, headers, apply script.
//! Standalone (no lib wiring) so it cannot clash with engine work.

use std::fs;
use std::path::PathBuf;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn series_patches() -> Vec<String> {
    let series = fs::read_to_string(root().join("patches/darling/series"))
        .expect("patches/darling/series exists");
    series
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(str::to_string)
        .collect()
}

#[test]
fn series_is_nonempty_ordered_and_unique() {
    let patches = series_patches();
    assert!(!patches.is_empty(), "patchset must not be empty");
    let mut sorted = patches.clone();
    sorted.sort();
    sorted.dedup();
    assert_eq!(sorted.len(), patches.len(), "duplicate patch in series");
    assert_eq!(sorted, patches, "series must be in NNNN order");
}

#[test]
fn every_patch_exists_with_metadata_and_diff() {
    for name in series_patches() {
        let text = fs::read_to_string(root().join("patches/darling").join(&name))
            .unwrap_or_else(|_| panic!("series patch missing on disk: {name}"));
        for field in ["Subject: ", "Status: ", "Framework: ", "Source: "] {
            assert!(text.contains(field), "{name} lacks header {field:?}");
        }
        assert!(
            text.contains("\ndiff --git a/"),
            "{name} has no git diff body"
        );
        // Experimental stubs must say what to verify before promotion.
        let status = text
            .lines()
            .find_map(|l| l.strip_prefix("Status: "))
            .unwrap_or("");
        if status.starts_with("experimental") {
            assert!(
                text.contains("\nVerify: "),
                "{name} is experimental but names no verification step"
            );
        }
    }
}

#[test]
fn no_patch_file_is_missing_from_series() {
    let listed = series_patches();
    for entry in fs::read_dir(root().join("patches/darling")).expect("patch dir") {
        let name = entry
            .expect("entry")
            .file_name()
            .to_string_lossy()
            .into_owned();
        if name.ends_with(".patch") {
            assert!(listed.contains(&name), "{name} on disk but not in series");
        }
    }
}

#[test]
fn apply_script_covers_list_check_reverse_and_dirty_refusal() {
    let script = fs::read_to_string(root().join("scripts/apply-darling-patches.sh"))
        .expect("apply script exists");
    for needle in [
        "--list",
        "--check",
        "--reverse",
        "--all",
        "dirty",
        "apply --check",
    ] {
        assert!(script.contains(needle), "apply script lacks {needle}");
    }
}
