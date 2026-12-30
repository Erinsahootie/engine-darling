//! Integration-style tests for `src/host_libs.rs`.
//!
//! The module is not wired into `lib.rs` yet (that edit belongs to
//! whoever integrates it), so `engine_darling::host_libs` does not
//! exist and this file includes the module by path instead. The
//! module's own `#[cfg(test)]` unit tests also run under this target.
//! Once `pub mod host_libs;` lands in `lib.rs`, this file can switch
//! to `use engine_darling::host_libs::*;` — the path include keeps
//! working either way, it just compiles a second copy of the module.

#[path = "../src/host_libs.rs"]
mod host_libs;

use host_libs::*;
use std::path::{Path, PathBuf};

#[test]
fn public_api_mismatch_flow() {
    // What Darling was built against (from its DT_NEEDED) vs what a
    // Debian host directory actually carries.
    let expected = parse_soname_tokens(
        "libavcodec.so.59 => not found\nlibjpeg.so.62 => /usr/lib/libjpeg.so.62",
    );
    assert_eq!(expected.len(), 2);

    let host = vec![LibEntry {
        soname: Soname::parse("libavcodec.so.60.31.102").unwrap(),
        path: PathBuf::from("/usr/lib/x86_64-linux-gnu/libavcodec.so.60.31.102"),
        source: LibSource::Host,
    }];
    let findings = assess(&host, &[], &expected);
    assert!(findings
        .iter()
        .any(|f| f.kind == FindingKind::MajorMismatch && f.severity == Severity::High));
    assert!(findings
        .iter()
        .any(|f| f.kind == FindingKind::Missing && f.base == "libjpeg"));
}

#[test]
fn public_api_ld_plan_and_json() {
    let plan = plan_ld_library_path(
        Some(Path::new("/opt/universal/darling/lib/x86_64-linux-gnu")),
        Some("/usr/local/lib"),
    );
    assert_eq!(
        plan.value.as_deref(),
        Some("/opt/universal/darling/lib/x86_64-linux-gnu:/usr/local/lib")
    );
    let mut env: Vec<(String, String)> = vec![("PATH".into(), "/usr/bin".into())];
    plan.apply_to_env(&mut env);
    assert_eq!(env[0].0, "LD_LIBRARY_PATH");
    assert!(plan.to_json().contains("\"value\":"));
}

#[test]
fn public_api_layout_and_inspect_on_missing_dirs() {
    let layout = plan_bundled_layout(Path::new("/nonexistent-bundle-root"));
    assert!(layout.chosen.is_none());
    assert_eq!(
        layout.proposed_lib_dir,
        PathBuf::from("/nonexistent-bundle-root/lib/x86_64-linux-gnu")
    );

    // Missing host dir + expected lib: high risk, warnings, valid JSON.
    let report = inspect(
        &[PathBuf::from("/nonexistent-host-lib-dir")],
        None,
        &[ExpectedLib::from_base_major("libavcodec", 59)],
        None,
    );
    assert!(report.has_high_risk());
    assert!(!report.warnings.is_empty());
    let json = report.to_json();
    assert!(json.starts_with("{\"schema\":1,\"overall_risk\":\"high\""));
    assert!(json.contains("\"kind\":\"missing\""));
}
