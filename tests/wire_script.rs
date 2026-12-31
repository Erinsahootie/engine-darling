//! Fake-tree regression test for scripts/wire-darling-patches.py.
//! The wiring doc claims fake-tree testing; this makes that claim
//! durable so the script never ships untested. Standalone (std only,
//! shells out to python3) so it cannot clash with engine work.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn fake_tree(tag: &str) -> PathBuf {
    let dir =
        std::env::temp_dir().join(format!("universal-wire-test-{}-{tag}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create fake tree");
    dir
}

fn put(tree: &Path, rel: &str, text: &str) {
    let path = tree.join(rel);
    fs::create_dir_all(path.parent().unwrap()).expect("mkdir");
    fs::write(path, text).expect("write fake file");
}

fn cmake(target: &str, src: &str) -> String {
    format!("add_framework({target}\n    SOURCES\n        {src}\n)\n")
}

/// Minimal Darling-shaped tree: every stub present, 0002/0004/0005
/// symbols already defined upstream (must SKIP), most kCIAttribute*
/// defined (0001 must TRIM to kCIAttributeIdentity), no WebKit
/// CMakeLists (0010 must SKIP), the rest must WIRE.
fn build_fake_tree(tree: &Path) {
    // Stubs (as apply --all would land them).
    let consts: Vec<String> = [
        "kCIAttributeIdentity",
        "kCIAttributeType",
        "kCIAttributeClass",
        "kCIAttributeDisplayName",
        "kCIAttributeDescription",
        "kCIAttributeMin",
        "kCIAttributeMax",
        "kCIAttributeSliderMin",
        "kCIAttributeSliderMax",
        "kCIAttributeDefault",
        "kCIAttributeName",
    ]
    .iter()
    .map(|s| format!("const char *{s} = \"{s}\";\n"))
    .collect();
    put(
        tree,
        "src/frameworks/CoreImage/universal-constants.c",
        &consts.concat(),
    );
    for stub in [
        "src/private-frameworks/libMobileGestalt/universal-stubs.c",
        "src/frameworks/Carbon/HIToolbox/universal-tis-stubs.c",
        "src/frameworks/Metal/universal-metal-fallback.c",
        "src/frameworks/AppKit/universal-nswindow-titlebar.m",
        "src/frameworks/AppKit/universal-appkit-stubs.m",
        "src/frameworks/Carbon/universal-carbon-legacy.c",
        "src/frameworks/CoreServices/universal-characterbytetype.c",
        "src/libMobileGestalt/universal-mobilegestalt-copy-obj.m",
        "src/frameworks/WebKit/universal-webpreferences.m",
    ] {
        put(tree, stub, "/* stub */\n");
    }
    // CMakeLists per target (0010 deliberately has none).
    put(
        tree,
        "src/frameworks/CoreImage/CMakeLists.txt",
        &cmake("CoreImage", "CIFilter.m"),
    );
    put(
        tree,
        "src/libMobileGestalt/CMakeLists.txt",
        &cmake("MobileGestalt", "MobileGestalt.m"),
    );
    put(
        tree,
        "src/frameworks/Carbon/HIToolbox/CMakeLists.txt",
        "add_framework(HIToolbox\n    SOURCES\n        src/Keyboards.cpp\n)\n",
    );
    put(
        tree,
        "src/external/metal/CMakeLists.txt",
        &cmake("Metal", "Metal.m"),
    );
    put(
        tree,
        "src/external/cocotron/AppKit/CMakeLists.txt",
        &cmake("AppKit", "NSWindow.m"),
    );
    put(
        tree,
        "src/frameworks/Carbon/CMakeLists.txt",
        &cmake("Carbon", "Carbon.c"),
    );
    put(
        tree,
        "src/frameworks/CoreServices/CMakeLists.txt",
        &cmake("CoreServices", "CoreServices.c"),
    );
    // Upstream definitions that must force SKIP / TRIM.
    let defined: Vec<String> = consts[1..].to_vec();
    put(
        tree,
        "src/frameworks/CoreImage/CIFilter.m",
        &defined.concat(),
    );
    put(
        tree,
        "src/libMobileGestalt/MobileGestalt.m",
        "id MGCopyAnswer(void) { return 0; }\n",
    );
    put(
        tree,
        "src/external/metal/Metal.m",
        "id MTLCreateSystemDefaultDevice(void) { return 0; }\n",
    );
    put(
        tree,
        "src/external/cocotron/AppKit/NSWindow.m",
        "@implementation NSWindow\n- (void)setTitlebarAppearsTransparent:(BOOL)f {}\n@end\n",
    );
}

fn run_wire(tree: &Path, dry: bool) -> (i32, String) {
    let mut cmd = Command::new("python3");
    cmd.arg(root().join("scripts/wire-darling-patches.py"));
    if dry {
        cmd.arg("--dry-run");
    }
    let out = cmd.arg(tree).output().expect("run wire script");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
    )
}

fn snapshot(tree: &Path) -> BTreeMap<String, String> {
    fn walk(dir: &Path, base: &Path, acc: &mut BTreeMap<String, String>) {
        for entry in fs::read_dir(dir).expect("read_dir") {
            let path = entry.expect("entry").path();
            if path.is_dir() {
                walk(&path, base, acc);
            } else {
                acc.insert(
                    path.strip_prefix(base)
                        .unwrap()
                        .to_string_lossy()
                        .into_owned(),
                    fs::read_to_string(&path).unwrap_or_default(),
                );
            }
        }
    }
    let mut acc = BTreeMap::new();
    walk(tree, tree, &mut acc);
    acc
}

#[test]
fn wire_script_dry_run_then_wire_then_idempotent() {
    let tree = fake_tree("main");
    build_fake_tree(&tree);
    let before = snapshot(&tree);

    let (code, out) = run_wire(&tree, true);
    assert_eq!(code, 0, "dry-run failed:\n{out}");
    assert!(out.contains("0001 TRIM"), "{out}");
    assert!(out.contains("0002 SKIP"), "{out}");
    assert!(out.contains("0004 SKIP"), "{out}");
    assert!(out.contains("0005 SKIP"), "{out}");
    assert!(out.contains("0010 SKIP"), "{out}");
    assert!(out.contains("PLAN"), "{out}");
    assert_eq!(snapshot(&tree), before, "dry-run changed files");

    let (code, out) = run_wire(&tree, false);
    assert_eq!(code, 0, "wire failed:\n{out}");
    for n in ["0001", "0003", "0006", "0007", "0008", "0009"] {
        assert!(
            out.lines()
                .any(|l| l.starts_with(n) && (l.contains("WIRE") || l.contains("TRIM"))),
            "{n} not wired/trimmed:\n{out}"
        );
    }
    // 0003 landed after its verified anchor; 0006 by relative path.
    let hi =
        fs::read_to_string(tree.join("src/frameworks/Carbon/HIToolbox/CMakeLists.txt")).unwrap();
    let anchor = hi.find("src/Keyboards.cpp").unwrap();
    let stub = hi.find("universal-tis-stubs.c").unwrap();
    assert!(stub > anchor, "0003 not after anchor:\n{hi}");
    let appkit =
        fs::read_to_string(tree.join("src/external/cocotron/AppKit/CMakeLists.txt")).unwrap();
    assert!(
        appkit.contains("../../../frameworks/AppKit/universal-appkit-stubs.m"),
        "0006 relative path missing:\n{appkit}"
    );
    assert!(
        !appkit.contains("universal-nswindow-titlebar"),
        "0005 should have skipped:\n{appkit}"
    );
    // 0001 trimmed to only the missing constant.
    let stub =
        fs::read_to_string(tree.join("src/frameworks/CoreImage/universal-constants.c")).unwrap();
    assert!(stub.contains("kCIAttributeIdentity"), "{stub}");
    assert!(!stub.contains("kCIAttributeType"), "{stub}");

    let wired = snapshot(&tree);
    let (code, out) = run_wire(&tree, false);
    assert_eq!(code, 0, "second run failed:\n{out}");
    assert!(out.contains("already wired"), "{out}");
    assert_eq!(snapshot(&tree), wired, "second run changed files");
    let _ = fs::remove_dir_all(&tree);
}

#[test]
fn wire_script_unknown_option_exit_2_and_changes_nothing() {
    // A --dryrun typo must fail loud, not silently become a real wire.
    let tree = fake_tree("badopt");
    build_fake_tree(&tree);
    let before = snapshot(&tree);
    let out = Command::new("python3")
        .arg(root().join("scripts/wire-darling-patches.py"))
        .arg("--dryrun")
        .arg(&tree)
        .output()
        .expect("run wire script");
    assert_eq!(
        out.status.code(),
        Some(2),
        "unknown option must exit 2:\n{}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("unknown option: --dryrun"),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(snapshot(&tree), before, "unknown option changed files");
    let _ = fs::remove_dir_all(&tree);
}

#[test]
fn wire_script_missing_stubs_exit_2() {
    let tree = fake_tree("empty");
    let (code, out) = run_wire(&tree, false);
    assert_eq!(code, 2, "missing stubs must exit 2:\n{out}");
    assert!(out.contains("ERROR stub missing"), "{out}");
    let _ = fs::remove_dir_all(&tree);
}
