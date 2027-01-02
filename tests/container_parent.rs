//! Regression tests for the on-box proof failure (2026-12-28):
//! `plan --execute` failed because Darling cannot create
//! `~/.universal/containers/darling/echo-<hash>` when the parent
//! `~/.universal/containers/darling/` is missing. The fix ensures
//! the parent (only the parent) before spawning.

use engine_darling::*;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn temp_root(name: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!(
        "engine-darling-parent-{name}-{}-{n}",
        std::process::id()
    ));
    std::fs::remove_dir_all(&dir).ok();
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn creates_missing_parent_chain_but_not_prefix() {
    let root = temp_root("chain");
    // Exactly the reference-system shape: nothing under home exists yet.
    let prefix = root
        .join("home")
        .join(".universal")
        .join("containers")
        .join("darling")
        .join("echo-0123456789abcdef");
    let parent = ensure_container_parent(&prefix).unwrap();
    assert_eq!(parent, prefix.parent().unwrap());
    assert!(parent.is_dir(), "parent must exist for Darling");
    assert!(
        !prefix.exists(),
        "prefix itself is Darling's to create/initialise, not ours"
    );
    // Idempotent: second run (parent already there) still ok and
    // still does not create the prefix.
    assert_eq!(ensure_container_parent(&prefix).unwrap(), parent);
    assert!(!prefix.exists());
    std::fs::remove_dir_all(&root).ok();
}

#[test]
fn existing_prefix_is_left_untouched() {
    let root = temp_root("existing");
    let prefix = root.join("containers").join("darling").join("echo-abc");
    std::fs::create_dir_all(&prefix).unwrap();
    std::fs::write(prefix.join("marker"), "darling made this").unwrap();
    ensure_container_parent(&prefix).unwrap();
    assert_eq!(
        std::fs::read_to_string(prefix.join("marker")).unwrap(),
        "darling made this"
    );
    std::fs::remove_dir_all(&root).ok();
}

#[test]
fn parent_component_is_a_file_is_a_safe_error() {
    let root = temp_root("blocked");
    let blocker = root.join("containers");
    std::fs::write(&blocker, "not a directory").unwrap();
    let prefix = blocker.join("darling").join("echo-abc");
    let err = ensure_container_parent(&prefix).unwrap_err();
    assert!(matches!(err, Error::CreateContainerParent { .. }), "{err}");
    // Error names the parent it could not create; prefix not made.
    assert!(err.to_string().contains("container parent"), "{err}");
    assert!(err.to_string().contains("darling"), "{err}");
    assert!(!prefix.exists());
    std::fs::remove_dir_all(&root).ok();
}

#[test]
fn relative_and_root_prefixes_are_refused_without_creating() {
    let rel = PathBuf::from("engine-darling-relative-parent-xyz/echo-abc");
    let err = ensure_container_parent(&rel).unwrap_err();
    assert!(matches!(err, Error::RelativePrefix { .. }), "{err}");
    assert!(!rel.parent().unwrap().exists());

    let err = ensure_container_parent(&PathBuf::from("/")).unwrap_err();
    assert!(matches!(err, Error::InvalidPrefix { .. }), "{err}");

    // `..`-ending: parent() would name the wrong directory.
    let root = temp_root("dotdot");
    let sneaky = root.join("echo").join("..");
    let err = ensure_container_parent(&sneaky).unwrap_err();
    assert!(matches!(err, Error::InvalidPrefix { .. }), "{err}");
    assert!(!root.join("echo").exists());
    std::fs::remove_dir_all(&root).ok();
}

#[test]
fn parent_at_filesystem_root_already_exists() {
    // Explicit --prefix /echo-abc: parent `/` exists, nothing to
    // create, and the prefix itself must not appear.
    let prefix = PathBuf::from("/engine-darling-echo-abc-nonexistent");
    assert_eq!(
        ensure_container_parent(&prefix).unwrap(),
        PathBuf::from("/")
    );
    assert!(!prefix.exists());
}
