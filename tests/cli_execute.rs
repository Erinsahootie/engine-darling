//! CLI execute-path tests with a fake `darling` on PATH.
//!
//! Pins the on-box proof fix (2026-12-28): `--execute` creates the
//! container's parent directory before spawning (Darling creates
//! the prefix itself, but only if the parent exists); a dry run
//! creates nothing and spawns nothing; a blocked parent or a
//! missing Darling fails without spawning.
#![cfg(unix)]

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct Fixture {
    root: PathBuf,
    home: PathBuf,
    bin_dir: PathBuf,
    binary: PathBuf,
    marker: PathBuf,
}

fn fixture(name: &str) -> Fixture {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    // Short root: the default container under home must fit the
    // 107-byte darlingserver socket limit (see overlong test).
    let root = std::env::temp_dir().join(format!("ed-{name}-{}-{n}", std::process::id()));
    std::fs::remove_dir_all(&root).ok();
    let home = root.join("home");
    let bin_dir = root.join("bin");
    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir_all(&bin_dir).unwrap();
    // Thin64 x86_64 Mach-O named `echo`, like the on-box proof.
    let binary = root.join("echo");
    let mut b = vec![0u8; 128];
    b[0..4].copy_from_slice(&0xfeed_facfu32.to_le_bytes());
    b[4..8].copy_from_slice(&engine_darling::CPU_TYPE_X86_64.to_le_bytes());
    b[8..12].copy_from_slice(&3u32.to_le_bytes());
    std::fs::write(&binary, b).unwrap();
    let marker = root.join("darling-ran");
    // Fake Darling: records that it ran, then behaves like the real
    // one for this bug — it can only create DPREFIX if the parent
    // already exists, and it (not the engine) creates the prefix.
    let script = format!(
        "#!/bin/sh\n\
         echo ran > '{marker}'\n\
         parent=$(dirname \"$DPREFIX\")\n\
         if [ ! -d \"$parent\" ]; then echo \"no parent $parent\" >&2; exit 9; fi\n\
         if [ -e \"$DPREFIX\" ]; then echo \"prefix pre-created\" >&2; exit 10; fi\n\
         mkdir \"$DPREFIX\" || exit 11\n\
         echo \"HELLO UNIVERSAL\"\n",
        marker = marker.display()
    );
    let fake = bin_dir.join("darling");
    std::fs::write(&fake, script).unwrap();
    std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
    Fixture {
        root,
        home,
        bin_dir,
        binary,
        marker,
    }
}

impl Fixture {
    fn run(&self, args: &[&str], with_darling: bool) -> Output {
        let path = if with_darling {
            format!("{}:/usr/bin:/bin", self.bin_dir.display())
        } else {
            "/nonexistent-dir-xyz".to_string()
        };
        Command::new(env!("CARGO_BIN_EXE_engine-darling"))
            .args(args)
            .env_clear()
            .env("HOME", &self.home)
            .env("PATH", path)
            // Hermetic probe: no known-location fallback, or a box
            // with real Darling in /opt/darling/bin (reference system) makes
            // the "without darling" test spawn the real thing.
            .env("UNIVERSAL_DARLING_DIRS", "")
            .output()
            .unwrap()
    }
    fn containers_dir(&self) -> PathBuf {
        self.home
            .join(".universal")
            .join("containers")
            .join("darling")
    }
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}
fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

#[test]
fn execute_creates_parent_then_darling_creates_prefix() {
    let fx = fixture("execute");
    assert!(!fx.home.join(".universal").exists());
    let out = fx.run(
        &[
            "plan",
            "--execute",
            "--accept-guardian-ask",
            fx.binary.to_str().unwrap(),
        ],
        true,
    );
    assert!(
        out.status.success(),
        "stderr: {} stdout: {}",
        stderr(&out),
        stdout(&out)
    );
    assert!(
        stdout(&out).contains("\"dry_run\":false"),
        "{}",
        stdout(&out)
    );
    assert!(stdout(&out).contains("HELLO UNIVERSAL"), "{}", stdout(&out));
    assert!(fx.marker.exists(), "fake darling must have run");
    // Parent was created by the engine; the prefix inside it was
    // created by (fake) Darling — the script exits 10 if the
    // engine pre-creates it.
    let parent = fx.containers_dir();
    assert!(parent.is_dir());
    let prefixes: Vec<PathBuf> = std::fs::read_dir(&parent)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    assert_eq!(prefixes.len(), 1, "{prefixes:?}");
    assert!(
        prefixes[0]
            .file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with("echo-"),
        "{prefixes:?}"
    );
    assert!(prefixes[0].is_dir());
    std::fs::remove_dir_all(&fx.root).ok();
}

#[test]
fn dry_run_creates_nothing_and_spawns_nothing() {
    let fx = fixture("dryrun");
    for args in [
        vec!["plan", fx.binary.to_str().unwrap()],
        vec!["plan", "--dry-run", fx.binary.to_str().unwrap()],
    ] {
        let out = fx.run(&args, true);
        assert!(out.status.success(), "stderr: {}", stderr(&out));
        assert!(
            stdout(&out).contains("\"dry_run\":true"),
            "{}",
            stdout(&out)
        );
        assert!(!fx.marker.exists(), "dry run must not spawn darling");
        assert!(
            !fx.home.join(".universal").exists(),
            "dry run must not create the container parent"
        );
    }
    std::fs::remove_dir_all(&fx.root).ok();
}

#[test]
fn execute_with_blocked_parent_fails_without_spawning() {
    let fx = fixture("blocked");
    // A regular file where the parent chain needs a directory.
    let blocker = fx.root.join("containers");
    std::fs::write(&blocker, "not a directory").unwrap();
    let prefix = blocker.join("darling").join("echo-abc");
    let out = fx.run(
        &[
            "plan",
            "--execute",
            "--accept-guardian-ask",
            "--prefix",
            prefix.to_str().unwrap(),
            fx.binary.to_str().unwrap(),
        ],
        true,
    );
    assert!(!out.status.success(), "stdout: {}", stdout(&out));
    assert!(
        stderr(&out).contains("cannot create container parent directory"),
        "stderr: {}",
        stderr(&out)
    );
    assert!(
        stderr(&out).contains("nothing run"),
        "stderr: {}",
        stderr(&out)
    );
    assert!(!fx.marker.exists(), "must not spawn when parent fails");
    assert!(!prefix.exists());
    std::fs::remove_dir_all(&fx.root).ok();
}

#[test]
fn execute_without_darling_creates_nothing() {
    let fx = fixture("nodarling");
    let out = fx.run(
        &[
            "plan",
            "--execute",
            "--accept-guardian-ask",
            fx.binary.to_str().unwrap(),
        ],
        false,
    );
    assert!(!out.status.success(), "stdout: {}", stdout(&out));
    assert!(
        stderr(&out).contains("darling not found"),
        "stderr: {}",
        stderr(&out)
    );
    assert!(
        !fx.home.join(".universal").exists(),
        "no Darling, no side effects"
    );
    assert!(!Path::new(&fx.marker).exists());
    std::fs::remove_dir_all(&fx.root).ok();
}

#[test]
fn execute_without_accept_guardian_ask_refuses_and_creates_nothing() {
    // Guardian gate (mirrors engine-dos): --execute alone must not
    // silently approve the \u{00a7}5 `ask` capabilities, even with
    // Darling present. Nothing spawned, no parent created.
    let fx = fixture("guardianask");
    let out = fx.run(&["plan", "--execute", fx.binary.to_str().unwrap()], true);
    assert!(!out.status.success(), "stdout: {}", stdout(&out));
    let err = stderr(&out);
    assert!(
        err.contains("guardian ask capabilities unresolved"),
        "{err}"
    );
    for cap in [
        "fs-read-home",
        "fs-write-home",
        "network",
        "clipboard",
        "devices",
    ] {
        assert!(err.contains(cap), "missing {cap}: {err}");
    }
    assert!(err.contains("--accept-guardian-ask"), "{err}");
    assert!(!fx.marker.exists(), "refusal must not spawn darling");
    assert!(
        !fx.home.join(".universal").exists(),
        "refusal must create no container parent"
    );

    // The accept flag without --execute is a usage error, not a
    // remembered approval.
    let out = fx.run(
        &["plan", "--accept-guardian-ask", fx.binary.to_str().unwrap()],
        true,
    );
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("--accept-guardian-ask is only valid with plan --execute"),
        "{}",
        stderr(&out)
    );
    assert!(!fx.marker.exists());
    std::fs::remove_dir_all(&fx.root).ok();
}

#[test]
fn execute_with_overlong_prefix_refuses_before_spawning() {
    // darlingserver socket = $DPREFIX/.darlingserver.sock must fit
    // sun_path (107 bytes). the reference system 2026-12-30: a 119-byte
    // socket path half-created a prefix, then darlingserver died.
    let fx = fixture("longprefix");
    let prefix = fx
        .root
        .join("a".repeat(80))
        .join("containers")
        .join("echo-abc");
    assert!(engine_darling::prefix_socket_too_long(&prefix).is_some());
    assert!(engine_darling::prefix_socket_too_long(Path::new("/tmp/x")).is_none());
    // Default container shortens instead of busting the limit,
    // and stays put when the standard layout fits.
    let long_home = Path::new("/tmp/engine-darling-cli-nodarling-985528-4/home");
    let fitted =
        engine_darling::default_container_dir_fitting(long_home, "echo", "a256148a11550f80");
    assert!(engine_darling::prefix_socket_too_long(&fitted).is_none());
    assert!(fitted.starts_with(long_home.join(".u").join("d")));
    let normal = engine_darling::default_container_dir_fitting(
        Path::new("/home/user"),
        "echo",
        "a256148a11550f80",
    );
    assert_eq!(
        normal,
        engine_darling::default_container_dir(
            Path::new("/home/user"),
            "echo",
            "a256148a11550f80"
        )
    );
    let out = fx.run(
        &[
            "plan",
            "--execute",
            "--accept-guardian-ask",
            "--prefix",
            prefix.to_str().unwrap(),
            fx.binary.to_str().unwrap(),
        ],
        true,
    );
    assert!(!out.status.success(), "stdout: {}", stdout(&out));
    let err = stderr(&out);
    assert!(err.contains("darlingserver socket path"), "{err}");
    assert!(err.contains("107-byte limit"), "{err}");
    assert!(err.contains("shorter --prefix"), "{err}");
    assert!(err.contains("nothing run"), "{err}");
    assert!(!fx.marker.exists(), "must not spawn");
    assert!(
        !prefix.parent().unwrap().exists(),
        "refusal must create no parent"
    );
    std::fs::remove_dir_all(&fx.root).ok();
}

#[test]
fn guardian_ask_set_is_exactly_the_spec_ask_capabilities() {
    assert_eq!(
        engine_darling::guardian_ask_capabilities(),
        vec![
            "fs-read-home",
            "fs-write-home",
            "network",
            "clipboard",
            "devices"
        ]
    );
}
