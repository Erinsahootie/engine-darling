use engine_darling::*;
use std::ffi::OsString;
use std::path::PathBuf;

/// Thin64 LE header (32 bytes) + padding to `total`.
fn thin64(cputype: u32, total: usize) -> Vec<u8> {
    let mut b = vec![0u8; total.max(32)];
    b[0..4].copy_from_slice(&0xfeed_facfu32.to_le_bytes()); // CF FA ED FE
    b[4..8].copy_from_slice(&cputype.to_le_bytes());
    b[8..12].copy_from_slice(&3u32.to_le_bytes()); // cpusubtype ALL
    b
}

/// Fat (BE header) with slices laid out after the table; each slice body
/// is a thin64 header of that arch.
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
        b[off..off + 32].copy_from_slice(&thin64(cpu, 32));
    }
    b
}

#[test]
fn thin64_x86_64_parses() {
    let m = parse(&thin64(CPU_TYPE_X86_64, 128)).unwrap();
    assert_eq!(m.kind, Kind::Thin64);
    assert_eq!(m.selected_slice().arch(), "x86_64");
    assert_eq!(m.selected_slice().size, 128);
}

#[test]
fn thin64_arm64_only_rejected() {
    let err = parse(&thin64(CPU_TYPE_ARM64, 128)).unwrap_err();
    assert_eq!(
        err,
        Error::NoRoutableSlice {
            found: vec!["aarch64"]
        }
    );
}

#[test]
fn fat_selects_x86_64_slice() {
    let m = parse(&fat(&[CPU_TYPE_ARM64, CPU_TYPE_X86_64])).unwrap();
    assert_eq!(m.kind, Kind::Fat);
    assert_eq!(m.slices.len(), 2);
    assert_eq!(m.selected, 1);
    assert_eq!(m.selected_slice().offset, (8 + 40 + 64) as u64);
}

#[test]
fn fat_arm64_only_rejected() {
    let err = parse(&fat(&[CPU_TYPE_ARM64])).unwrap_err();
    assert!(matches!(err, Error::NoRoutableSlice { .. }));
    assert!(err.to_string().contains("aarch64"));
    assert!(err.to_string().contains("vm-later"));
}

#[test]
fn fat64_parses() {
    // BE fat64: 32-byte entries, u64 offset/size.
    let mut b = vec![0u8; 8 + 32];
    b[0..4].copy_from_slice(&[0xca, 0xfe, 0xba, 0xbf]);
    b[4..8].copy_from_slice(&1u32.to_be_bytes());
    let e = 8;
    b[e..e + 4].copy_from_slice(&CPU_TYPE_X86_64.to_be_bytes());
    b[e + 8..e + 16].copy_from_slice(&40u64.to_be_bytes());
    b[e + 16..e + 24].copy_from_slice(&64u64.to_be_bytes());
    b.resize(40 + 64, 0);
    let m = parse(&b).unwrap();
    assert_eq!(m.kind, Kind::Fat64);
    assert_eq!(m.selected_slice().offset, 40);
}

#[test]
fn bad_magic_and_truncation() {
    assert!(matches!(parse(b"\x7fELF...."), Err(Error::BadMagic { .. })));
    assert!(matches!(parse(b"ab"), Err(Error::TooShort { .. })));
    assert!(matches!(
        parse(&thin64(CPU_TYPE_X86_64, 32)[..16]),
        Err(Error::Truncated { .. })
    ));
    // Fat table claiming slices the data doesn't hold.
    let mut b = fat(&[CPU_TYPE_X86_64]);
    b.truncate(12);
    assert!(matches!(parse(&b), Err(Error::Truncated { .. })));
}

#[test]
fn slice_out_of_bounds_rejected() {
    let mut b = fat(&[CPU_TYPE_X86_64]);
    let len = b.len();
    b.truncate(len - 10); // slice size now runs past EOF
    assert!(matches!(parse(&b), Err(Error::SliceOutOfBounds { .. })));
}

#[test]
fn probe_absent_is_graceful() {
    let p = probe_darling_in(Some(&OsString::from("/nonexistent-dir-xyz")), &[]);
    assert!(!p.found());
    assert!(!p.shell_available());
    assert!(p.to_json().contains("\"darling\":null"));
}

#[test]
#[cfg(unix)]
fn probe_finds_fake_darling() {
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join(format!("engine-darling-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let fake = dir.join("darling");
    std::fs::write(&fake, "#!/bin/sh\nexit 0\n").unwrap();
    std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
    let p = probe_darling_in(Some(&dir.clone().into_os_string()), &[]);
    assert_eq!(p.darling, Some(fake));
    assert!(p.shell_available());
    std::fs::remove_dir_all(&dir).ok();
}

#[cfg(unix)]
fn fake_exe(dir: &std::path::Path, name: &str) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    std::fs::create_dir_all(dir).unwrap();
    let fake = dir.join(name);
    std::fs::write(&fake, "#!/bin/sh\nexit 0\n").unwrap();
    std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
    fake
}

/// Regression (Joel's box, 2026-12-29): Darling installed at
/// /opt/darling/bin/darling, PATH-only probe returned nulls.
/// The fallback dirs must find launcher + shell with an empty PATH.
#[test]
#[cfg(unix)]
fn probe_finds_darling_in_known_location_layout() {
    let root = std::env::temp_dir().join(format!("engine-darling-opt-{}", std::process::id()));
    let bin = root.join("opt/darling/bin");
    let fake = fake_exe(&bin, "darling");
    let fake_shell = fake_exe(&bin, "darling-shell");
    let p = probe_darling_in(Some(&OsString::from("/nonexistent-dir-xyz")), &[bin]);
    assert_eq!(p.darling, Some(fake));
    assert_eq!(p.darling_shell_binary, Some(fake_shell));
    assert!(p.found());
    assert!(p.shell_available());
    std::fs::remove_dir_all(&root).ok();
}

#[test]
#[cfg(unix)]
fn probe_path_wins_over_fallback_and_nonexec_ignored() {
    use std::os::unix::fs::PermissionsExt;
    let root = std::env::temp_dir().join(format!("engine-darling-prec-{}", std::process::id()));
    let path_dir = root.join("pathbin");
    let fallback_dir = root.join("opt/darling/bin");
    let on_path = fake_exe(&path_dir, "darling");
    fake_exe(&fallback_dir, "darling");
    // Non-executable darling-shell in fallback must not count.
    let shell = fallback_dir.join("darling-shell");
    std::fs::write(&shell, "not a program\n").unwrap();
    std::fs::set_permissions(&shell, std::fs::Permissions::from_mode(0o644)).unwrap();
    let p = probe_darling_in(
        Some(&path_dir.clone().into_os_string()),
        &[fallback_dir],
    );
    assert_eq!(p.darling, Some(on_path));
    assert_eq!(p.darling_shell_binary, None);
    assert!(p.shell_available()); // via launcher subcommand
    std::fs::remove_dir_all(&root).ok();
}

#[test]
fn known_dirs_include_opt_darling() {
    let dirs = known_darling_dirs();
    assert!(dirs.contains(&PathBuf::from("/opt/darling/bin")));
    assert!(dirs.contains(&PathBuf::from("/usr/local/bin")));
    assert!(dirs.contains(&PathBuf::from("/usr/bin")));
}

fn sample_plan() -> LaunchPlan {
    let macho = parse(&fat(&[CPU_TYPE_ARM64, CPU_TYPE_X86_64])).unwrap();
    LaunchPlan::build(
        PathBuf::from("/home/u/My App.app/Contents/MacOS/app"),
        macho,
        &["--flag".to_string(), "a b".to_string()],
        PathBuf::from("/home/u/.darling"),
        [
            ("HOME".to_string(), "/home/u".to_string()),
            ("LANG".to_string(), "en_US.UTF-8".to_string()),
            ("LC_ALL".to_string(), "C".to_string()),
            ("SECRET_TOKEN".to_string(), "nope".to_string()),
            ("DPREFIX".to_string(), "/evil/relative".to_string()),
        ],
        probe_darling_in(Some(&OsString::from("/nonexistent-dir-xyz")), &[]),
    )
    .unwrap()
}

#[test]
fn plan_is_dry_run_with_shell_argv_and_guest_path() {
    let plan = sample_plan();
    assert!(plan.dry_run);
    assert!(!plan.runnable()); // darling absent in this probe
    assert_eq!(
        plan.argv,
        vec![
            "darling",
            "shell",
            "/Volumes/SystemRoot/home/u/My App.app/Contents/MacOS/app",
            "--flag",
            "a b"
        ]
    );
    assert_eq!(plan.guest_path, plan.argv[2]);
}

#[test]
fn plan_env_allowlist_and_dprefix() {
    let plan = sample_plan();
    let names: Vec<&str> = plan.env.iter().map(|(k, _)| k.as_str()).collect();
    assert!(names.contains(&"HOME") && names.contains(&"LANG") && names.contains(&"LC_ALL"));
    // HOME is mapped into the container, not inherited (/home/u).
    assert_eq!(
        plan.env
            .iter()
            .find(|(k, _)| k == "HOME")
            .map(|(_, v)| v.as_str()),
        Some("/home/u/.darling")
    );
    assert!(!names.contains(&"SECRET_TOKEN"));
    // Inherited DPREFIX dropped; plan's absolute prefix set exactly once.
    let dp: Vec<&str> = plan
        .env
        .iter()
        .filter(|(k, _)| k == "DPREFIX")
        .map(|(_, v)| v.as_str())
        .collect();
    assert_eq!(dp, vec!["/home/u/.darling"]);
}

#[test]
fn plan_rejects_relative_prefix_and_binary() {
    let macho = parse(&thin64(CPU_TYPE_X86_64, 64)).unwrap();
    let err = LaunchPlan::build(
        PathBuf::from("/bin/app"),
        macho.clone(),
        &[],
        PathBuf::from("relative/prefix"),
        [],
        probe_darling_in(Some(&OsString::from("/nonexistent")), &[]),
    )
    .unwrap_err();
    assert!(matches!(err, Error::RelativePrefix { .. }));

    let err = LaunchPlan::build(
        PathBuf::from("bin/app"),
        macho,
        &[],
        PathBuf::from("/home/u/.darling"),
        [],
        probe_darling_in(Some(&OsString::from("/nonexistent")), &[]),
    )
    .unwrap_err();
    assert!(matches!(err, Error::RelativeBinaryPath { .. }));
}

#[test]
fn json_escaping_and_shape() {
    assert_eq!(json_str("a\"b\\c\nd"), "\"a\\\"b\\\\c\\nd\"");
    let j = sample_plan().to_json();
    assert!(j.contains("\"dry_run\":true"));
    assert!(j.contains("\"selected_arch\":\"x86_64\""));
    assert!(j.contains("\"argv\":[\"darling\",\"shell\""));
    assert!(!j.contains("SECRET_TOKEN"));
}

fn thin32(cputype: u32, total: usize) -> Vec<u8> {
    let mut b = vec![0u8; total.max(28)];
    b[0..4].copy_from_slice(&0xfeed_faceu32.to_le_bytes()); // CE FA ED FE
    b[4..8].copy_from_slice(&cputype.to_le_bytes());
    b[8..12].copy_from_slice(&3u32.to_le_bytes());
    b
}

#[test]
fn thin32_i386_accepted_darling() {
    // AI-SPEC §4 rule 3 (router/guardian agree): macho+i386 ->
    // darling/macos-macho, foreign §5 defaults, plan builds.
    let m = parse(&thin32(CPU_TYPE_X86, 128)).unwrap();
    assert_eq!(m.kind, Kind::Thin32);
    assert_eq!(m.selected, 0);
    assert_eq!(m.selected_slice().arch(), "i386");
    assert!(m.selected_slice().is_routable());
    let d = descriptor(&thin32(CPU_TYPE_X86, 128)).unwrap();
    assert_eq!(
        (d.format, d.arch, d.bits, d.route, d.reason),
        ("macho", "i386", 32, "darling", "macos-macho")
    );
    assert_eq!(d.guardian_format(), "mach-o");
    assert_eq!(d.guardian_arch(), "i386");
    assert!(d.routable() && d.selected == Some(0));
    let plan = LaunchPlan::build(
        PathBuf::from("/home/u/oldapp"),
        m,
        &[],
        PathBuf::from("/home/u/.universal/containers/darling/oldapp-0123456789abcdef"),
        [],
        probe_darling_in(Some(&OsString::from("/nonexistent-dir-xyz")), &[]),
    )
    .unwrap();
    let j = plan.to_json();
    for needle in [
        "\"route\":\"darling\"",
        "\"engine\":\"darling\"",
        "\"arch\":\"i386\"",
        "\"guardian_arch\":\"i386\"",
        "\"bits\":32",
        "\"reason\":\"macos-macho\"",
        // §5 foreign defaults, same as x86_64 darling.
        "\"guardian\":{\"display\":\"allow\",\"audio\":\"allow\"",
        "\"fs-read-home\":\"ask\"",
        "\"fs-write-home\":\"ask\"",
        "\"network\":\"ask\"",
        "\"clipboard\":\"ask\"",
        "\"devices\":\"ask\"",
        "\"fs-read-system\":\"deny\"",
        "\"spawn-process\":\"deny\"",
    ] {
        assert!(j.contains(needle), "missing {needle} in {j}");
    }
    assert!(!j.contains("qemu") && !j.contains("wasm"), "{j}");
}

#[test]
fn fat_i386_slice_selected_x86_64_preferred() {
    // i386+arm64 fat, no x86_64: the i386 slice is selected.
    let m = parse(&fat(&[CPU_TYPE_ARM64, CPU_TYPE_X86])).unwrap();
    assert_eq!(m.selected, 1);
    assert_eq!(m.selected_slice().arch(), "i386");
    let d = descriptor(&fat(&[CPU_TYPE_ARM64, CPU_TYPE_X86])).unwrap();
    assert_eq!(
        (d.arch, d.bits, d.route, d.reason),
        ("i386", 32, "darling", "macos-macho")
    );
    assert!(d.routable() && d.selected == Some(1));
    assert_eq!(d.guardian_arch(), "i386");
    // i386-only fat likewise.
    let m = parse(&fat(&[CPU_TYPE_X86])).unwrap();
    assert_eq!(m.selected_slice().arch(), "i386");
    // x86_64 alongside i386/arm64: the x86_64 slice is preferred.
    let m = parse(&fat(&[CPU_TYPE_X86, CPU_TYPE_X86_64])).unwrap();
    assert_eq!(m.selected, 1);
    assert_eq!(m.selected_slice().arch(), "x86_64");
    let m = parse(&fat(&[CPU_TYPE_ARM64, CPU_TYPE_X86, CPU_TYPE_X86_64])).unwrap();
    assert_eq!(m.selected, 2);
    assert_eq!(m.selected_slice().arch(), "x86_64");
    let d = descriptor(&fat(&[CPU_TYPE_X86, CPU_TYPE_X86_64])).unwrap();
    assert_eq!((d.arch, d.bits, d.selected), ("x86_64", 64, Some(1)));
}

#[test]
fn descriptor_wrong_arch_and_unknown_are_routes_not_errors() {
    let d = descriptor(&thin64(CPU_TYPE_ARM64, 128)).unwrap();
    assert_eq!(
        (d.format, d.arch, d.bits, d.route, d.reason),
        ("macho", "aarch64", 64, "vm-later", "wrong-arch")
    );
    assert_eq!(d.guardian_arch(), "arm64"); // guardian spelling
    assert!(!d.routable() && d.selected.is_none());
    let d = descriptor(b"\x7fELF....").unwrap();
    assert_eq!(
        (d.format, d.arch, d.bits, d.route, d.reason),
        ("unknown", "none", 0, "deny", "unknown-format")
    );
    let d = descriptor(&fat(&[CPU_TYPE_POWERPC])).unwrap();
    assert_eq!(
        (d.arch, d.route, d.reason),
        ("other", "vm-later", "wrong-arch")
    );
    assert!(!d.routable() && d.selected.is_none());
    assert!(parse(&fat(&[CPU_TYPE_POWERPC])).is_err());
    let d = descriptor(&fat(&[CPU_TYPE_POWERPC64])).unwrap();
    assert_eq!(
        (d.arch, d.bits, d.route, d.reason),
        ("other", 64, "vm-later", "wrong-arch")
    );
    assert!(!d.routable() && d.selected.is_none());
}

#[test]
fn plan_carries_spec_section6_fields() {
    let plan = sample_plan();
    assert_eq!(plan.cwd, plan.prefix);
    assert_eq!((plan.timeout_secs, plan.memory_mb), (0, 0));
    let j = plan.to_json();
    for needle in [
        "\"route\":\"darling\"",
        "\"engine\":\"darling\"",
        "\"format\":\"macho\"",
        "\"guardian_format\":\"mach-o\"",
        "\"arch\":\"x86_64\"",
        "\"bits\":64",
        "\"reason\":\"macos-macho\"",
        "\"cwd\":\"/home/u/.darling\"",
        "\"container_dir\":\"/home/u/.darling\"",
        "\"guardian\":{\"display\":\"allow\"",
        "\"fs-read-system\":\"deny\"",
        "\"spawn-process\":\"deny\"",
        "\"network\":\"ask\"",
        "\"limits\":{\"timeout_secs\":0,\"memory_mb\":0}",
    ] {
        assert!(j.contains(needle), "missing {needle} in {j}");
    }
    // No qemu/wasm anywhere in a current plan (spec §§4-6).
    assert!(!j.contains("qemu") && !j.contains("wasm"));
}

#[test]
fn container_name_is_per_app_plus_hash() {
    let home = PathBuf::from("/home/u");
    let a = default_container_dir(&home, "My App", "0123456789abcdef");
    assert_eq!(
        a,
        PathBuf::from("/home/u/.universal/containers/darling/My-App-0123456789abcdef")
    );
    // Same app+hash shares; different hash or app differs.
    assert_eq!(
        a,
        default_container_dir(&home, "My App", "0123456789abcdef")
    );
    assert_ne!(
        a,
        default_container_dir(&home, "My App", "fedcba9876543210")
    );
    assert_ne!(a, default_container_dir(&home, "Other", "0123456789abcdef"));
    let mut h = Fnv1a64::new();
    h.update(b"a");
    h.update(b"bc");
    assert_eq!(fnv1a64_hex(b"abc"), h.finish_hex());
    assert_eq!(fnv1a64_hex(b"abc").len(), 16);
}

#[test]
fn plan_env_drops_host_identity_vars() {
    let macho = parse(&thin64(CPU_TYPE_X86_64, 64)).unwrap();
    let plan = LaunchPlan::build(
        PathBuf::from("/home/u/app"),
        macho,
        &[],
        PathBuf::from("/home/u/.universal/containers/darling/app-0123456789abcdef"),
        [
            ("USER".into(), "u".into()),
            ("XDG_RUNTIME_DIR".into(), "/run/user/1000".into()),
            ("XAUTHORITY".into(), "/run/user/1000/xauth".into()),
            ("DISPLAY".into(), ":1".into()),
            ("TZ".into(), "UTC".into()),
            ("PATH".into(), "/usr/bin".into()),
            ("PATH".into(), "/bin".into()),
        ],
        probe_darling_in(Some(&OsString::from("/nonexistent")), &[]),
    )
    .unwrap();
    let names: Vec<&str> = plan.env.iter().map(|(k, _)| k.as_str()).collect();
    assert!(!names.contains(&"USER") && !names.contains(&"TZ"));
    // Display/session vars pass: HOME remap breaks ~/.Xauthority and
    // the Wayland socket lives under XDG_RUNTIME_DIR (2026-12-29).
    for k in ["DISPLAY", "XAUTHORITY", "XDG_RUNTIME_DIR"] {
        assert!(names.contains(&k), "{k} must pass through");
    }
    // Duplicate keys: exactly one PATH, last wins, deterministic.
    assert_eq!(plan.env.iter().filter(|(k, _)| k == "PATH").count(), 1);
    assert_eq!(
        plan.env.iter().find(|(k, _)| k == "PATH").unwrap().1,
        "/bin"
    );
}
