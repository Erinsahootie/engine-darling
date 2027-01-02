//! engine-darling CLI.
//!
//!   engine-darling probe
//!   engine-darling inspect <mach-o-file>
//!   engine-darling plan [--prefix <abs-path>]
//!       [--dry-run|--execute --accept-guardian-ask] <mach-o-file> [-- args...]
//!
//! `plan` is a dry run by default: it prints the JSON launch plan,
//! runs nothing, and creates nothing. `--execute` refuses without
//! `--accept-guardian-ask`: the §5 defaults mark
//! fs-read-home/fs-write-home/network/clipboard/devices `ask`
//! (ask = prompt the user), and `--execute` alone must not
//! silently approve them — same gate as engine-dos. With it,
//! `--execute` first creates the
//! container's parent directory (Darling creates the prefix itself
//! but cannot do so when e.g. `~/.universal/containers/darling/`
//! is missing — on-box proof, 2026-12-28), then spawns the planned
//! argv with the allowlisted environment (failing gracefully, and
//! creating nothing, if Darling is absent).
//! Headless engine: probe/plan JSON is surfaced by the launcher
//! and GUI; this crate draws no UI.

use engine_darling::app_matrix::{draft_upstream_issue, find_candidate, matrix_json, parse_record};
use engine_darling::bundle::{plan_path, BundleKind, PlanStatus};
use engine_darling::bundled_pack::{verify_bundled_dir, Manifest};
use engine_darling::diag::{diags_to_json, parse_stderr};
use engine_darling::gui_detect::{assess_loads, DisplayEnv, LoadCommand};
use engine_darling::host_libs::{default_host_lib_dirs, inspect as inspect_host_libs};
use engine_darling::pkg_dmg::{extraction_plan, inspect_path};
use engine_darling::{
    default_container_dir_fitting, descriptor_prefix, guardian_ask_capabilities, linked_libraries,
    parse_prefix, prefix_socket_too_long, probe_darling, Descriptor, Fnv1a64, LaunchPlan, MachO,
    MAX_SOCKET_PATH_BYTES,
};
use std::io::{BufRead, BufReader, Read};
use std::path::PathBuf;
use std::process::ExitCode;

/// Header bytes read for parsing; fat tables live at the front.
const HEADER_READ: u64 = 1024 * 1024;

fn read_macho(path: &PathBuf) -> Result<MachO, String> {
    let mut f = std::fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let file_len = f.metadata().map_err(|e| e.to_string())?.len();
    let mut buf = Vec::new();
    f.by_ref()
        .take(HEADER_READ)
        .read_to_end(&mut buf)
        .map_err(|e| e.to_string())?;
    parse_prefix(&buf, file_len).map_err(|e| e.to_string())
}

/// Print usage to stderr and return the usage exit code.
fn usage() -> ExitCode {
    eprintln!(
        "usage:\n  engine-darling probe\n  engine-darling inspect <mach-o-file>\n  engine-darling gui-check <mach-o|.app|.pkg|.dmg>\n  engine-darling host-check [--bundled <dir>]\n  engine-darling diag < stderr.txt\n  engine-darling pkg-dmg <file.pkg|.mpkg|.dmg> [extract-dest]\n  engine-darling bundled-verify <dir> <manifest>\n  engine-darling matrix\n  engine-darling upstream-draft < record.txt\n  \
         engine-darling plan [--prefix <abs-path>] [--dry-run|--execute --accept-guardian-ask] <mach-o-file> [-- args...]\n\
         plan is a dry run by default; --execute is the explicit opt-in and\n\
         requires --accept-guardian-ask (allow-once for the guardian ask\n\
         capabilities: fs-read-home, fs-write-home, network, clipboard, devices).\
         Default container: $HOME/.universal/containers/darling/<app>-<hash>."
    );
    ExitCode::from(2)
}

/// Stream-hash the whole binary for per-app+hash container naming.
fn hash_file(path: &PathBuf) -> Result<String, String> {
    let mut f = std::fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut hasher = Fnv1a64::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finish_hex())
}

/// Read and parse the Mach-O descriptor for a path.
fn read_descriptor(path: &PathBuf) -> Result<Descriptor, String> {
    let mut f = std::fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let file_len = f.metadata().map_err(|e| e.to_string())?.len();
    let mut buf = Vec::new();
    f.by_ref()
        .take(HEADER_READ)
        .read_to_end(&mut buf)
        .map_err(|e| e.to_string())?;
    descriptor_prefix(&buf, file_len).map_err(|e| e.to_string())
}

/// CLI entry point: parse arguments, dispatch, set the exit code. Headless; output is consumed by the launcher and GUI.
fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    match argv.first().map(String::as_str) {
        Some("probe") => {
            println!("{}", probe_darling(None).to_json());
            ExitCode::SUCCESS
        }
        // Inspect reports the spec descriptor even when not routable
        // (vm-later/wrong-arch, deny/unknown-format); only a truncated
        // Mach-O header is an error. Exit 0 = routable to darling.
        Some("inspect") => match argv.get(1) {
            Some(path) => match read_descriptor(&PathBuf::from(path)) {
                Ok(d) => {
                    println!("{}", d.to_json());
                    if d.routable() {
                        ExitCode::SUCCESS
                    } else {
                        ExitCode::FAILURE
                    }
                }
                Err(e) => {
                    eprintln!("inspect: {e}");
                    ExitCode::FAILURE
                }
            },
            None => usage(),
        },
        Some("plan") => plan(&argv[1..]),
        Some("gui-check") => match argv.get(1) {
            Some(path) => gui_check(&PathBuf::from(path)),
            None => usage(),
        },
        Some("host-check") => host_check(&argv[1..]),
        Some("diag") => diag_cmd(),
        Some("pkg-dmg") => match argv.get(1) {
            Some(path) => pkg_dmg_cmd(&PathBuf::from(path), argv.get(2).map(PathBuf::from)),
            None => usage(),
        },
        Some("bundled-verify") => match (argv.get(1), argv.get(2)) {
            (Some(d), Some(m)) => bundled_verify(&PathBuf::from(d), &PathBuf::from(m)),
            _ => usage(),
        },
        Some("matrix") => {
            println!("{}", matrix_json());
            ExitCode::SUCCESS
        }
        Some("upstream-draft") => upstream_draft(),
        _ => usage(),
    }
}

/// Run `gui-check`: report GUI-compatibility detection for the UI.
fn gui_check(path: &std::path::Path) -> ExitCode {
    let bp = plan_path(path);
    let exe = bp.executable.clone().unwrap_or_else(|| path.to_path_buf());
    let mut libs: Vec<String> = Vec::new();
    let mut loads: Vec<LoadCommand> = Vec::new();
    if bp.kind == BundleKind::App || bp.kind == BundleKind::MachO {
        if let Ok(bytes) = std::fs::read(&exe) {
            // Load commands live in first MiB for real binaries; cap read.
            for l in linked_libraries(&bytes[..bytes.len().min(4 * 1024 * 1024)]) {
                loads.push(if l.weak {
                    LoadCommand::weak(l.path.clone())
                } else {
                    LoadCommand::new(l.path.clone())
                });
                libs.push(l.path);
            }
        }
    }
    let gui = assess_loads(&loads, &DisplayEnv::from_env());
    let bundled = std::env::var_os("UNIVERSAL_DARLING_BUNDLED_LIBS").map(PathBuf::from);
    let host = inspect_host_libs(
        &default_host_lib_dirs(),
        bundled.as_deref(),
        &[],
        std::env::var("LD_LIBRARY_PATH").ok().as_deref(),
    );
    let libs_json: Vec<String> = libs.iter().map(|l| engine_darling::json_str(l)).collect();
    let weak_json: Vec<String> = loads
        .iter()
        .filter(|l| l.weak)
        .map(|l| engine_darling::json_str(&l.path))
        .collect();
    println!(
        "{{\"bundle\":{},\"linked_libraries\":[{}],\"weak_linked_libraries\":[{}],\"gui\":{},\"host_libs\":{},\"probe\":{}}}",
        bp.to_json(),
        libs_json.join(","),
        weak_json.join(","),
        gui.to_json(),
        host.to_json(),
        probe_darling(None).to_json()
    );
    if bp.status == PlanStatus::Ready || bp.kind == BundleKind::MachO {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

/// Run `host-check`: report host-library detection for the UI.
fn host_check(args: &[String]) -> ExitCode {
    let mut bundled: Option<PathBuf> =
        std::env::var_os("UNIVERSAL_DARLING_BUNDLED_LIBS").map(PathBuf::from);
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--bundled" => {
                i += 1;
                match args.get(i) {
                    Some(d) => bundled = Some(PathBuf::from(d)),
                    None => return usage(),
                }
            }
            _ => return usage(),
        }
        i += 1;
    }
    let host = inspect_host_libs(
        &default_host_lib_dirs(),
        bundled.as_deref(),
        &[],
        std::env::var("LD_LIBRARY_PATH").ok().as_deref(),
    );
    println!("{}", host.to_json());
    if host.has_high_risk() {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

/// Run `diag`: print diagnostics for support reports.
fn diag_cmd() -> ExitCode {
    let mut text = String::new();
    let _ = std::io::stdin()
        .take(4 * 1024 * 1024)
        .read_to_string(&mut text);
    println!("{}", diags_to_json(&parse_stderr(&text)));
    ExitCode::SUCCESS
}

/// Run `plan`: build (and only on explicit flags, execute) the launch plan.
fn plan(args: &[String]) -> ExitCode {
    let mut prefix: Option<PathBuf> = None;
    let mut execute = false;
    let mut accept_guardian_ask = false;
    let mut binary: Option<PathBuf> = None;
    let mut guest_args: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--prefix" => {
                i += 1;
                match args.get(i) {
                    Some(p) => prefix = Some(PathBuf::from(p)),
                    None => return usage(),
                }
            }
            "--execute" => execute = true,
            "--accept-guardian-ask" => accept_guardian_ask = true,
            // Dry-run is already the default; accept it explicitly,
            // but never let it silently cancel an --execute.
            "--dry-run" if !execute => {}
            "--dry-run" => return usage(),
            "--" => {
                guest_args.extend_from_slice(&args[i + 1..]);
                break;
            }
            other if binary.is_none() => binary = Some(PathBuf::from(other)),
            _ => return usage(),
        }
        i += 1;
    }
    if accept_guardian_ask && !execute {
        eprintln!("plan: --accept-guardian-ask is only valid with plan --execute");
        return usage();
    }
    let binary = match binary {
        Some(b) => b,
        None => return usage(),
    };
    // .app resolves to Contents/MacOS executable; .pkg/.mpkg/.dmg
    // are honest refusals with bundle JSON, never silent launches.
    let bp = plan_path(&binary);
    let binary = match bp.kind {
        BundleKind::App => match bp.executable.clone() {
            Some(exe) => exe,
            None => {
                eprintln!("plan: {}", bp.to_json());
                return ExitCode::FAILURE;
            }
        },
        BundleKind::Pkg | BundleKind::Mpkg | BundleKind::Dmg => {
            eprintln!("plan: {}", bp.to_json());
            return ExitCode::FAILURE;
        }
        _ => binary,
    };
    // Guest mapping needs an absolute host path.
    let binary = match std::fs::canonicalize(&binary) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("plan: {}: {e}", binary.display());
            return ExitCode::FAILURE;
        }
    };
    let macho = match read_macho(&binary) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("plan: {e}");
            return ExitCode::FAILURE;
        }
    };
    let prefix = match prefix {
        Some(p) => p,
        None => {
            // Per-app+hash container (not the old shared ~/.darling).
            let home = std::env::var_os("HOME")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("/"));
            let app = binary
                .file_stem()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| "app".to_string());
            match hash_file(&binary) {
                Ok(hash) => default_container_dir_fitting(&home, &app, &hash),
                Err(e) => {
                    eprintln!("plan: {e}");
                    return ExitCode::FAILURE;
                }
            }
        }
    };
    let mut plan = match LaunchPlan::build(
        binary,
        macho,
        &guest_args,
        prefix,
        std::env::vars(),
        probe_darling(None),
    ) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("plan: {e}");
            return ExitCode::FAILURE;
        }
    };
    plan.dry_run = !execute;
    println!("{}", plan.to_json());
    if !execute {
        return ExitCode::SUCCESS;
    }
    // Guardian gate before any side effect (mirrors engine-dos):
    // unresolved `ask` capabilities are never silently approved.
    let ask = guardian_ask_capabilities();
    if !ask.is_empty() && !accept_guardian_ask {
        eprintln!(
            "plan: guardian ask capabilities unresolved: {} (spec \u{00a7}5: ask = \
             prompt the user; display/audio are allowed, \
             fs-read-system/spawn-process denied). Refusing to silently \
             approve: re-run with --execute --accept-guardian-ask to allow \
             once for this launch (not remembered); nothing run",
            ask.join(", ")
        );
        return ExitCode::FAILURE;
    }
    eprintln!("plan: guardian ask accepted once: {}", ask.join(", "));
    if !plan.runnable() {
        eprintln!("plan: --execute requested but darling not found on PATH; nothing run");
        return ExitCode::FAILURE;
    }
    // darlingserver's socket lives in the prefix and sun_path caps
    // it at 107 bytes; refuse before creating/spawning anything
    // rather than half-creating a prefix Darling then abandons.
    if let Some((socket, len)) = prefix_socket_too_long(&plan.prefix) {
        eprintln!(
            "plan: darlingserver socket path is {len} bytes, over the \
             {MAX_SOCKET_PATH_BYTES}-byte limit: {}; use a shorter \
             --prefix; nothing run",
            socket.display()
        );
        return ExitCode::FAILURE;
    }
    // Darling creates/initialises the prefix (DPREFIX == cwd) itself
    // but fails when its parent directory is missing, so ensure the
    // parent — only the parent — before spawning. No chdir into
    // plan.cwd: it does not exist until Darling creates it.
    if let Err(e) = plan.ensure_container_parent() {
        eprintln!("plan: {e}; nothing run");
        return ExitCode::FAILURE;
    }
    let mut child = match std::process::Command::new(&plan.argv[0])
        .args(&plan.argv[1..])
        .env_clear()
        .envs(plan.env.iter().cloned())
        .stderr(std::process::Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => {
            eprintln!("plan: spawn {}: {e}", plan.argv[0]);
            return ExitCode::FAILURE;
        }
    };
    // Tee stderr live (GUI apps are long-lived) while keeping a
    // capped tail for missing-symbol diagnosis on failure.
    let stderr_thread = child.stderr.take().map(|err| {
        std::thread::spawn(move || {
            let mut kept = String::new();
            for line in BufReader::new(err).lines() {
                let Ok(line) = line else { break };
                eprintln!("{line}");
                if kept.len() < 512 * 1024 {
                    kept.push_str(&line);
                    kept.push('\n');
                }
            }
            kept
        })
    });
    let status = child.wait();
    let kept = stderr_thread
        .and_then(|t| t.join().ok())
        .unwrap_or_default();
    match status {
        Ok(s) => {
            if !s.success() {
                let diags = parse_stderr(&kept);
                if !diags.is_empty() {
                    eprintln!("plan: darling-diag {}", diags_to_json(&diags));
                }
            }
            ExitCode::from(s.code().unwrap_or(1) as u8)
        }
        Err(e) => {
            eprintln!("plan: wait {}: {e}", plan.argv[0]);
            ExitCode::FAILURE
        }
    }
}

/// Run the `.dmg` package command.
fn pkg_dmg_cmd(path: &std::path::Path, dest: Option<PathBuf>) -> ExitCode {
    match inspect_path(path) {
        Ok(i) => {
            let dest = dest.unwrap_or_else(|| PathBuf::from("/tmp/universal-darling-extract"));
            println!(
                "{{\"inspection\":{},\"extraction_plan\":{}}}",
                i.to_json(),
                extraction_plan(&i, path, &dest).to_json()
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("pkg-dmg: {e}");
            ExitCode::FAILURE
        }
    }
}
/// Run bundled-library verification against its manifest.
fn bundled_verify(dir: &std::path::Path, manifest_path: &std::path::Path) -> ExitCode {
    let text = match std::fs::read_to_string(manifest_path) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("bundled-verify: {e}");
            return ExitCode::FAILURE;
        }
    };
    let manifest = match Manifest::parse(&text) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("bundled-verify: {e}");
            return ExitCode::FAILURE;
        }
    };
    match verify_bundled_dir(dir, &manifest) {
        Ok(r) => {
            println!("{}", r.to_json());
            if r.ok() {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Err(e) => {
            eprintln!("bundled-verify: {e}");
            ExitCode::FAILURE
        }
    }
}
/// Print the upstream patch-submission draft.
fn upstream_draft() -> ExitCode {
    let mut text = String::new();
    let _ = std::io::stdin().take(1024 * 1024).read_to_string(&mut text);
    match parse_record(&text) {
        Ok(r) => {
            print!("{}", draft_upstream_issue(&r, find_candidate(&r.app)));
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("upstream-draft: {e}");
            ExitCode::FAILURE
        }
    }
}
