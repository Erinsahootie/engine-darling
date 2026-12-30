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

use engine_darling::{
    default_container_dir, descriptor_prefix, guardian_ask_capabilities, parse_prefix,
    probe_darling, Descriptor, Fnv1a64, LaunchPlan, MachO,
};
use std::io::Read;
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

fn usage() -> ExitCode {
    eprintln!(
        "usage:\n  engine-darling probe\n  engine-darling inspect <mach-o-file>\n  \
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
        _ => usage(),
    }
}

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
                Ok(hash) => default_container_dir(&home, &app, &hash),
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
    // Darling creates/initialises the prefix (DPREFIX == cwd) itself
    // but fails when its parent directory is missing, so ensure the
    // parent — only the parent — before spawning. No chdir into
    // plan.cwd: it does not exist until Darling creates it.
    if let Err(e) = plan.ensure_container_parent() {
        eprintln!("plan: {e}; nothing run");
        return ExitCode::FAILURE;
    }
    let status = std::process::Command::new(&plan.argv[0])
        .args(&plan.argv[1..])
        .env_clear()
        .envs(plan.env.iter().cloned())
        .status();
    match status {
        Ok(s) => ExitCode::from(s.code().unwrap_or(1) as u8),
        Err(e) => {
            eprintln!("plan: spawn {}: {e}", plan.argv[0]);
            ExitCode::FAILURE
        }
    }
}
