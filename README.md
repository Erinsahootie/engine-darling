# engine-darling

Universal-engine lane for **amd64 Debian Trixie**: run macOS Mach-O
binaries via [Darling](https://docs.darlinghq.org/) (the Darwin/macOS
compatibility layer for Linux). This crate is the thin, honest front
end — Darling does the actual emulation; we decide whether a binary is
even a candidate and build the launch plan.

Std-only Rust, no dependencies. GPL-3.0-or-later (see `LICENSE`).

## What it does (v0.1.0, smallest real round)

- **Mach-O parse + spec descriptor**: thin32/thin64 (LE/BE) and
  fat/fat64 universal binaries. AI-SPEC §4 rule 3 (matching
  router/guardian): `macho` + `x86_64`/`i386` routes
  `darling`/`macos-macho` — thin32 i386 accepts, and a fat binary
  selects its x86_64 slice if present, else its i386 slice; a
  non-x86-only binary (e.g. aarch64/arm64, ppc) reports
  `vm-later`/`wrong-arch` and unrecognized bytes
  `deny`/`unknown-format` — routes, not parse errors, and never a
  plan. `qemu`/`wasm` are later engines, never approvable or named
  in a plan here.
  `inspect` prints that descriptor (`format`/`arch`/`bits`/`route`/
  `reason`, plus `guardian_format:"mach-o"`/`guardian_arch` for the
  guardian crate's older spelling) and exits 0 only when routable.
  Slice bounds are validated against the file length; parsing works
  from a 1 MiB header prefix, so huge binaries aren't read whole.
- **Darling probe**: looks for `darling` (and a stray `darling-shell`)
  on `PATH` first, then in known install locations
  (`/opt/darling/bin`, `/usr/local/bin`, `/usr/bin`, `/bin`,
  `/opt/local/bin`, `$HOME/.local/bin`). Darling's packages install
  under `/opt/darling/bin`, which is not reliably on the probe
  process's `PATH` (the reference system, 2026-12-29: `command -v darling`
  found `/opt/darling/bin/darling` while a PATH-only probe returned
  nulls). Absence is graceful — plans still build, marked
  `"runnable":false`. (`darling shell` is a subcommand of the launcher.)
  `UNIVERSAL_DARLING_DIRS` (colon list, empty = PATH only) replaces
  the known-location fallback. `--execute` also refuses up front
  when `$DPREFIX/.darlingserver.sock` would exceed the 107-byte
  `sun_path` limit — use a shorter `--prefix` (the reference system,
  2026-12-30: 119-byte socket path, darlingserver died mid-setup).
  The default container auto-shortens to `$HOME/.u/d/<app>-<hash>`
  when the standard layout would bust the limit.
- **Launch plan** (AI-SPEC §6): `route`/`engine` `darling`,
  argv `<darling> shell /Volumes/SystemRoot<host-path> [args...]`
  (host root is mounted at `/Volumes/SystemRoot` inside the prefix,
  per Darling docs), `cwd` and `container_dir` = the absolute
  `DPREFIX`, `guardian` = spec §5 foreign defaults
  (display/audio allow; fs-read-home/fs-write-home/network/
  clipboard/devices ask; fs-read-system/spawn-process deny),
  `limits` 0/0. Default container is per-app+hash,
  `$HOME/.universal/containers/darling/<app>-<hash>` (FNV-1a hash,
  naming only), not the old shared `$HOME/.darling`; `--prefix`
  overrides. Environment is allowlisted (`PATH TERM LANG LC_*
  DISPLAY WAYLAND_DISPLAY XAUTHORITY XDG_RUNTIME_DIR
  XDG_SESSION_TYPE PULSE_SERVER` — display/session vars must pass
  because HOME remapping breaks `~/.Xauthority` lookup; see
  engine-dos 2026-12-29 no-window bug), `HOME` mapped into the
  container,
  `DPREFIX` set by the plan — host secrets/identity vars don't leak.
- **Dry-run by default**: `plan` prints JSON, runs nothing, and
  creates nothing; `--dry-run` is the explicit form, `--execute`
  the opt-in to spawn. `--execute` requires
  `--accept-guardian-ask` (mirroring engine-dos): the §5 defaults
  mark fs-read-home/fs-write-home/network/clipboard/devices `ask`
  (ask = prompt the user), and `--execute` alone must not silently
  approve them. Without the flag the refusal names the ask
  capabilities and happens before any parent creation or spawn;
  with it, acceptance is allow-once, not remembered.
  `--accept-guardian-ask` without `--execute` is a usage error.
  This does not decide the Guardian defaults (maintainer confirmation
  still open). On `--execute --accept-guardian-ask` the engine
  first creates the
  container's **parent** directory
  (`$HOME/.universal/containers/darling/`) — Darling creates and
  initialises the prefix itself, but only if that parent already
  exists (on-box proof below). The prefix/`cwd` is deliberately
  not pre-created and not chdir'd into; that is Darling's to make.
  If the parent cannot be created, or Darling is absent, nothing
  is spawned (and, when Darling is absent, nothing is created).

## Usage

```sh
cargo build
./target/debug/engine-darling probe
./target/debug/engine-darling inspect /path/to/mach-o-binary
./target/debug/engine-darling plan /path/to/mach-o-binary -- --some-flag
./target/debug/engine-darling plan --prefix /home/you/.universal/containers/darling/work-0123456789abcdef \
    /path/to/mach-o-binary -- arg1
# only when Darling is installed and you mean it:
./target/debug/engine-darling plan --execute --accept-guardian-ask /path/to/mach-o-binary
```

Example plan (Darling absent):

```json
{"route":"darling","engine":"darling","format":"macho","guardian_format":"mach-o","arch":"x86_64","bits":64,"reason":"macos-macho","argv":["darling","shell","/Volumes/SystemRoot/home/u/app"],"env":{...,"HOME":"/home/u/.universal/containers/darling/app-0123456789abcdef","DPREFIX":"/home/u/.universal/containers/darling/app-0123456789abcdef"},"cwd":"/home/u/.universal/containers/darling/app-0123456789abcdef","container_dir":"/home/u/.universal/containers/darling/app-0123456789abcdef","guardian":{"display":"allow",...,"fs-read-system":"deny","spawn-process":"deny"},"limits":{"timeout_secs":0,"memory_mb":0},"dry_run":true,"runnable":false,...}
```

## Tests

Synthetic Mach-O headers (thin32 i386 accepted + plan, thin64
x86_64/aarch64, fat i386/x86_64-preferred selection,
wrong-arch/unknown descriptors,
fat64, truncation, out-of-bounds slices), round-4 conformance
vectors vs router/guardian verdicts (`tests/conformance.rs`),
probe present/absent, probe known-location fallback with a fake
`/opt/darling/bin` layout (PATH precedence, non-executable ignored),
plan §6 fields, per-app+hash container
naming, env allowlist, container-parent creation
(`tests/container_parent.rs`: parent chain created, prefix not,
existing prefix untouched, blocked/relative/root prefixes refused)
and CLI execute behaviour against a fake `darling` script
(`tests/cli_execute.rs`: `--execute --accept-guardian-ask` creates
the parent then Darling creates the prefix, `--execute` without
the guardian-ask acceptance refuses creating/spawning nothing,
dry-run creates/spawns nothing, blocked parent and missing
Darling spawn nothing):

```sh
cargo test
```

## Roadblocks / honest limits

- **Darling maturity**: Darling is not Wine-for-macOS yet. Command-line
  tools are the realistic target; per the project, most GUI
  applications will not run at the moment. Expect missing frameworks,
  dyld/launchd gaps, and version skew against current macOS.
- **GUI**: AppKit/Cocoa coverage is partial at best. A `.app` bundle
  launching to a window is a stretch goal, not a v1 promise; `.app` bundle resolution
  (`Info.plist` executable) is implemented; resources/`open -a`
  semantics are not.
- **Codesign / notarization**: we do not verify code signatures,
  entitlements, hardened-runtime flags, or notarization tickets, and
  Darling's enforcement differs from macOS Gatekeeper. A signed,
  notarized app may still fail inside Darling; an unsigned one is not
  thereby trustworthy. Treat guest binaries as untrusted code — the
  env allowlist limits leakage, it is not a sandbox.
- **aarch64/ppc are out**: Apple-Silicon-only and PowerPC binaries
  route `vm-later`/`wrong-arch` (no Rosetta equivalent; `qemu` is a
  later engine, not approvable yet, and `wasm` likewise). i386
  Mach-O accepts per §4 rule 3 with the same §5 foreign defaults
  as x86_64; whether a given 32-bit guest actually runs under the
  installed Darling is Darling's maturity limit, not a routing
  refusal here.
- **Prefix constraints**: `DPREFIX` must be absolute; Darling prefixes
  are overlayfs-backed and cannot live on NFS/eCryptfs. First use
  creates/initialises the prefix — that cost and its failure modes are
  Darling's, surfaced here only as plan warnings. The one piece that
  is ours: Darling cannot create the prefix when its parent
  directory is missing, so `--execute` creates the parent first
  (see proof note); a dry run creates nothing.
- **On-box proof (the reference system, 2026-12-28)**: `plan --execute` on a
  Mach-O `echo` first failed — Darling could not create
  `~/.universal/containers/darling/echo-<hash>` because
  `~/.universal/containers/darling/` did not exist. Creating that
  parent directory by hand fixed it: the guest printed
  `HELLO UNIVERSAL` and exited 0, confirming the argv form and
  `/Volumes/SystemRoot` guest mapping on a real Trixie amd64 box
  with Darling installed. The engine now creates the parent itself
  before spawning on `--execute` (parent only, never the prefix).
  Darling is still not installed in the dev sandbox, so sandbox
  tests use a fake `darling` script; GUI/`.app` behaviour remains
  unproven.
- **GUI compat (2026-12-30)**: `gui-check <mach-o|.app|.pkg|.dmg>`
  resolves `.app` bundles (Info.plist `CFBundleExecutable`, traversal/
  symlink-escape refused), extracts linked frameworks from Mach-O load
  commands, classifies CLI/AppKit/SwiftUI/Metal/WebKit/Catalyst with
  display blockers, and reports host-library mismatch risk
  (FFmpeg/libjpeg sonames vs bundled-libs dir,
  `UNIVERSAL_DARLING_BUNDLED_LIBS`). `host-check [--bundled <dir>]`
  is that host scan alone; `scripts/check-darling-host.sh` is the
  read-only shell version. `plan` accepts `.app` directly and refuses
  `.pkg`/`.mpkg`/`.dmg` honestly (`.mpkg` unsupported upstream,
  `.pkg` limited, `.dmg` extract-then-replan). On `--execute` failure,
  stderr is tee'd live and parsed into `darling-diag` JSON
  (missing library/symbol/framework, AppKit/Swift-overlay/Metal/
  WebKit, redacted) for upstream reports; `diag` runs that parser on
  stdin. See `docs/darling-gui-compat.md`. No separate repo: this all
  fits engine-darling. GUI proof on the reference system still owed — sandbox
  has no Darling.
- **GUI compat round 2 (2026-12-30)**: bundled-libs packaging
  (`scripts/package-bundled-libs.sh`, dry-run default, `dpkg-deb -x`
  extraction only, no apt/install; `bundled-verify <dir> <manifest>`
  checks sha256/size/soname/license, extra/missing/symlink refused),
  `pkg-dmg <file> [dest]` inspect-only (xar header, UDIF koly trailer,
  encrypted/mpkg honest status, extraction argv plan only — installer
  scripts never auto-run, extracted-entry traversal/link-escape
  validation), `matrix` (33 OSS/reference GUI candidates, honest
  reported-vs-untested labels, try order; see
  `docs/darling-gui-matrix.md`), `upstream-draft < record.txt`
  (redacted Darling issue draft, never auto-filed). Sandbox has no
  Darling/display, so no real GUI app was run here; on-box matrix
  proof still owed.
- **Not yet**: `.pkg` install execution, `.dmg` mounting, `darling exec`
  direct mode, prefix lifecycle (`darling shutdown`/`status`).

## Documentation

- Project documentation: see the `docs/` directory.
- [Style guide](docs/STYLE.md) — design, documentation, and code style for this project family.

## Licence

GPL-3.0-or-later. See [LICENSE](LICENSE).
