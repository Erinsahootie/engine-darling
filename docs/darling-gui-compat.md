# Darling GUI compatibility: hurdles, bundled libs, and .app flow

Packaging/docs lane note for `engine-darling`. This document describes
what stands between "Mach-O routes to Darling" (what the crate does
today) and "a macOS GUI app actually opens a window on Debian", plus
the plan for the parts that are ours to fix. It changes no behaviour:
the crate stays a thin, honest front end, Darling does the emulation,
and nothing here is a promise that a given app runs.

Host facts come from `scripts/check-darling-host.sh` (read-only, JSON
on stdout; see §6). Run it before believing any sentence below about a
specific machine.

## 1. The hurdles, in the order you will hit them

1. **Architecture.** Darling runs x86_64 (and some i386) Mach-O. An
   arm64-only app — increasingly the default for current macOS
   releases — has no slice we can route; the crate already reports
   that as `vm-later`/`wrong-arch`, and no packaging trick changes it.
   There is no Rosetta on this side of the fence.
2. **Darling present, but not on PATH.** Darling's packages install
   under `/opt/darling/bin`, which is not reliably on the probe
   process's PATH (seen on the reference system 2026-12-29). The crate probes
   known locations after PATH; the check script mirrors that list so
   its report and the crate's plan cannot disagree about presence.
3. **Host library soname skew.** Darling's own binaries link host
   libraries — notably ffmpeg (`libavcodec`, `libavformat`,
   `libavutil`, `libswscale`, `libswresample`, …) and jpeg
   (`libjpeg`/`libturbojpeg`). Those sonames bump across Debian
   releases (ffmpeg major bumps rename `libavcodec.so.N`), so a
   Darling build made against one release fails to start on another
   with a loader error that looks like an app failure but is not.
   This is the one hurdle that is squarely a packaging problem, and
   §2 is the plan for it.
4. **Display/session plumbing.** A GUI app needs `DISPLAY` or
   `WAYLAND_DISPLAY`, plus the session bits that HOME remapping into
   the container breaks: `XAUTHORITY` (default `~/.Xauthority` lookup
   misses the real cookie → "Authorization required", no window) and
   `XDG_RUNTIME_DIR` (Wayland/Pulse sockets unreachable). The crate's
   env allowlist already passes these; the check script reports
   whether they are set and point at real files/dirs, because "plan
   was correct, session was empty" is otherwise undiagnosable.
5. **Framework coverage.** AppKit/Quartz/CoreGraphics and friends are
   reimplementations, and incomplete ones. Expect, in rough order:
   missing dyld symbols or whole frameworks (§4), stubbed APIs that
   return success and do nothing, drawing/HiDPI/font quirks, broken
   clipboard/drag-and-drop/file dialogs, CoreAudio gaps. Metal does
   not exist here; apps that require it, or a recent macOS SDK
   version, are out regardless of packaging.
6. **macOS platform services that are simply absent.** No
   LaunchServices/`open` semantics, no Gatekeeper/notarization, no
   sandbox entitlements enforcement, no TCC permission prompts, no
   Keychain/iCloud/XPC service ecosystem. Apps that hard-depend on
   any of these fail in ways that present as app bugs. Code signing
   is neither checked nor honoured — which also means *we* are the
   only thing standing between the user and an unvetted binary, hence
   the guardian defaults stay exactly as they are.
7. **Prefix state.** First run creates/populates the Darling prefix
   (`DPREFIX`, per-app container under
   `$HOME/.universal/containers/darling/`). That is a write with
   side effects, so it belongs to `--execute` with guardian
   acceptance, never to probing or checking. The check script stats
   the prefix; it never runs `darling shell`.

## 2. Bundled-libs plan (Debian)

Goal: a Darling build keeps starting across Debian releases without
touching system libraries and without an install step at app-launch
time.

- **Pin sonames, not packages.** The unit that breaks is the soname
  (`libavcodec.so.61` vs `.so.63`), so the bundle is a flat directory
  of exactly the sonames the shipped Darling binaries were linked
  against — determined from `readelf -d`/`ldd` on those binaries, not
  guessed. The check script lists the sonames the linker cache
  currently offers and what the bundle directory holds, so skew is a
  diff, not a mystery.
- **Layout.** One directory, default
  `$HOME/.universal/darling/bundled-libs` (override:
  `UNIVERSAL_DARLING_BUNDLED_LIBS` / `--bundled-libs DIR` in the
  check script; a future plan field would carry the same path).
  Flat: `libavcodec.so.N`, `libavformat.so.N`, `libavutil.so.N`,
  `libswscale.so.N`, `libswresample.so.N`, `libjpeg.so.N` (or
  `libturbojpeg.so.N`, whichever the build linked), plus their
  transitive deps if the host cannot satisfy them. Real files, with
  the soname symlink beside them; no versioned subdirectories until
  two Darling builds genuinely need two soname sets at once.
- **Provenance, not apt-at-runtime.** Bundle contents are extracted
  from the matching Debian `.deb`s at packaging time
  (`dpkg-deb -x` into staging — extraction, not installation) and
  shipped with a manifest: source package, Debian version, sha256
  per file, and licence. ffmpeg builds are LGPL or GPL depending on
  configure flags and jpeg is its own licence; the manifest records
  which, and corresponding-source obligations are the packager's,
  recorded next to the binaries, not discovered later.
- **Scope the override to the child.** When (and only when) the
  bundle is needed, the launch plan sets `LD_LIBRARY_PATH` to the
  bundle dir for the Darling child process only. Never system-wide,
  never in `/etc/ld.so.conf`, never by replacing files under
  `/usr/lib`. If the host already provides the right sonames, the
  bundle is unused and the plan says so.
- **Guardian integration is future work, flagged now.** The spec §5
  defaults deny `fs-read-system`; a bundle under `/opt/...` would
  need an explicit plan allowance, while the `$HOME/.universal/...`
  default sits inside the already-asked home capabilities. Prefer
  the home location until that allowance is designed — do not
  quietly widen defaults to make packaging convenient.
- **Binaries do not go in git.** Neither this repo nor a new one
  (§5): the manifest and the fetch/extract recipe are source; the
  `.so` files are release artefacts. A bundle whose manifest does
  not match its contents fails the check, loudly, before launch.

## 3. `.app` flow

A `.app` is a directory, and the flow treats it that way end to end:

1. **Resolve the executable.** Read `Contents/Info.plist`
   (`CFBundleExecutable`) to find `Contents/MacOS/<exe>`; fall back
   to a single executable file in `Contents/MacOS/` only when the
   plist is missing/unparseable, and say which path was taken.
   `Contents/Frameworks/` and `Contents/Resources/` stay in place —
   the bundle is never unpacked or copied.
2. **Inspect and route the inner Mach-O**, exactly as for a bare
   binary: fat binaries select their x86_64 (else i386) slice;
   arm64-only bundles route `vm-later`/`wrong-arch` and stop. The
   descriptor names the bundle path *and* the resolved executable,
   so a refusal is attributable.
3. **Plan** as today: argv
   `<darling> shell /Volumes/SystemRoot<host-path-to-exe> [args...]`,
   per-app `DPREFIX`, guardian §5 defaults, env allowlist with the
   display/session vars from §1.4, plus the bundled-libs
   `LD_LIBRARY_PATH` from §2 when needed. Dry-run prints the plan
   and creates nothing; `--execute` still requires
   `--accept-guardian-ask`.
4. **What `.app` semantics we do not provide:** no `open`-style
   document handoff, no single-instance/LaunchServices activation,
   no URL-scheme or file-type registration, no quarantine handling.
   Arguments are passed through verbatim; opening a document means
   passing its path as an argument and hoping the app agrees.
5. **First GUI run is a proof, not a formality:** prefix creation,
   window appearance, input, resize, clipboard, and clean exit are
   each separately observable, and only on a real display. A plan
   that builds and a check script that says `gui_ready` prove
   presence of the pieces, not that the app works (§6).

## 4. Missing-symbol / missing-framework flow (upstream)

When dyld or the app reports a missing symbol or framework, that is
Darling's gap, not something this crate can patch over — and faking
symbols locally would turn a loud failure into silent wrong
behaviour. The flow:

1. **Capture verbatim:** the exact dyld/app error, app name+version,
   Darling version (check script output), host sonames (same), and
   the plan that was executed. Paraphrased errors are useless
   upstream.
2. **Classify:** missing framework vs missing symbol in a present
   framework vs present-but-stubbed API. Check whether a newer
   Darling already fixed it before filing anything.
3. **Minimal repro:** smallest binary/app version that triggers it;
   note whether an older app version (built against an older SDK)
   works — that is the only local workaround we offer, and it is
   the user's choice, recorded as such.
4. **File upstream** with darlinghq/darling: verbatim error, repro,
   versions from step 1. Link the issue from a tracking table in
   this doc's successor (app, symbol/framework, issue, status) so
   the next person does not re-diagnose from zero.
5. **Retest on Darling upgrade:** the check script's version field
   changing is the trigger to re-run the affected apps and update
   the table. No local symbol shims, no vendored framework stubs in
   this repo — if that ever changes, it is a deliberate decision
   with its own doc, not drift.

## 5. Separate-repo verdict: no

**Recommendation: no new repo. This work fits `engine-darling`.**

- The deliverables are a doc, a read-only check script, a manifest
  format, and eventually a plan field — all of which only make sense
  next to the probe/plan code they describe. Splitting them out
  would create a second place that must be kept in sync with the
  crate's known-dirs list, env allowlist, and guardian defaults, for
  no independent consumer.
- The one thing that might have justified a repo — vendored
  binaries — should not be in git anywhere (§2), so it justifies
  nothing.
- Revisit only if one of these becomes true: we fork Darling itself
  (that is upstream's repo shape, not a docs repo), the bundle gains
  its own release cadence and external consumers, or GUI compat
  grows a runtime component with its own test surface. None is true
  today, and "maybe later" is not a reason to split now.

## 6. Honest limits

- `scripts/check-darling-host.sh` proves **presence**: Darling found
  (and its `--version` first line, if it answers), display/session
  vars set and plausible, ffmpeg/jpeg sonames in the linker cache,
  bundled-libs dir present with N `.so` files. `gui_ready: true`
  means "worth attempting a launch", never "this app will run".
- It is read-only by construction: no apt, no install, no mkdir, no
  writes, and never `darling shell` (which would create a prefix).
  Its only executions are timeout-guarded `darling --version`,
  `ffmpeg -version`, `ldconfig -p`, and `uname`.
- It cannot see inside the prefix, judge framework coverage, or
  predict missing symbols. Those are per-app, per-Darling-version
  facts (§4).
- **Sandbox status at writing:** the authoring sandbox has no
  Darling and no display; the script correctly reported
  `gui_ready: false` with both reasons, and found the host
  ffmpeg/jpeg sonames. The on-box proof — Darling present under
  `/opt/darling`, real display, a real `.app` window — is still
  owed on the reference machine, and this doc should be corrected against
  that run rather than trusted over it.
- Nothing here widens guardian defaults, approves `ask`
  capabilities, or changes routing. Packaging convenience never
  outranks the §5 defaults.
