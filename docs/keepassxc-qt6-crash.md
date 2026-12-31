# KeePassXC Qt6 crash — AppKit/Metal layer, patch candidates

Joel, 2026-12-30: *"lets do the darling appkit/metal layer."*

## What we know (Joel's box, proof)

- KeePassXC 2.8.0 x86_64 `.app` (Qt 6.11.1 bundled), Darling nightly
  20261228 `589edfaa27`, Debian 13.
- Dock icon flashed, then **segfault exit 139**, identical direct
  (`darling shell …/Contents/MacOS/KeePassXC`) and via Universal
  `plan --execute`. **No dyld error.** Crash process: Darling `mldr`.
  No missing host libs (`ldd mldr` clean).
- VLC 3.0.24 mac GUI **works** same box/night — AppKit basics and
  window rendering are alive; this is Qt6-specific surface.
- KeePassXC links: Qt6 Widgets/Gui/Network/Svg, AppKit, Carbon,
  Metal, OpenGL, ScreenCaptureKit, LocalAuthentication, PCSC,
  IOKit, Security, DiskArbitration, UniformTypeIdentifiers.
  (gui-check output, 2026-12-30.)

No dyld error matters: a plain missing *linked* symbol usually
aborts cleanly in dyld. Segfault pre-window points at a framework
returning something the app then dereferences, or an unrecognized
selector / trap inside AppKit/Carbon during platform init.

## Update 2026-12-30 evening (Joel's box): plugins load, still 139

```bash
QSG_RHI_BACKEND=opengl QT_OPENGL=software QT_DEBUG_PLUGINS=1 \
  timeout 30 /opt/darling/bin/darling shell \
  /Volumes/SystemRoot/home/infektedpc/universal-samples/keepassxc/KeePassXC/KeePassXC.app/Contents/MacOS/KeePassXC
# EXIT:139
```

`QT_DEBUG_PLUGINS=1` output (env does propagate into Darling):
`libqcocoa.dylib` metadata found, keys `("cocoa")`, **loaded
library**; `libqmacstyle.dylib` metadata found, keys `("macos")`,
**loaded library**; then segfault, no further Qt chatter. The
`:com.apple.provenance` sidecar files Qt probes are noise
("not a valid Mach-O, file too small" — xattr artifacts from the
7z DMG extract, correctly rejected as not-a-plugin).

So the crash is *after* cocoa QPA + mac style load, during
QApplication/platform-integration init (NSApplication setup,
input-method/keyboard-layout query, first NSWindow) — and it
survives forcing OpenGL/software rendering. Ranking revised:

## 1. Carbon HIToolbox TIS during cocoa platform init (now top)

Qt's cocoa QPA plugin references
`TISCopyInputMethodKeyboardLayoutOverride` (HIToolbox Text Input
Sources), missing on Darling master — darlinghq/darling#4479,
found via MuseScore (another Qt6 app), 2026-12-20. Documented
return is NULL when no input-method override exists, so the stub
is correct behaviour, not a fake. A platform plugin is dlopen'd,
so its load failure need not look like a clean dyld abort.

Patch: `0003-carbon-tis-input-override.patch` (experimental).
Promoted to top 2026-12-30: `libqcocoa` *does* load, so this is
no longer a plugin-load failure — it's what cocoa init calls
next, and keyboard-layout/input-method query is exactly that
phase. Wire 0003 first on rebuild.

## 2. AppKit NSWindow / NSApplication init selectors

Darling's NSWindow lacked `setTitlebarAppearsTransparent:`,
`setTitleVisibility:` + getters (MacOBlox notes: unrecognized
selector). Qt cocoa sets window chrome
during creation. Cosmetic hints; no-op setters + macOS-default
getters are safe. Patch:
`0005-appkit-nswindow-titlebar-selectors.patch` (experimental —
category shadowing warning in its header).

## 3. Metal device returned but unusable → Qt QRhi crash (demoted)

Qt 6 defaults its scene-graph/RHI backend to Metal on macOS;
a `QWindow` Metal surface gets a `CAMetalLayer`. Cider/MacOBlox's
Darling notes (2026-10-01) document exactly this failure shape:
some Darling builds return a device from
`MTLCreateSystemDefaultDevice` that Darling's Metal cannot carry,
so Metal-preferring apps crash instead of taking their OpenGL
fallback; interposing nil device + empty `MTLCopyAllDevices`
fixed it there.

Demoted 2026-12-30: the no-rebuild OpenGL/software test above
still segfaulted, and KeePassXC is Qt *Widgets*, not Quick —
`QSG_RHI_BACKEND` may not even be on its path. Metal stays a
candidate only via QtGui's default surface format. Patch
`0004-metal-no-device-fallback.patch` (experimental) stays in
the series, last to wire.

## 4. Startup probes: ScreenCaptureKit / LocalAuthentication / PCSC

KeePassXC links these for autotype screen-recording checks,
Touch ID quick-unlock, and YubiKey PCSC. If it probes them at
startup and Darling's stubs return shapes it dereferences, that
segfaults pre-window too. No stub written: no reported missing
symbol yet, and faking auth/capture answers would be wrong.
Needs a backtrace to accuse.

## Update 2026-12-30 late (Joel's box): backtrace blocked, style ruled out

More no-rebuild probes, all still **exit 139**:

- `DYLD_PRINT_LIBRARIES=1`: last loads before crash are
  `libqcocoa.dylib`, AppKit Wayland+X11 backends, native
  libX11/libXext/libXRandR/libXcursor/libxkbfile, CoreGraphics
  Wayland+X11 backends, libXi, libEGL, then
  `libqmacstyle.dylib` — crash after that, no dyld error.
- `QT_QPA_PLATFORM=cocoa` → 139. `-style Fusion` → 139, so the
  mac style plugin is not the trigger either.
- **Host gdb blocked:** `gdb --args /opt/darling/bin/darling shell …`
  → "darling was started with privileges, but not as root
  (installed set-group-ID or with file capabilities…)". gdb strips
  the setuid/setgid bit Darling needs; inferior exited 01, no stack.
- **Darling lldb blocked:** `/usr/bin/lldb` exists in the prefix
  (Mach-O universal x86_64+arm64) but is an xcrun shim:
  `xcrun: developer path '/Library/Developer/CommandLineTools/' is
  invalid, failed to execute '…/usr/bin/xcrun': No such file or
  directory`. `DEVELOPER_DIR=/usr` outside *and* inside
  (`darling shell sh -c 'DEVELOPER_DIR=/usr exec /usr/bin/lldb …'`)
  both ignored — still the same xcrun error. No gdb inside Darling
  (`/usr/bin/gdb`: no such file).
- Coredumps: `coredumpctl` shows the three `mldr` SIGSEGVs with
  core `none` — nothing to post-mortem.

So no backtrace is available on this install without first fixing
Darling's lldb/xcrun shim or building Darling ourselves. That
flips the order: **wire patch 0003 and rebuild Darling** — a
self-built Darling also gives us symbols and a working debugger
path if 0003 alone doesn't fix it.

## Next: wire 0003 + rebuild Darling (Joel's box)

One patch at a time, 0003 first (top-ranked). Do not wire
0004/0005 in the same build or we won't know which one mattered.

```bash
# 1. Darling source at the nightly's commit, submodules included
git clone https://github.com/darlinghq/darling.git ~/darling-src
cd ~/darling-src && git checkout 589edfaa27
git submodule update --init --recursive   # big; expect a wait

# 2. Verify 0003's symbol really is absent before adding it
grep -rn TISCopyInputMethodKeyboardLayoutOverride src/ || echo ABSENT-OK
#    if it IS present, stop: 0003 would duplicate-define; tell us.

# 3. Apply the patchset (experimental included) from engine-darling
cd /media/infektedpc/1TB/Workspace/engine-darling && git pull
scripts/apply-darling-patches.sh --check ~/darling-src
scripts/apply-darling-patches.sh --all   ~/darling-src
#    stamp lands at ~/darling-src/.universal-darling-patches

# 4. Wire 0003 into the build: add universal-tis-stubs.c to the
#    Carbon/HIToolbox sources in
#    ~/darling-src/src/frameworks/Carbon/CMakeLists.txt
#    (find the HIToolbox source list; one line, same style as
#    its neighbours). 0001/0002/0004/0005 stay unwired this round.

# 5. Build + install to a side prefix, NOT over /opt/darling yet
mkdir -p ~/darling-src/build && cd ~/darling-src/build
cmake .. -DCMAKE_INSTALL_PREFIX=$HOME/darling-universal
make -j$(nproc)        # long build; paste any error verbatim
make install           # may need the setuid step Darling docs name

# 6. Proof: KeePassXC under the patched build
timeout 30 ~/darling-universal/bin/darling shell \
  /Volumes/SystemRoot/home/infektedpc/universal-samples/keepassxc/KeePassXC/KeePassXC.app/Contents/MacOS/KeePassXC
echo EXIT:$?
```

Window → 0003 is the fix, promote it to `ready` with proof noted,
then repeat the same dance for 0005/0004 only if still needed.
Still 139 → now we have our own build: rerun under the built
tree's lldb (real binary, no xcrun shim) or host gdb on the
non-setuid side install, and the backtrace names the next patch.
Either way paste the tail; `/opt/darling` nightly stays untouched
as the known-good VLC install until the patched build proves out.

## Status

Patches 0003–0005 are **experimental, unwired, unbuilt** — they
apply to a Darling checkout (`scripts/apply-darling-patches.sh
--all`), need their CMakeLists wiring line each, a Darling
rebuild, and KeePassXC reaching a window before promotion to
`ready`. Matrix KeePassXC row stays `blocked` until then.
