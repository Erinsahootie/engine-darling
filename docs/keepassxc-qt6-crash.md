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

## Getting the backtrace (next on-box step)

```bash
# inside Darling, if gdb exists there; else host gdb on mldr
darling shell gdb --args /Volumes/SystemRoot/.../KeePassXC
# or capture Qt plugin + dyld chatter:
QT_DEBUG_PLUGINS=1 DYLD_PRINT_LIBRARIES=1 timeout 30 \
  /opt/darling/bin/darling shell /Volumes/SystemRoot/.../KeePassXC \
  > /tmp/kp-debug.log 2>&1; tail -50 /tmp/kp-debug.log
```

Whatever symbol/selector that names becomes the next patch —
per patchset rules, no speculative stubs beyond the three
documented candidates above.

## Status

Patches 0003–0005 are **experimental, unwired, unbuilt** — they
apply to a Darling checkout (`scripts/apply-darling-patches.sh
--all`), need their CMakeLists wiring line each, a Darling
rebuild, and KeePassXC reaching a window before promotion to
`ready`. Matrix KeePassXC row stays `blocked` until then.
