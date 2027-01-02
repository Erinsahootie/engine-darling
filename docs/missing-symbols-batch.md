# Darling missing-symbols batch (one rebuild)

Direction (2026-12-30): lookup all missing symbols, add in one round,
rebuild once. Batch 0006-0010 added to existing 0001-0005.
All experimental, additive files, wire each into named
framework CMakeLists, verify absent first (duplicate/shadow).

| Patch | Symbols | Source |
|---|---|---|
|0001|CoreImage kCIAttribute*|darling#4443|
|0002|MobileGestalt MGCopyAnswer etc|darling#4498 family|
|0003|Carbon TISCopyInputMethodKeyboardLayoutOverride|darling#4479|
|0004|Metal MTLCreateSystemDefaultDevice fallback|KeePassXC candidate|
|0005|NSWindow titlebar selectors|Cider notes|
|0006|NSStoryboardSegue, NSMenuItem/NSClipView private, NSEvent context|#1020 #4012 #4499 #5468|
|0007|Carbon SizeWindow, GetWindowUserState|#1664 #5513|
|0008|CoreServices CharacterByteType|#5752|
|0009|MobileGestalt copy_hardwarePlatform/marketingSOC/physicalHardware obj|#4498|
|0010|WebKit WebPreferences|#895|

## Excluded - cannot safely stub, needs real work
- Swift Foundation NSUndoManager.registerUndo mangled (#5493):
  Swift ABI, needs Linux Swift overlay build, not C stub.
- JSContext (#4473): JavaScriptCore is optional jsc component,
  enable component, do not fake class.
- _map_fd libSystem (#6455): signature/semantics unknown,
  wrong stub corrupts nm; needs libSystem research.
- libc++ __from_chars_floating_point: upstream PR darling-libcxx#12,
  take submodule bump, not local stub.
- LaunchServices private (#4315 PR): upstream placeholder PR exists.
- Swift Network/Combine/CryptoKit overlays (#3962/#3964):
  toolchain overlays, not single symbols.
- NSRemoteView/ViewBridge save panels: XPC service, not stub.
- QuickTime framework (#1664): whole framework missing.

## One-rebuild checklist (reference system, build already running)
Current build has only 0003 wired. Do NOT restart it blindly:
let it finish, test KeePassXC. If still 139, next build:
1. git pull engine-darling; apply --all patches to darling-src
2. grep each symbol absent before wiring (duplicate = skip patch)
3. wire 0006 AppKit, 0007 Carbon, 0008 CoreServices,
   0009 libMobileGestalt, 0010 WebKit CMakeLists sources
4. make -j$(nproc) (incremental, only touched frameworks)
5. proof KeePassXC + VLC + Transmission regression
