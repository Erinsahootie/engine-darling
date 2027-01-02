# Darling GUI app matrix: OSS candidates, honest status, upstream prep

Companion to `src/app_matrix.rs` (Lane C; not yet wired into
`lib.rs`). The code is the source of truth — a test asserts every
candidate below appears here — and this doc explains how to read
and use it. It changes no behaviour and promises no app runs.

## 1. Honesty rules (read first)

- **`verified-here` = run by us on the reference system**, scoped by the
  evidence note. VLC 3.0.24 intel64 GUI window/menus/playlist
  verified 2026-12-30 under Darling nightly 20261228
  (screenshot); local-file playback/audio not yet checked.
  Transmission 4.1.5 window verified same day on the reference display
  (missing arrow.up/arrow.down SF Symbol images); preferences
  and torrent transfer not yet checked.
  `partial` = tested here, part-way only: Audacity 4.0.2 x86_64
  (Qt/QML v4) reached loading splash + window top bar only on
  2026-12-30, main window not reached. 7z dmg extraction dropped
  'dangerous link' in-bundle symlinks (QML plugin links, framework
  soname links), so QtQuick.Controls failed to load first run;
  recreating some QML links got the splash. Fix dmg extraction to
  preserve/recreate all in-bundle symlinks before re-judging.
  `reported-upstream` means Darling's own reporting said it ran;
  `unknown`/`try-first` mean untested here.
- **Reported set (Dec 2026):** Darling's 2026-12-03 post reports
  Steam, VLC, Cuphead, and Age of Empires II running under
  Darling, with VLC/Cuphead entries in the AppDB. Of those, only
  **VLC is OSS**; Steam/Cuphead/Age of Empires II are non-OSS
  reference anchors (calibration, not candidates).
- **Xcode is `blocked` in this matrix, not reported-working.**
  A welcome window was reported in Dec 2026 using native macOS
  library-cache libraries on ARM64; that is not a usable-GUI
  proof on Darling's own implementations for this x86_64 engine,
  so it is never counted in the reported set here.
- **Architecture is per-release.** This engine routes x86_64/i386
  Mach-O only, so every try needs an x86_64 or universal build of
  the *exact release* being tried — verify the Mach-O slice
  before believing any row. Arm64-only releases are `wrong-arch`,
  full stop; there is no Rosetta on this side. No row asserts a
  current release ships an x86_64/universal slice; several
  projects ship separate per-arch downloads, so pick explicitly.
- Licence labels are as commonly stated by each project;
  re-verify before any redistribution decision.

Upstream sources:

- Darling repo/README: https://github.com/darlinghq/darling
- Darling docs: https://docs.darlinghq.org/
- Darling AppDB: https://appdb.darlinghq.org (reports repo:
  https://github.com/darlinghq/darling-appdb-database)
- Darling issues: https://github.com/darlinghq/darling/issues
- Dec 2026 report (Steam/VLC/Cuphead/AoE2):
  https://blog.darlinghq.org/2026/12/03/steam-webkit-and-the-road-to-mac-os-9
- AppDB introduction:
  https://blog.darlinghq.org/2026/11/16/appdb-and-old-games

## 2. Status vocabulary

| status | meaning |
|---|---|
| `verified-here` | GUI run by us on the reference system; evidence note scopes what was checked |
| `partial` | tested here, part-way only (splash/no main window); not usable yet |
| `reported-upstream` | Darling reported it running (Dec 2026); not run/verified by us |
| `try-first` | untested; shape (small, offline, bundled toolkit) says try early |
| `unknown` | untested; no cited upstream run, no structural blocker known |
| `blocked` | known structural blocker (driver/TCC/Apple services); don't spend a try |

Evidence labels in code mirror this: `tested-here`,
`reported-dec-2026`, `untested`, `known-blocker`. `validate_matrix()` enforces that
status and evidence never disagree, that reported rows disclaim
our verification, and that non-OSS rows are never `try-first`.

## 3. The matrix (33 rows: 29 OSS + 4 non-OSS references)

Counts: 2 `verified-here` (VLC, Transmission), 1 `partial` (Audacity splash-only), 3 `reported-upstream` (non-OSS), 3 `try-first`,
20 `unknown`, 4 `blocked` (3 OSS + Xcode). KeePassXC 2.8.0 tested 2026-12-30: icon flash, segfault exit 139 direct + Universal; cocoa/macstyle plugins load, OpenGL/cocoa/Fusion forcing no help; backtrace blocked (gdb setuid, lldb xcrun shim) — wire 0003 + rebuild Darling next.

| app | OSS | status | risk tags | first check |
|---|---|---|---|---|
| VLC | yes | verified-here (3.0.24 window, 2026-12-30) | appkit, coreaudio, opengl, separate-arch-downloads | local file plays with audio (window done) |
| KeePassXC | yes | blocked (tested-here segfault 139, 2026-12-30) | qt, appkit, carbon, metal, separate-arch-downloads | wire patch 0003 only + rebuild Darling side prefix, window + throwaway database (docs/keepassxc-qt6-crash.md) |
| qBittorrent | yes | try-first | qt, separate-arch-downloads | window reaches idle, no torrent added |
| Transmission | yes | verified-here (4.1.5 window, 2026-12-30; arrow.up/down SF Symbol images missing) | appkit | preferences pane; local .torrent add (window done) |
| HandBrake | yes | try-first | appkit, sparkle-updater | window + short file scans as source |
| Audacity | yes | partial (4.0.2 splash/top bar only, 2026-12-30; 7z dropped QML/framework symlinks) | qt, coreaudio, separate-arch-downloads | re-extract dmg preserving/recreating ALL in-bundle symlinks, then main window + WAV import |
| calibre | yes | try-first | qt, webkit | library window on empty library |
| MuseScore | yes | unknown | qt, coreaudio | home/score window without audio |
| Inkscape | yes | unknown | gtk | canvas + one rectangle saved |
| GIMP | yes | unknown | gtk | main window + new empty image |
| Krita | yes | unknown | qt, opengl | window with canvas acceleration off |
| darktable | yes | unknown | gtk, opengl | lighttable on empty library, GPU off |
| Shotcut | yes | unknown | qt, opengl, coreaudio | window + local clip previews |
| LMMS | yes | unknown | qt, coreaudio | window with dummy/no audio backend |
| Godot | yes | unknown | appkit, metal, vulkan, opengl | project manager before any 3D viewport |
| LibreOffice | yes | unknown | appkit, coregraphics | Start Center, then a Writer document |
| Firefox | yes | unknown | gecko, coreaudio, keychain, separate-arch-downloads | window to a local about: page, no sync |
| Thunderbird | yes | unknown | gecko, keychain | account-setup window, no credentials |
| Blender | yes | unknown | appkit, metal, opengl | splash/main window, default scene |
| OBS Studio | yes | unknown | qt, opengl, screen-capture, tcc-permissions, coreaudio | main window; don't judge by capture |
| VSCodium | yes | unknown | electron-cef, keychain, separate-arch-downloads | window + local folder lists |
| Element | yes | unknown | electron-cef, keychain, network-account | login window, no real credentials |
| Nextcloud Desktop | yes | unknown | qt, keychain, network-account | setup window, no server credentials |
| Wireshark | yes | unknown | qt, xpc-services | window + saved capture loads |
| Anki | yes | unknown | qt, webkit, separate-arch-downloads | deck window on fresh profile |
| Zotero | yes | unknown | gecko | library window on empty library |
| IINA | yes | unknown | appkit, swift-runtime, coreaudio, opengl | window before judging playback |
| AltTab | yes | blocked | appkit, accessibility, screen-capture, tcc-permissions | none until TCC/window-server exists |
| Karabiner-Elements | yes | blocked | appkit, kernel-driver, tcc-permissions, xpc-services | none; window ≠ remapping works |
| Steam | no (reference) | reported-upstream | electron-cef, opengl, vulkan, network-account | n/a |
| Cuphead | no (reference) | reported-upstream | metal, game-controller, coreaudio | n/a |
| Age of Empires II | no (reference) | reported-upstream | metal, coreaudio, network-account | n/a |
| Xcode | no (reference) | blocked | appkit, swiftui, swift-runtime, xpc-services, metal | none on Darling's own libraries yet |

Risk-tag reading: a tag means the surface is exercised and may
gap, not that it is broken. Bundled cross-platform toolkits
(`qt`/`gtk`/`wxwidgets`) carry much of their stack, so they score
best; `metal`, `swiftui`, `electron-cef`/`webkit`, `xpc-services`,
and TCC-class tags (`tcc-permissions`, `accessibility`,
`screen-capture`, `kernel-driver`) are where structural gaps live.
Note the Dec 2026 reports cut both ways: CEF (Steam) and Metal
shader work (Age of Empires II) were reported working upstream,
so those tags are risk, not verdicts.

## 4. Try order (scoring)

`score_candidate()` ranks *information per effort*, not success
probability: base 50, status (`verified-here` +65,
`reported-upstream` +55 — the verified anchor outranks every
untested row —
`partial` +40, `try-first` +20, `unknown` 0, `blocked` −100), OSS +5 /
non-OSS reference −15, complexity (low +15 … very-high −25),
account −10, network −5, minus per-tag risk penalties. Every
score carries human-readable `reasons`. `ranked_try_order()` is
OSS-only with blocked excluded (26 rows; VLC first as the
verified anchor, then the small offline try-first rows);
`ranked_all()` ranks all 33 for reporting. Ties break by name,
so the order is deterministic.

## 5. Sandbox-checkable steps (no display, no download, no launch)

`sandbox_checks(candidate)` returns these per row; in short:

1. Confirm the exact release ships an x86_64/universal build
   (arch caution above; separate-arch downloads picked explicitly).
2. Inspect the `.app`: `Contents/Info.plist`
   `CFBundleExecutable` resolves inside `Contents/MacOS/`.
3. Inspect the inner Mach-O slice(s) with this engine;
   arm64-only stops as `wrong-arch`.
4. List linked frameworks/dylibs from the load commands and diff
   against the row's risk tags.
5. Note minimum macOS version (`LC_BUILD_VERSION` /
   `LSMinimumSystemVersion`).
6. Check the AppDB + Darling issues for this app/version first.
7. Tag-specific gates (Metal fallback? TCC feature vs window?
   driver-class = don't try; account/keychain = no real
   credentials; Sparkle auto-update off if possible).
8. Record the outcome as a result record (§6), even on failure.

Anything past this — window appearance, input, resize, audio,
clipboard, clean exit — needs a real host + display and is a
recorded result, never an assumption from this matrix.

## 6. Result records

One record per try, `key=value` lines (`parse_record` /
`render_record`, `---`-separated batches via `parse_records`,
JSON via `to_json` / `records_to_json`):

```text
app=KeePassXC
app_version=2.7.9
darling_version=<darling --version first line>
outcome=fails-to-launch
diag_kind=symbol-not-found
symbol=_OBJC_CLASS_$_NSWindow
framework=AppKit
host=Debian trixie x86_64, Wayland
error_verbatim=dyld: Symbol not found: ...\n  Expected in: ...
notes=first try, clean prefix
```

Required: `app`, `outcome` (`not-tried`, `launches`,
`window-opens`, `usable`, `partial`, `fails-to-launch`,
`crashes`, `blocked-wrong-arch`, `blocked-missing-framework` —
`window-opens` ≠ `usable`; don't upgrade one into the other).
`diag_kind` mirrors `diag.rs` (`library-not-loaded`,
`symbol-not-found`, `missing-framework`, `appkit-unavailable`,
`swift-overlay-missing`, `trap-abort`, `metal-unavailable`,
`webkit-unavailable`, `other`). Unknown/duplicate keys, bad
outcomes/diag kinds, oversized fields, and control characters
are rejected with line numbers. Absent facts stay absent
(`null` in JSON) — never invented. `error_verbatim` is stored
exactly as printed; redaction happens only in the draft (§7).

## 7. Upstream issue drafts (never auto-filed)

`draft_upstream_issue(record, candidate)` renders Markdown:
title, versions table (app/Darling/host/outcome/diag/symbol/
framework), matrix-row context, verbatim-error block, repro
steps (including the arch-slice check), expected/actual, and a
before-filing checklist. Guarantees:

- **Draft only.** Nothing is filed, posted, or fetched. A human
  reviews, searches duplicates (issues + AppDB), retests on the
  newest Darling, and files manually.
- **No invented facts.** Missing version/symbol/error render as
  explicit `<placeholder>`s; the error block says to paste the
  verbatim dyld/app error, because paraphrase is useless upstream.
- **Redaction safety net.** `redact_sensitive()` scrubs
  `/home/<user>/` and `/Users/<user>/` usernames and
  `token=`/`password=`/etc. values from the excerpt, and the
  checklist demands a human re-read — automatic redaction is not
  a guarantee.
- **Success is not an issue.** Non-failure outcomes get a note
  steering toward an AppDB report instead.

## 8. API summary

`candidates()`, `find_candidate(id_or_name)`,
`candidates_by_status()`, `oss_candidates()`, `validate_matrix()`,
`summary()` / `matrix_json()`, `score_candidate()`, `ranked()`,
`ranked_try_order()`, `ranked_all()`, `sandbox_checks()`,
`parse_record()` / `parse_records()` / `render_record()`,
`records_to_json()`, `redact_sensitive()`,
`draft_upstream_issue()`, plus `Status`/`Evidence`/`RiskTag`/
`Complexity`/`Outcome`/`DiagKind` (`as_str`/`parse` where
applicable) and the upstream URL constants. Std-only; JSON is
hand-escaped like the rest of the crate.
