# Darling patch wiring 0000-0010 (the maintainers' SSD rebuild)

Prep 2026-12-30 while unattended. SSD clone `~/darling-src-ssd` on
the reference system is done; patches NOT yet applied there, build not started.
Patches only add stub files — `scripts/wire-darling-patches.py` adds
each stub to its framework CMakeLists SOURCES, after a grep-absent
check per symbol/class/selector. Already-defined = SKIP + report,
never duplicate/shadow. Idempotent; `--dry-run` prints plan only.
Tested on a fake Darling tree by `tests/wire_script.rs` (dry-run
changes nothing, real run wires/trims/skips as tabled, second run
no changes, missing stubs exit 2): duplicate
MGCopyAnswer/Metal/titlebar skipped, 0001 trimmed, relative-path
AppKit wiring landed. NOT yet run on a real tree.

## Wiring table

| Patch | Stub file (as applied) | CMakeLists wired into | Grep-absent first |
|---|---|---|---|
|0000|universal-patches/README.md|— marker only|—|
|0001|src/frameworks/CoreImage/universal-constants.c|src/frameworks/CoreImage/CMakeLists.txt|each kCIAttribute*; present ones trimmed from stub (CIFilter.m already defines most, #4443 — only kCIAttributeIdentity known missing)|
|0002|src/private-frameworks/libMobileGestalt/universal-stubs.c|src/libMobileGestalt/CMakeLists.txt|MGCopyAnswer/MGGetBoolAnswer/MGGetSInt32Answer in src/libMobileGestalt — expected SKIP, family exists|
|0003|src/frameworks/Carbon/HIToolbox/universal-tis-stubs.c|src/frameworks/Carbon/HIToolbox/CMakeLists.txt, after verified anchor `src/Keyboards.cpp`|TISCopyInputMethodKeyboardLayoutOverride in Carbon — absent on the reference system 2026-12-30|
|0004|src/frameworks/Metal/universal-metal-fallback.c|src/external/metal/CMakeLists.txt (darling-metal submodule) by relative path|MTLCreateSystemDefaultDevice/MTLCopyAllDevices — expected SKIP, real Metal defines them; do not force|
|0005|src/frameworks/AppKit/universal-nswindow-titlebar.m|src/external/cocotron/AppKit/CMakeLists.txt by relative path `../../../frameworks/AppKit/...`|titlebar selectors in cocotron AppKit — category would shadow real impls, any present = SKIP|
|0006|src/frameworks/AppKit/universal-appkit-stubs.m|same cocotron AppKit CMakeLists, relative path|NSStoryboardSegue @implementation, _setIsAlternateDespiteNonmatchingModifiers, _setCanAnimateScrolls (NSEvent context too generic to grep, gated by the others)|
|0007|src/frameworks/Carbon/universal-carbon-legacy.c|src/frameworks/Carbon/CMakeLists.txt (first SOURCES after add_framework(Carbon — review diff, Carbon has subframework lists)|SizeWindow/GetWindowUserState in Carbon|
|0008|src/frameworks/CoreServices/universal-characterbytetype.c|src/frameworks/CoreServices/CMakeLists.txt|CharacterByteType in CoreServices+Carbon|
|0009|src/libMobileGestalt/universal-mobilegestalt-copy-obj.m|src/libMobileGestalt/CMakeLists.txt|three MobileGestalt_copy_*_obj in src/libMobileGestalt — missing per #4498|
|0010|src/frameworks/WebKit/universal-webpreferences.m|src/frameworks/WebKit/CMakeLists.txt if it exists|WebPreferences @implementation; no wrapper CMakeLists = SKIP, real WebKit supersedes|

Insertion: after verified anchor (0003), else first SOURCES list
after the target's add_framework/add_library (one-line lists handled),
else appended `target_sources(...)` fallback. Already-wired detected
by stub basename/relative path. Exit 2 if a stub file is missing
(patches not applied) or on bad usage — unknown options are
rejected loud (a `--dryrun` typo must never silently become a real
wire); skips never fail the run.

## Paste sequence (reference system; after engine-darling push card tapped)

```bash
cd ~/darling-src-ssd && git lfs install && git submodule foreach 'git lfs pull 2>/dev/null; true' >/dev/null 2>&1; echo lfs-done
cd /media/user/1TB/Workspace/engine-darling && git pull -q && sh scripts/apply-darling-patches.sh --all ~/darling-src-ssd; echo APPLY:$?
python3 scripts/wire-darling-patches.py --dry-run ~/darling-src-ssd
python3 scripts/wire-darling-patches.py ~/darling-src-ssd; echo WIRE:$?
git -C ~/darling-src-ssd diff --stat; git -C ~/darling-src-ssd status --short | head -30
cd ~/darling-src-ssd && rm -rf build && mkdir build && cd build
cmake .. -DCMAKE_INSTALL_PREFIX=$HOME/darling-universal -DTARGET_i386=OFF 2>&1 | tail -15
make -j4 2>&1 | tee /tmp/darling-build.log | grep -E '^\[[ 0-9]+%\]|error:' ; echo BUILD:${PIPESTATUS[0]}
```

Notes: build on SSD (`~/darling-src-ssd`), NOT the 1TB HDD — HDD
build + copy saturated disk 2026-12-30 (Dolphin D-state). `-j4`
matches i5-4590S. Percent lines shown live this time (no bare
`tail` pipe). Side prefix `~/darling-universal`, never over
`/opt/darling` nightly (known-good VLC/Transmission). Install +
proof (KeePassXC window? then VLC + Transmission regression) is
the next step after a green build; `make install` to the side
prefix may need the setuid-root darling launcher sorted — check
before assuming `~/darling-universal/bin/darling shell` runs.
Expected skips 0002/0004 (and maybe 0005/0010) are correct
outcomes, not failures — report the WIRE/SKIP lines verbatim.
