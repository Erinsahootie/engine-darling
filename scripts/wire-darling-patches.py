#!/usr/bin/env python3
"""Wire Universal Darling stub sources (patches 0000-0010) into CMake.

Run AFTER scripts/apply-darling-patches.sh --all <darling-checkout>.
The patches only add stub files; this script adds each stub to its
framework's CMakeLists SOURCES list -- but only after a grep-absent
check proves Darling does not already define the symbol/class/
selector (duplicate definition / category shadowing is worse than a
missing symbol). Anything already present is SKIPPED and reported,
never wired blindly.

Idempotent: re-running changes nothing (already-wired stubs and
already-trimmed 0001 are detected). --dry-run prints the plan only.

Layout facts this encodes (verified 2026-12-30, the reference system + issues):
- 0003 HIToolbox: src/frameworks/Carbon/HIToolbox/CMakeLists.txt,
  anchor `src/Keyboards.cpp` (wired by hand on the reference system, worked).
- AppKit lives in the cocotron submodule:
  src/external/cocotron/AppKit/CMakeLists.txt -- the 0005/0006 stub
  files land in src/frameworks/AppKit/, so they are wired by
  relative path (../../external/cocotron/AppKit -> ../../../frameworks/AppKit/...).
- Metal lives in src/external/metal (darling-metal submodule); the
  0004 stub lands in src/frameworks/Metal/. Real Metal almost
  certainly defines MTLCreateSystemDefaultDevice already, so 0004
  is expected to SKIP -- that is correct, do not force it.
- libMobileGestalt lives in src/libMobileGestalt (MobileGestalt.m);
  the 0002 stub lands in src/private-frameworks/libMobileGestalt/.
  MGCopyAnswer family likely already exists -> 0002 expected SKIP.
- 0001 CoreImage: CIFilter.m already defines most kCIAttribute*
  (darling#4443: only kCIAttributeIdentity missing), so wiring the
  stub as-is would duplicate. This script trims the stub file in
  the Darling tree to only the constants that are actually absent.
- WebKit: if there is no src/frameworks/WebKit/CMakeLists.txt
  wrapper, 0010 SKIPS (real WebKit component supersedes the stub).

Usage: wire-darling-patches.py [--dry-run] <darling-checkout>
Exit: 0 = plan executed (skips are fine); 2 = patches not applied
(stub file missing) or bad usage. Skips never fail the run.
"""
import os
import re
import sys

# patch -> dict(stub, cmake candidates, target, search roots, symbols)
# symbol kinds: func (C definition), const (definition with =),
# class (@implementation), selector (ObjC selector in .m/.mm)
PATCHES = [
    dict(n="0000", stub=None, note="marker only, nothing to wire"),
    dict(n="0001", stub="src/frameworks/CoreImage/universal-constants.c",
         cmake=["src/frameworks/CoreImage/CMakeLists.txt"],
         target="CoreImage", roots=["src/frameworks/CoreImage"],
         trim_consts=True,
         symbols=[("const", s) for s in (
             "kCIAttributeIdentity", "kCIAttributeType", "kCIAttributeClass",
             "kCIAttributeDisplayName", "kCIAttributeDescription",
             "kCIAttributeMin", "kCIAttributeMax", "kCIAttributeSliderMin",
             "kCIAttributeSliderMax", "kCIAttributeDefault",
             "kCIAttributeName")]),
    dict(n="0002", stub="src/private-frameworks/libMobileGestalt/universal-stubs.c",
         cmake=["src/libMobileGestalt/CMakeLists.txt",
                "src/private-frameworks/libMobileGestalt/CMakeLists.txt"],
         target="MobileGestalt", roots=["src/libMobileGestalt"],
         symbols=[("func", s) for s in (
             "MGCopyAnswer", "MGGetBoolAnswer", "MGGetSInt32Answer")]),
    dict(n="0003", stub="src/frameworks/Carbon/HIToolbox/universal-tis-stubs.c",
         cmake=["src/frameworks/Carbon/HIToolbox/CMakeLists.txt"],
         target="HIToolbox", roots=["src/frameworks/Carbon"],
         anchor="src/Keyboards.cpp",
         symbols=[("func", "TISCopyInputMethodKeyboardLayoutOverride")]),
    dict(n="0004", stub="src/frameworks/Metal/universal-metal-fallback.c",
         cmake=["src/external/metal/CMakeLists.txt",
                "src/external/metal/src/Metal/CMakeLists.txt",
                "src/frameworks/Metal/CMakeLists.txt"],
         target="Metal",
         roots=["src/external/metal", "src/frameworks/Metal"],
         symbols=[("func", s) for s in (
             "MTLCreateSystemDefaultDevice", "MTLCopyAllDevices")]),
    dict(n="0005", stub="src/frameworks/AppKit/universal-nswindow-titlebar.m",
         cmake=["src/external/cocotron/AppKit/CMakeLists.txt",
                "src/frameworks/AppKit/CMakeLists.txt"],
         target="AppKit",
         roots=["src/external/cocotron/AppKit"],
         symbols=[("selector", s) for s in (
             "setTitlebarAppearsTransparent", "titlebarAppearsTransparent",
             "setTitleVisibility", "titleVisibility")]),
    dict(n="0006", stub="src/frameworks/AppKit/universal-appkit-stubs.m",
         cmake=["src/external/cocotron/AppKit/CMakeLists.txt",
                "src/frameworks/AppKit/CMakeLists.txt"],
         target="AppKit",
         roots=["src/external/cocotron/AppKit"],
         symbols=[("class", "NSStoryboardSegue"),
                  ("selector", "_setIsAlternateDespiteNonmatchingModifiers"),
                  ("selector", "_setCanAnimateScrolls"),
                  ("selector", "context")]),  # -[NSEvent context]: see note
    dict(n="0007", stub="src/frameworks/Carbon/universal-carbon-legacy.c",
         cmake=["src/frameworks/Carbon/CMakeLists.txt"],
         target="Carbon", roots=["src/frameworks/Carbon"],
         symbols=[("func", "SizeWindow"), ("func", "GetWindowUserState")]),
    dict(n="0008", stub="src/frameworks/CoreServices/universal-characterbytetype.c",
         cmake=["src/frameworks/CoreServices/CMakeLists.txt"],
         target="CoreServices",
         roots=["src/frameworks/CoreServices", "src/frameworks/Carbon"],
         symbols=[("func", "CharacterByteType")]),
    dict(n="0009", stub="src/libMobileGestalt/universal-mobilegestalt-copy-obj.m",
         cmake=["src/libMobileGestalt/CMakeLists.txt"],
         target="MobileGestalt", roots=["src/libMobileGestalt"],
         symbols=[("func", s) for s in (
             "MobileGestalt_copy_hardwarePlatform_obj",
             "MobileGestalt_copy_marketingSOCNameString_obj",
             "MobileGestalt_copy_physicalHardwareNameString_obj")]),
    dict(n="0010", stub="src/frameworks/WebKit/universal-webpreferences.m",
         cmake=["src/frameworks/WebKit/CMakeLists.txt"],
         target="WebKit", roots=["src/frameworks/WebKit"],
         symbols=[("class", "WebPreferences")]),
]

SRC_EXT = (".c", ".m", ".cpp", ".mm", ".cc")


def definitions(root, roots, kind, name):
    """Files under roots (excluding universal-* stubs) defining name."""
    if kind == "func":
        pat = re.compile(r"(?<![\w.])" + re.escape(name) + r"\s*\(")
    elif kind == "const":
        pat = re.compile(r"(?<![\w.])" + re.escape(name) + r"\s*=")
    elif kind == "class":
        pat = re.compile(r"@implementation\s+" + re.escape(name) + r"\b")
    else:  # selector: method definition or use in .m/.mm
        pat = re.compile(r"[-+]\s*\([^)]*\)\s*" + re.escape(name) + r"\b")
    hits = []
    for rel in roots:
        base = os.path.join(root, rel)
        if not os.path.isdir(base):
            continue
        for dirpath, dirnames, filenames in os.walk(base):
            dirnames[:] = [d for d in dirnames if d != ".git"]
            for fn in filenames:
                if not fn.endswith(SRC_EXT) or fn.startswith("universal-"):
                    continue
                path = os.path.join(dirpath, fn)
                try:
                    with open(path, errors="replace") as fh:
                        if pat.search(fh.read()):
                            hits.append(os.path.relpath(path, root))
                except OSError:
                    pass
    return hits


def trim_consts(root, stub_rel, present):
    """0001: drop const lines Darling already defines. Idempotent."""
    path = os.path.join(root, stub_rel)
    with open(path) as fh:
        lines = fh.readlines()
    kept = [ln for ln in lines
            if not any(re.search(r"\b" + re.escape(s) + r"\s*=", ln)
                       for s in present)]
    if kept != lines:
        with open(path, "w") as fh:
            fh.writelines(kept)
    return len(lines) - len(kept)


def wire(root, cmake_rel, stub_rel, target, anchor, dry):
    """Insert stub (path relative to CMakeLists dir) into SOURCES."""
    cmake_path = os.path.join(root, cmake_rel)
    rel = os.path.relpath(os.path.join(root, stub_rel),
                          os.path.dirname(cmake_path))
    with open(cmake_path) as fh:
        text = fh.read()
    if rel in text or os.path.basename(stub_rel) in text:
        return "already wired in %s" % cmake_rel
    lines = text.splitlines(keepends=True)
    insert_at = None
    if anchor:  # verified anchor line (0003 Keyboards.cpp)
        for i, ln in enumerate(lines):
            if anchor in ln:
                insert_at = i + 1
                indent = re.match(r"\s*", ln).group(0)
                break
    if insert_at is None:
        # First SOURCES list after the target's add_framework/add_library.
        tgt = re.compile(r"add_(framework|library|darling_library|"
                         r"separated_framework)\s*\(\s*" + re.escape(target) + r"\b")
        start = next((i for i, ln in enumerate(lines) if tgt.search(ln)), 0)
        for i in range(start, len(lines)):
            if re.search(r"\bSOURCES\b", lines[i]):
                if ")" in lines[i].split("SOURCES", 1)[1]:
                    # one-line list: put rel before the closing paren
                    lines[i] = lines[i].replace(")", " " + rel + ")", 1)
                    if not dry:
                        with open(cmake_path, "w") as fh:
                            fh.writelines(lines)
                    return "wired into %s (one-line SOURCES): %s" % (cmake_rel, rel)
                insert_at = i + 1
                indent = re.match(r"\s*", lines[i]).group(0) + "        "
                break
    if insert_at is None:
        # Fallback: append target_sources (target must exist in file).
        if not dry:
            with open(cmake_path, "a") as fh:
                fh.write("\n# Universal local patch stub\n"
                         "target_sources(%s PRIVATE %s)\n" % (target, rel))
        return "wired into %s via target_sources fallback: %s" % (cmake_rel, rel)
    lines.insert(insert_at, "%s%s\n" % (indent, rel))
    if not dry:
        with open(cmake_path, "w") as fh:
            fh.writelines(lines)
    return "wired into %s: %s" % (cmake_rel, rel)


def main(argv):
    # Strict options: only --dry-run is known. An unknown option
    # (e.g. a --dryrun typo) must fail loud with exit 2, never be
    # silently dropped -- dropping it would turn a meant-to-be
    # dry run into a real wire of the checkout.
    dry = False
    args = []
    for a in argv[1:]:
        if a == "--dry-run":
            dry = True
        elif a.startswith("-"):
            print("unknown option: %s" % a)
            print(__doc__.splitlines()[-3])
            return 2
        else:
            args.append(a)
    if len(args) != 1:
        print(__doc__.splitlines()[-3])
        return 2
    root = os.path.abspath(args[0])
    if not os.path.isdir(root):
        print("not a directory: %s" % root)
        return 2
    missing_stub = False
    for p in PATCHES:
        n = p["n"]
        if p["stub"] is None:
            print("%s SKIP  %s" % (n, p["note"]))
            continue
        if not os.path.isfile(os.path.join(root, p["stub"])):
            print("%s ERROR stub missing: %s (apply --all first)"
                  % (n, p["stub"]))
            missing_stub = True
            continue
        present = {}
        for kind, name in p["symbols"]:
            # -[NSEvent context] is too generic to grep alone; the
            # other 0006 symbols gate the patch.
            if n == "0006" and name == "context":
                continue
            hits = definitions(root, p["roots"], kind, name)
            if hits:
                present[name] = hits
        if present and p.get("trim_consts"):
            absent = [s for _, s in p["symbols"] if s not in present]
            if not absent:
                print("%s SKIP  all constants already defined (%s)"
                      % (n, ", ".join(sorted(present))))
                continue
            dropped = 0 if dry else trim_consts(root, p["stub"], present)
            print("%s TRIM  already defined: %s; keeping: %s%s"
                  % (n, ", ".join(sorted(present)), ", ".join(absent),
                     " (dry-run)" if dry else " (dropped %d lines)" % dropped))
        elif present:
            print("%s SKIP  already defined upstream: %s"
                  % (n, "; ".join("%s in %s" % (k, v[0])
                                  for k, v in sorted(present.items()))))
            continue
        cmake_rel = next((c for c in p["cmake"]
                          if os.path.isfile(os.path.join(root, c))), None)
        if cmake_rel is None:
            print("%s SKIP  no CMakeLists found (tried %s); stub left unwired"
                  % (n, ", ".join(p["cmake"])))
            continue
        result = wire(root, cmake_rel, p["stub"], p["target"],
                      p.get("anchor"), dry)
        print("%s %s  %s" % (n, "PLAN " if dry else "WIRE ", result))
    print("dry-run only; nothing changed" if dry else
          "done; review with: git -C %s diff --stat" % root)
    return 2 if missing_stub else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
