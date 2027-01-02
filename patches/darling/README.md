# Universal local Darling patchset

Direction (2026-12-30): *"Not worried about upstreaming just yet so have a
way to add those patches to darling without upstream."*

So: no fork, no upstream PRs yet. Missing-API fixes for Darling live
here as an ordered patch series against a Darling checkout, applied
locally when we build Darling for Universal. When a patch proves out
on the reference system, upstreaming it later is just sending that one file.

## Layout

- `series` — apply order, one patch per line.
- `NNNN-*.patch` — git-apply patches with a metadata header
  (`Subject`, `Status`, `Framework`, `Symbols`, `Source`, `Verify`).
- `../../scripts/apply-darling-patches.sh` — list / check / apply /
  reverse, all-or-nothing, refuses a dirty tree, stamps
  `.universal-darling-patches` (patch name + sha256) in the checkout.

## Status rules

- `ready` — verified (values/signatures checked, wired, built,
  app-proven). Applied by default.
- `experimental-*` — stub written from a reported missing symbol,
  **not yet verified**. Skipped by default; `--all` applies them.
  A wrong constant value or signature can crash an app that would
  otherwise fail cleanly in dyld, so experimental patches get
  verified against SDK/in-tree headers and a real app before they
  are promoted to `ready`. Never fake data (e.g. no invented
  hardware identity from MobileGestalt — "unknown" only).

## Use

```sh
scripts/apply-darling-patches.sh --list
scripts/apply-darling-patches.sh --check  ~/darling
scripts/apply-darling-patches.sh          ~/darling   # ready only
scripts/apply-darling-patches.sh --all    ~/darling   # + experimental
scripts/apply-darling-patches.sh --reverse ~/darling
```

Base: Darling nightly 20261228, commit `589edfaa27` (the reference system).
First batch is additive new files only, so it applies to any tree;
stub sources still need one wiring line in their framework's
`CMakeLists.txt` (named in each patch header) before they compile
into Darling. That wiring + build + app proof happens on the reference system,
then the patch header flips to `ready` with the proof noted.

## Adding a patch

1. Get the missing symbol from `engine-darling diag` output or a
   Darling issue — no speculative stubs.
2. Write the smallest stub that returns a safe default
   (NULL/false/caller-default) or the documented constant.
3. `git diff` it in a Darling checkout, save as next `NNNN-*.patch`
   with the metadata header, append to `series`.
4. Verify, wire, build, prove with the app that needed it, promote.

Darling is GPL-3.0; these patches are GPL-3.0-or-later like the rest
of Universal, ready to upstream unchanged when the maintainers say go.

## Current series

- `0000` patch marker (ready).
- `0001` CoreImage constants, `0002` MobileGestalt defaults
  (experimental).
- `0003` Carbon `TISCopyInputMethodKeyboardLayoutOverride` -> NULL
  (Qt cocoa plugin, darling#4479).
- `0004` Metal no-device fallback (force OpenGL/software path).
- `0005` AppKit NSWindow titlebar selectors (cosmetic no-ops).
- 0003-0005: KeePassXC Qt6 segfault candidates, analysis in
  `../../docs/keepassxc-qt6-crash.md`. Experimental, unwired,
  unbuilt; no dyld error was seen, so none is a proven cause.

- `0006`-`0010` missing-symbols batch 2026-12-30 (one rebuild): AppKit/Carbon/CoreServices/MobileGestalt/WebKit, see `../../docs/missing-symbols-batch.md` incl. excluded symbols that cannot safely stub.
