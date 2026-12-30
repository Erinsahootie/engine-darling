#!/bin/sh
# package-bundled-libs.sh - build a Darling bundled-libs directory.
#
# Recipe: extract the exact library .debs Darling was built against
# with `dpkg-deb -x` (extraction only - never apt, never dpkg -i,
# nothing is installed), materialise the soname files flat into the
# output directory, and write a bundled-libs.manifest (schema 1, see
# src/bundled_pack.rs) recording per-file soname/package/version/
# license/sha256/size so the bundle's provenance is auditable.
#
# Dry-run is the default: without --apply this script writes nothing,
# creates nothing, and only prints the plan (plus a manifest preview
# when the staging tree is already populated). --apply performs the
# extraction + copies + manifest write.
#
# Soname symlinks inside a .deb (libfoo.so.1 -> libfoo.so.1.2.3) are
# materialised as real files with `cp -L`, so the bundle holds one
# real file per soname. Only same-directory relative symlink targets
# are accepted; absolute or ../ targets are refused as escapes.
#
# Usage:
#   package-bundled-libs.sh --staging DIR --out DIR \
#       --darling-version V --license SPDX [--apply] [--force] \
#       [--manifest FILE] [--package NAME --version VER] [DEB...]
#
#   With DEBs: each is extracted to STAGING/extract/<deb-name>/ and
#   its usr/lib/.../*.so* files are bundled; package/version come
#   from `dpkg-deb -f` unless --package/--version override them.
#   Without DEBs: STAGING itself is scanned (recursively) and must
#   contain only .so libraries; --package/--version are required
#   (unless --no-manifest).
#
# Exit status: 0 = plan printed / bundle written; 2 = usage or
# refusal (symlink escape, duplicate soname, non-.so file, unknown
# license, non-empty --out without --force, ...).
set -eu

apply=0
force=0
no_manifest=0
staging=
out=
darling_version=
license=
package=
version=
manifest_path=

usage() {
    echo "usage: $0 --staging DIR --out DIR --darling-version V --license SPDX [--apply] [--force] [--manifest FILE] [--package NAME --version VER] [--no-manifest] [DEB...]" >&2
}

while [ $# -gt 0 ]; do
    case $1 in
        --apply) apply=1; shift ;;
        --force) force=1; shift ;;
        --no-manifest) no_manifest=1; shift ;;
        --staging) [ $# -ge 2 ] || { usage; exit 2; }; staging=$2; shift 2 ;;
        --out) [ $# -ge 2 ] || { usage; exit 2; }; out=$2; shift 2 ;;
        --darling-version) [ $# -ge 2 ] || { usage; exit 2; }; darling_version=$2; shift 2 ;;
        --license) [ $# -ge 2 ] || { usage; exit 2; }; license=$2; shift 2 ;;
        --package) [ $# -ge 2 ] || { usage; exit 2; }; package=$2; shift 2 ;;
        --version) [ $# -ge 2 ] || { usage; exit 2; }; version=$2; shift 2 ;;
        --manifest) [ $# -ge 2 ] || { usage; exit 2; }; manifest_path=$2; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        --) shift; break ;;
        -*) echo "unknown option: $1" >&2; usage; exit 2 ;;
        *) break ;;
    esac
done
# Remaining "$@" are .deb paths.

tab=$(printf '\t')
die() { echo "refusing: $1" >&2; exit 2; }

[ -n "$staging" ] || { usage; exit 2; }
[ -n "$out" ] || { usage; exit 2; }
[ -n "$darling_version" ] || die "--darling-version is required (manifest provenance)"
case $darling_version in *' '*|*"$tab"*) die "darling-version must be one token" ;; esac
case $staging in /) die "--staging must not be /" ;; esac
case $out in /) die "--out must not be /" ;; esac

# License is required provenance unless the manifest is waived.
if [ "$no_manifest" -eq 0 ]; then
    case $license in
        ''|unknown|Unknown|UNKNOWN|none|None|NOASSERTION|n/a)
            die "--license SPDX is required (bundling without provenance is refused)" ;;
        *"$tab"*) die "license must not contain tabs" ;;
    esac
    if ! command -v sha256sum >/dev/null 2>&1; then
        if [ "$apply" -eq 1 ]; then
            die "sha256sum not available; cannot write manifest (or pass --no-manifest)"
        fi
        echo "warning: sha256sum not available; manifest hashes cannot be previewed" >&2
    fi
fi
if [ $# -eq 0 ] && [ "$no_manifest" -eq 0 ]; then
    [ -n "$package" ] || die "--package is required when staging without .debs"
    [ -n "$version" ] || die "--version is required when staging without .debs"
fi
case $package in *' '*|*"$tab"*) die "package must be one token" ;; esac
case $version in *' '*|*"$tab"*) die "version must be one token" ;; esac

# Staging/out overlap would let the bundle swallow its own inputs.
staging_norm=${staging%/}
out_norm=${out%/}
case "$out_norm/" in "$staging_norm/"*) die "--out must not be inside --staging" ;; esac
case "$staging_norm/" in "$out_norm/"*) die "--staging must not be inside --out" ;; esac

if [ $# -gt 0 ]; then
    command -v dpkg-deb >/dev/null 2>&1 || die "dpkg-deb not available (extraction recipe needs it)"
    for deb in "$@"; do
        [ -f "$deb" ] || die "not a file: $deb"
        case $deb in *.deb) ;; *) die "not a .deb: $deb" ;; esac
    done
fi

[ -n "$manifest_path" ] || manifest_path="$out/bundled-libs.manifest"

# is_soname NAME: <base>.so or <base>.so.N[.N...], bare filename only.
is_soname() {
    case $1 in
        ''|.*|-*|*/*|*' '*|*"$tab"*|*..*) return 1 ;;
    esac
    case $1 in
        *.so) return 0 ;;
        *.so.[0-9]*)
            _suffix=${1##*.so.}
            case $_suffix in
                ''|.*|*.|*..*|*[!0-9.]*) return 1 ;;
                *) return 0 ;;
            esac
            ;;
        *) return 1 ;;
    esac
}

manifest_header() {
    printf '# universal-darling-bundled-libs manifest\n'
    printf 'schema\t1\n'
    printf 'darling-version\t%s\n' "$darling_version"
}

# scan_root ROOT PACKAGE VERSION LIB_ONLY
#   LIB_ONLY=1: only */lib/*/*.so* candidates (extracted .deb tree).
#   LIB_ONLY=0: every file under ROOT is a candidate and non-.so
#               files are refused (pre-staged library tree).
# Prints copy plan lines; in apply mode copies and appends manifest
# lines; in dry-run prints a manifest preview after the plan lines.
scan_root() {
    _root=$1; _pkg=$2; _ver=$3; _lib_only=$4
    if [ "$_lib_only" -eq 1 ]; then
        find "$_root" -path '*/lib/*' \( -type f -o -type l \) -name '*.so*' | sort
    else
        find "$_root" \( -type f -o -type l \) | sort
    fi | {
        seen=' '
        count=0
        preview=
        while IFS= read -r file; do
            base=${file##*/}
            is_soname "$base" || die "non-.so file refused: $file"
            case $seen in
                *" $base "*) die "duplicate soname: $base" ;;
            esac
            seen="$seen$base "
            # Cross-.deb duplicate guard (seen above is per-scan):
            # a marker file in --out, removed on exit; if a crash
            # leaves it behind, bundle verification flags it as extra.
            if [ "$apply" -eq 1 ]; then
                if grep -qxF "$base" "$seen_file"; then
                    die "duplicate soname across inputs: $base"
                fi
                printf '%s\n' "$base" >> "$seen_file"
            fi
            if [ -L "$file" ]; then
                command -v readlink >/dev/null 2>&1 || die "readlink not available for symlink: $file"
                target=$(readlink "$file")
                case $target in
                    */*|'') die "symlink escape refused: $file -> $target" ;;
                esac
                is_soname "$target" || die "symlink target is not a soname: $file -> $target"
                [ -f "$file" ] || die "dangling symlink refused: $file -> $target"
            fi
            count=$((count + 1))
            if [ "$apply" -eq 1 ]; then
                echo "copy: $file -> $out/$base"
                cp -L "$file" "$out/$base"
                if [ "$no_manifest" -eq 0 ]; then
                    hash=$(sha256sum "$out/$base" | cut -d' ' -f1)
                    size=$(wc -c < "$out/$base" | tr -d ' ')
                    printf 'file\t%s\t%s\t%s\t%s\t%s\t%s\n' \
                        "$base" "$_pkg" "$_ver" "$license" "$hash" "$size" \
                        >> "$manifest_path"
                fi
            else
                echo "would copy: $file -> $out/$base"
                if [ "$no_manifest" -eq 0 ] && command -v sha256sum >/dev/null 2>&1; then
                    hash=$(sha256sum "$file" | cut -d' ' -f1)
                    size=$(wc -c < "$file" | tr -d ' ')
                    line=$(printf 'file\t%s\t%s\t%s\t%s\t%s\t%s' \
                        "$base" "$_pkg" "$_ver" "$license" "$hash" "$size")
                    preview="$preview$line
"
                fi
            fi
        done
        [ "$count" -gt 0 ] || die "no libraries found under $_root"
        if [ "$apply" -eq 0 ] && [ "$no_manifest" -eq 0 ] && [ -n "$preview" ]; then
            echo "manifest preview ($manifest_path):"
            manifest_header
            printf '%s' "$preview"
        fi
    }
}

if [ "$apply" -eq 1 ]; then
    echo "mode: apply"
else
    echo "mode: dry-run (no writes; pass --apply to execute)"
fi
echo "staging: $staging"
echo "out: $out"
echo "darling-version: $darling_version"

if [ "$apply" -eq 1 ]; then
    if [ -d "$out" ] && [ -n "$(ls -A "$out" 2>/dev/null)" ] && [ "$force" -eq 0 ]; then
        die "--out exists and is not empty: $out (pass --force to overwrite)"
    fi
    mkdir -p "$out"
    if [ "$no_manifest" -eq 0 ]; then
        manifest_header > "$manifest_path"
    fi
    seen_file="$out/.package-bundled-libs.seen.$$"
    : > "$seen_file"
    trap 'rm -f "$seen_file"' 0
fi

if [ $# -gt 0 ]; then
    for deb in "$@"; do
        deb_name=${deb##*/}
        deb_name=${deb_name%.deb}
        extract_dir="$staging/extract/$deb_name"
        pkg=$package
        ver=$version
        if [ -z "$pkg" ]; then pkg=$(dpkg-deb -f "$deb" Package); fi
        if [ -z "$ver" ]; then ver=$(dpkg-deb -f "$deb" Version); fi
        [ -n "$pkg" ] || die "no Package field in $deb (pass --package)"
        [ -n "$ver" ] || die "no Version field in $deb (pass --version)"
        if [ "$apply" -eq 1 ]; then
            if [ -d "$extract_dir" ] && [ -n "$(ls -A "$extract_dir" 2>/dev/null)" ] && [ "$force" -eq 0 ]; then
                die "extract dir exists and is not empty: $extract_dir (pass --force)"
            fi
            echo "extract: dpkg-deb -x $deb $extract_dir (package $pkg $ver)"
            mkdir -p "$extract_dir"
            dpkg-deb -x "$deb" "$extract_dir"
            scan_root "$extract_dir" "$pkg" "$ver" 1
        else
            echo "would extract: dpkg-deb -x $deb $extract_dir (package $pkg $ver)"
            echo "would copy: $extract_dir/**/lib/**/*.so* -> $out/ (flat, symlinks materialised)"
        fi
    done
    if [ "$apply" -eq 0 ] && [ "$no_manifest" -eq 0 ]; then
        echo "manifest preview ($manifest_path): hashes/sizes computed after extraction"
        manifest_header
    fi
else
    [ -d "$staging" ] || die "staging dir does not exist: $staging"
    scan_root "$staging" "$package" "$version" 0
fi

if [ "$apply" -eq 1 ] && [ "$no_manifest" -eq 0 ]; then
    echo "manifest written: $manifest_path"
fi
echo "done"
