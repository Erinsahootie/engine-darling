#!/bin/sh
# check-darling-host.sh - read-only host check for Darling GUI runs.
#
# Reports, as JSON on stdout: Darling presence/version, display/session
# environment, ffmpeg/jpeg sonames visible to the dynamic linker, and
# whether a bundled-libs directory (pinned sonames, see
# docs/darling-gui-compat.md) exists and what it holds.
#
# Read-only by construction: no apt, no install, no mkdir, no writes,
# and never `darling shell` (that would create/populate a prefix).
# The only executions are `darling --version` (timeout-guarded, first
# line only), `ffmpeg -version` (first line only), `ldconfig -p`
# (cache read) and `uname`.
#
# Usage:
#   check-darling-host.sh [--bundled-libs DIR] [--strict]
#   UNIVERSAL_DARLING_BUNDLED_LIBS=DIR check-darling-host.sh
#
# Exit status: 0 = check completed (readiness is in the JSON);
# with --strict, 1 = not gui_ready. 2 = usage error.
set -u

bundled_libs=${UNIVERSAL_DARLING_BUNDLED_LIBS:-}
strict=0
while [ $# -gt 0 ]; do
    case $1 in
        --bundled-libs)
            [ $# -ge 2 ] || { echo "usage: $0 [--bundled-libs DIR] [--strict]" >&2; exit 2; }
            bundled_libs=$2; shift 2 ;;
        --strict) strict=1; shift ;;
        -h|--help)
            echo "usage: $0 [--bundled-libs DIR] [--strict]" >&2; exit 0 ;;
        *) echo "usage: $0 [--bundled-libs DIR] [--strict]" >&2; exit 2 ;;
    esac
done

# --- JSON helpers -----------------------------------------------------------
# Escape a string for JSON: backslash, quote, and control chars we can
# plausibly meet (tab/CR/LF become spaces; values here are paths/versions).
json_escape() {
    printf '%s' "$1" | tr '\t\r\n' '   ' | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g'
}
# json_str VALUE -> "escaped" ; json_or_null VALUE -> "escaped" or null
json_str() { printf '"%s"' "$(json_escape "$1")"; }
json_or_null() {
    if [ -n "$1" ]; then json_str "$1"; else printf 'null'; fi
}
bool() { if [ "$1" -eq 0 ]; then printf 'true'; else printf 'false'; fi; }
# first_line: stdin -> first line, trimmed of trailing CR
first_line() { IFS= read -r _fl || true; printf '%s' "${_fl:-}" | tr -d '\r'; }

# --- Darling presence (PATH, then known install dirs; mirrors the crate) ----
darling_bin=$(command -v darling 2>/dev/null || true)
darling_shell_bin=$(command -v darling-shell 2>/dev/null || true)
for _dir in /opt/darling/bin /usr/local/bin /usr/bin /bin /opt/local/bin \
            "${HOME:-/nonexistent}/.local/bin"; do
    [ -z "$darling_bin" ] && [ -x "$_dir/darling" ] && darling_bin="$_dir/darling"
    [ -z "$darling_shell_bin" ] && [ -x "$_dir/darling-shell" ] && \
        darling_shell_bin="$_dir/darling-shell"
done

darling_version=
if [ -n "$darling_bin" ]; then
    # --version only; never a subcommand that starts the container.
    if command -v timeout >/dev/null 2>&1; then
        darling_version=$(timeout 3 "$darling_bin" --version 2>/dev/null | first_line)
    else
        darling_version=$("$darling_bin" --version 2>/dev/null | first_line)
    fi
fi
# Prefix existence is a stat only; report, never create.
dprefix=${DPREFIX:-${HOME:-}/.darling}
[ -d "$dprefix" ]; dprefix_exists=$?

# --- Display / session ------------------------------------------------------
display=${DISPLAY:-}
wayland_display=${WAYLAND_DISPLAY:-}
session_type=${XDG_SESSION_TYPE:-}
[ -n "${XAUTHORITY:-}" ] && [ -f "${XAUTHORITY:-}" ]; xauthority_ok=$?
[ -n "${XDG_RUNTIME_DIR:-}" ] && [ -d "${XDG_RUNTIME_DIR:-}" ]; runtime_dir_ok=$?
if [ -n "$display" ] || [ -n "$wayland_display" ]; then
    display_present=0
else
    display_present=1
fi

# --- ffmpeg / jpeg sonames via the linker cache -----------------------------
ldcache=
if command -v ldconfig >/dev/null 2>&1; then
    ldcache=$(ldconfig -p 2>/dev/null || true)
fi
# soname_of LIBBASE -> "libBASE.so.N => /path" fields, or empty.
# Prints: <soname><TAB><path>
soname_of() {
    printf '%s\n' "$ldcache" | awk -v lib="$1" '
        $1 ~ ("^" lib "\\.so\\.[0-9]+$") && !found {
            print $1 "\t" $NF; found = 1
        }'
}
ffmpeg_bin=$(command -v ffmpeg 2>/dev/null || true)
ffmpeg_version=
if [ -n "$ffmpeg_bin" ]; then
    ffmpeg_version=$("$ffmpeg_bin" -version 2>/dev/null | first_line)
fi

sonames_json=
sonames_found=0
sonames_total=0
for _lib in libavcodec libavformat libavutil libavfilter libswscale \
            libswresample libjpeg libturbojpeg; do
    sonames_total=$((sonames_total + 1))
    _hit=$(soname_of "$_lib")
    _soname=$(printf '%s' "$_hit" | cut -f1)
    _path=$(printf '%s' "$_hit" | cut -f2)
    [ -n "$_soname" ] && sonames_found=$((sonames_found + 1))
    [ -n "$sonames_json" ] && sonames_json="$sonames_json,"
    sonames_json="$sonames_json
      $(json_str "$_lib"): {\"soname\": $(json_or_null "$_soname"), \"path\": $(json_or_null "$_path")}"
done

# --- Bundled-libs directory -------------------------------------------------
# Explicit dir wins; otherwise first existing default candidate.
bundled_source=none
if [ -n "$bundled_libs" ]; then
    bundled_source=explicit
else
    for _cand in "${HOME:-/nonexistent}/.universal/darling/bundled-libs" \
                 /opt/universal/darling/bundled-libs \
                 /opt/darling/bundled-libs; do
        if [ -d "$_cand" ]; then
            bundled_libs=$_cand; bundled_source=default; break
        fi
    done
fi
[ -n "$bundled_libs" ] && [ -d "$bundled_libs" ]; bundled_exists=$?
bundled_count=0
bundled_names_json=
if [ "$bundled_exists" -eq 0 ]; then
    for _f in "$bundled_libs"/*.so "$bundled_libs"/*.so.*; do
        [ -e "$_f" ] || [ -L "$_f" ] || continue
        bundled_count=$((bundled_count + 1))
        [ -n "$bundled_names_json" ] && bundled_names_json="$bundled_names_json, "
        bundled_names_json="$bundled_names_json$(json_str "${_f##*/}")"
    done
fi

# --- Verdict (presence only; proves nothing about any given app) ------------
reasons_json=
add_reason() {
    [ -n "$reasons_json" ] && reasons_json="$reasons_json, "
    reasons_json="$reasons_json$(json_str "$1")"
}
[ -z "$darling_bin" ] && add_reason "darling not found on PATH or in known install dirs"
[ "$display_present" -ne 0 ] && add_reason "no DISPLAY or WAYLAND_DISPLAY in environment"
[ "$sonames_found" -eq 0 ] && add_reason "no ffmpeg/jpeg sonames in linker cache"
if [ -z "$reasons_json" ]; then gui_ready=0; else gui_ready=1; fi

# --- Emit -------------------------------------------------------------------
printf '{\n'
printf '  "check": "darling-host",\n'
printf '  "read_only": true,\n'
printf '  "host": {"os": %s, "arch": %s, "kernel": %s},\n' \
    "$(json_str "$(uname -s 2>/dev/null)")" \
    "$(json_str "$(uname -m 2>/dev/null)")" \
    "$(json_str "$(uname -r 2>/dev/null)")"
printf '  "darling": {"found": %s, "path": %s, "version": %s, "darling_shell_path": %s, "prefix": %s, "prefix_exists": %s},\n' \
    "$(bool "$([ -n "$darling_bin" ]; echo $?)")" \
    "$(json_or_null "$darling_bin")" \
    "$(json_or_null "$darling_version")" \
    "$(json_or_null "$darling_shell_bin")" \
    "$(json_str "$dprefix")" \
    "$(bool "$dprefix_exists")"
printf '  "display": {"present": %s, "DISPLAY": %s, "WAYLAND_DISPLAY": %s, "XDG_SESSION_TYPE": %s, "xauthority_file_ok": %s, "xdg_runtime_dir_ok": %s},\n' \
    "$(bool "$display_present")" \
    "$(json_or_null "$display")" \
    "$(json_or_null "$wayland_display")" \
    "$(json_or_null "$session_type")" \
    "$(bool "$xauthority_ok")" \
    "$(bool "$runtime_dir_ok")"
printf '  "ffmpeg": {"path": %s, "version": %s},\n' \
    "$(json_or_null "$ffmpeg_bin")" \
    "$(json_or_null "$ffmpeg_version")"
printf '  "sonames": {%s\n  },\n' "$sonames_json"
printf '  "sonames_found": %s,\n' "$sonames_found"
printf '  "sonames_total": %s,\n' "$sonames_total"
printf '  "bundled_libs": {"dir": %s, "source": %s, "exists": %s, "so_count": %s, "so_names": [%s]},\n' \
    "$(json_or_null "$bundled_libs")" \
    "$(json_str "$bundled_source")" \
    "$(bool "$bundled_exists")" \
    "$bundled_count" \
    "$bundled_names_json"
printf '  "gui_ready": %s,\n' "$(bool "$gui_ready")"
printf '  "not_ready_reasons": [%s]\n' "$reasons_json"
printf '}\n'

if [ "$strict" -eq 1 ] && [ "$gui_ready" -ne 0 ]; then
    exit 1
fi
exit 0
