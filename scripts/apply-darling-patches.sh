#!/bin/sh
# Apply Universal's local Darling patchset to a Darling checkout.
# No upstream, no fork: patches live in ../patches/darling (series order),
# this script applies/reverses them and stamps what was applied.
#
# Usage:
#   apply-darling-patches.sh [--list] [--check] [--all] <darling-checkout>
#   apply-darling-patches.sh --reverse <darling-checkout>
#
# Default applies only patches whose header says "Status: ready".
# --all also applies experimental patches (verify values/signatures
# first — see patches/darling/README.md). --check changes nothing.
# Refuses a dirty git tree so patches never mix with local edits.
set -eu

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
patch_dir="$script_dir/../patches/darling"
series="$patch_dir/series"
mode=apply
all=0
target=""

for arg in "$@"; do
	case "$arg" in
	--list) mode=list ;;
	--check) mode=check ;;
	--reverse) mode=reverse ;;
	--all) all=1 ;;
	-*) echo "unknown option: $arg" >&2; exit 2 ;;
	*) target=$arg ;;
	esac
done

[ -f "$series" ] || { echo "no series file: $series" >&2; exit 1; }

# Selected patches, in series order.
selected=""
while IFS= read -r line; do
	case "$line" in ''|'#'*) continue ;; esac
	patch=$line
	[ -f "$patch_dir/$patch" ] || { echo "series names missing patch: $patch" >&2; exit 1; }
	status=$(sed -n 's/^Status: //p' "$patch_dir/$patch" | head -n 1)
	subject=$(sed -n 's/^Subject: //p' "$patch_dir/$patch" | head -n 1)
	if [ "$mode" = list ]; then
		printf '%s\t%s\t%s\n' "$patch" "${status:-unknown}" "$subject"
		continue
	fi
	if [ "$all" = 1 ] || [ "$status" = ready ] || [ "$mode" = reverse ]; then
		selected="$selected $patch"
	else
		echo "skip (not ready, use --all): $patch [$status]"
	fi
done < "$series"
[ "$mode" = list ] && exit 0

[ -n "$target" ] || { echo "usage: $0 [--check|--reverse] [--all] <darling-checkout>" >&2; exit 2; }
[ -d "$target" ] || { echo "not a directory: $target" >&2; exit 1; }
target=$(CDPATH= cd -- "$target" && pwd)
stamp="$target/.universal-darling-patches"

hash_of() {
	if command -v sha256sum >/dev/null 2>&1; then
		sha256sum "$1" | cut -d' ' -f1
	else
		shasum -a 256 "$1" | cut -d' ' -f1
	fi
}

if [ "$mode" = reverse ]; then
	[ -f "$stamp" ] || { echo "no stamp, nothing recorded applied: $stamp" >&2; exit 1; }
	# Reverse in opposite order, only patches recorded in the stamp.
	rev=""
	for patch in $selected; do rev="$patch $rev"; done
	for patch in $rev; do
		if grep -q " $patch\$" "$stamp"; then
			echo "reverse: $patch"
			git -C "$target" apply --reverse "$patch_dir/$patch"
		fi
	done
	rm -f "$stamp"
	echo "patchset reversed; stamp removed"
	exit 0
fi

if [ -f "$stamp" ]; then
	echo "refusing: stamp exists, patchset already applied (use --reverse first): $stamp" >&2
	exit 1
fi
# Refuse to mix patches into a dirty tree (stamp file excluded).
if git -C "$target" rev-parse --git-dir >/dev/null 2>&1; then
	dirty=$(git -C "$target" status --porcelain -- . ':(exclude).universal-darling-patches')
	if [ -n "$dirty" ]; then
		echo "refusing: dirty Darling tree (commit/stash first):" >&2
		echo "$dirty" >&2
		exit 1
	fi
fi

# Check every patch before applying any: all-or-nothing.
for patch in $selected; do
	git -C "$target" apply --check "$patch_dir/$patch" || {
		echo "does not apply cleanly: $patch (base drift? rebase the patch)" >&2
		exit 1
	}
	echo "check ok: $patch"
done
[ "$mode" = check ] && { echo "check only; nothing applied"; exit 0; }

: > "$stamp.tmp"
for patch in $selected; do
	git -C "$target" apply "$patch_dir/$patch"
	printf '%s %s\n' "$(hash_of "$patch_dir/$patch")" "$patch" >> "$stamp.tmp"
	echo "applied: $patch"
done
mv "$stamp.tmp" "$stamp"
echo "done; stamp: $stamp"
echo "next: wire any new stub sources into their framework CMakeLists (see patch headers), then build Darling as usual"
