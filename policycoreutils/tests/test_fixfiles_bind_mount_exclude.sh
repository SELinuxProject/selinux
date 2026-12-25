#!/bin/bash
#
# fixfiles -M relabels every file system through a bind mount below a
# temporary directory.  Check that a directory from fixfiles_exclude_dirs
# is skipped there as it is without -M, and that its siblings are not.
#
# fixfiles has the locations of its configuration and of setfiles built in
# and relabels all mounted file systems, so this runs only its
# fix_labels_on_mountpoint(), the way restore() does, on a scratch tree and
# with the setfiles of this build.  setfiles is given -n and changes no
# label.  The bind mount needs root; the test is skipped otherwise.
#

set -u

BASEDIR=$(dirname -- "$0")
FIXFILES=${FIXFILES:-${BASEDIR}/../scripts/fixfiles}
SETFILES=${SETFILES:-${BASEDIR}/../setfiles/setfiles}

if [ "$(id -u)" != 0 ] || ! unshare -m true 2>/dev/null; then
	echo "SKIP: fixfiles -M needs root and a private mount namespace"
	exit 0
fi

tmp=$(mktemp -d "${TMPDIR:-/tmp}/fixfiles-bind-mount-exclude.XXXXXX") || exit 1
trap 'rm -rf "$tmp"' EXIT

fail() {
	echo "FAIL: $*" >&2
	exit 1
}

# One file system to relabel, with one excluded directory in it and one
# excluded directory outside of it.
mkdir -p "$tmp/fs/excluded/sub" "$tmp/fs/included" "$tmp/elsewhere" "$tmp/root"
# Names that a shell would split, or replace by the name of a sibling.
mkdir -p "$tmp/fs/private[1]/keep" "$tmp/fs/private1/peer" \
	"$tmp/fs/with space/keep" "$tmp/fs/with/peer"

. "$BASEDIR/setfiles_probe.sh"

if ! context=$(distinct_context "$tmp/fs/included"); then
	echo "SKIP: found no valid context that differs from that of $tmp/fs/included"
	exit 0
fi
printf '/.*\t%s\n' "$context" > "$tmp/file_contexts"

# A file system without labels gives setfiles nothing to report.
probe_setfiles "$context" "$tmp/fs/included" \
	"$SETFILES" -n -F -v "$tmp/file_contexts" "$tmp/fs"

for name in escape_pattern fix_labels_on_mountpoint; do
	eval "$(sed -n "/^$name() {\$/,/^}\$/p" "$FIXFILES")"
	type "$name" > /dev/null 2>&1 || fail "$name not found in $FIXFILES"
	export -f "${name?}"
done

# What restore() exports.
VERBOSE=-v
FORCEFLAG=-F
DIGESTFLAG=
THREADS=
SPECFILE="$tmp/file_contexts"
TMP_MOUNT="$tmp/root"
m="$tmp/fs"
export SETFILES VERBOSE FORCEFLAG DIGESTFLAG THREADS SPECFILE TMP_MOUNT m

out=$(unshare -m bash -c 'fix_labels_on_mountpoint "$@"' bash \
	/ "$tmp/elsewhere" "$tmp/fs/excluded" "$tmp/fs/private[1]" \
	"$tmp/fs/with space" -- -n 2>&1) ||
	fail "fix_labels_on_mountpoint failed: $out"
echo "$out"

echo "$out" | grep -F "Would relabel ${TMP_MOUNT}${m}/included " > /dev/null ||
	fail "the file system was not examined"
echo "$out" | grep -F "${m}/excluded" > /dev/null &&
	fail "the excluded directory was examined"
for name in private1/peer with/peer; do
	echo "$out" | grep -F "Would relabel ${TMP_MOUNT}${m}/$name " > /dev/null ||
		fail "$name, which is not excluded, was not examined"
done
echo "$out" | grep -F "/keep" > /dev/null &&
	fail "an excluded directory was examined: its name was not taken literally"
echo "$out" | grep -F "exclude path" > /dev/null &&
	fail "an exclude from another file system was passed to setfiles"

echo "PASS: fixfiles -M skips the excluded directories"
