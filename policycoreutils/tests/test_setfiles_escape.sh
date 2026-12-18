#!/bin/sh
#
# setfiles and restorecon report the files they find, and a file name can hold
# newlines and escape sequences. Each message has to stay on one line, with
# the control characters of the name written as \ooo, so that the owner of a
# file cannot add lines of their own to the output or send an escape sequence
# to the terminal.
#
# Runs with -n (no labels are changed), so neither root nor SELinux is needed.
# With SELinux enabled, setfiles reports nothing to relabel on a file system
# without labels, and checks the contexts against the policy of the host. The
# test is skipped where setfiles is verified to be limited by that.
#
set -eu

# The libselinux that setfiles is tested with may be built with sanitizers,
# which the system utilities used below cannot load: keep it to setfiles.
SETFILES_LIBRARY_PATH=${LD_LIBRARY_PATH:-}
unset LD_LIBRARY_PATH

BASEDIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
# shellcheck source=setfiles_probe.sh
. "$BASEDIR/setfiles_probe.sh"
SETFILES=${SETFILES:-"${BASEDIR}/../setfiles/setfiles"}
OUTDIR=$(mktemp -d "${TMPDIR:-/tmp}/setfiles-escape.XXXXXX")
trap 'rm -rf "$OUTDIR"' EXIT HUP INT TERM
OUTDIR=$(CDPATH= cd -- "$OUTDIR" && pwd -P)

NL='
'
ESC=$(printf '\033')
ETC=system_u:object_r:etc_t:s0
ROOT=system_u:object_r:root_t:s0

fail() {
    cat "$OUTDIR/output" "$OUTDIR/errors"
    echo "FAIL: $1" >&2
    exit 1
}

mkdir -p "$OUTDIR/tree/sub"
printf '%s(/.*)?\t%s\n%s/sub(/.*)?\t%s\n' "$OUTDIR/tree" "$ETC" \
    "$OUTDIR/tree" "$ROOT" > "$OUTDIR/file_contexts"

probe_setfiles "$ETC" "$OUTDIR/tree" \
    env LD_LIBRARY_PATH="$SETFILES_LIBRARY_PATH" "$SETFILES" -n -F -v \
    "$OUTDIR/file_contexts" "$OUTDIR/tree"

# A name that goes on with a line of its own, one with an escape sequence, and
# a second name for a file of the other context, which setfiles warns about.
: > "$OUTDIR/tree/a from x to y${NL}Would relabel b"
: > "$OUTDIR/tree/${ESC}[31mred"
: > "$OUTDIR/tree/sub/file"
ln "$OUTDIR/tree/sub/file" "$OUTDIR/tree/link${NL}setfiles: forged message"

LD_LIBRARY_PATH="$SETFILES_LIBRARY_PATH" "$SETFILES" -n -F -v \
    "$OUTDIR/file_contexts" "$OUTDIR/tree" > "$OUTDIR/output" \
    2> "$OUTDIR/errors" || fail "setfiles failed"

# tree, sub, the two files with one name and the file with two names, which is
# reported once: one line each, and no other line
[ "$(wc -l < "$OUTDIR/output")" -eq 5 ] ||
    fail "setfiles does not report 5 files on 5 lines"
if grep -v "^Would relabel $OUTDIR/tree.* from .* to system_u:object_r:[a-z]*_t:s0\$" \
    "$OUTDIR/output"; then
    fail "a line of the output is not a report of setfiles"
fi
grep -qF "Would relabel $OUTDIR/tree/a from x to y\\012Would relabel b from " \
    "$OUTDIR/output" || fail "the newline of a name is not written as \\012"
grep -qF "Would relabel $OUTDIR/tree/\\033[31mred from " "$OUTDIR/output" ||
    fail "the escape character of a name is not written as \\033"

[ "$(wc -l < "$OUTDIR/errors")" -eq 1 ] ||
    fail "setfiles does not write 1 message on 1 line"
grep -q "conflicting specifications for .*\\\\012setfiles: forged message" \
    "$OUTDIR/errors" || fail "the newline of a name is not written as \\012"

if cat "$OUTDIR/output" "$OUTDIR/errors" | grep -q "$ESC"; then
    fail "an escape character is written as it is"
fi

echo "PASS: file names with control characters stay on the line of their message"
