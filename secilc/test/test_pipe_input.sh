#!/bin/sh
#
# fstat(2) gives a size of 0 for a pipe, however much data is waiting in it.
# CIL input that arrives through a pipe has to be read like any other file
# and must not be mistaken for an empty one.
#
set -eu

BASEDIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
SECILC=${SECILC:-"${BASEDIR}/../secilc"}
SECILCHECK=${SECILCHECK:-"${BASEDIR}/../secilcheck"}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT HUP INT TERM

compile() {
    output=$1
    shift
    "$SECILC" -f /dev/null -o "$tmp/$output" "$BASEDIR/minimum.cil" "$@"
}

fail() {
    echo "FAIL: $*" >&2
    exit 1
}

# A module too big for the first read buffer and for what a pipe can hold
seq -f '(type OTHER%g)' 10000 > "$tmp/module.cil"
echo '(neverallow TYPE self (CLASS (PERM)))' > "$tmp/rules.cil"
: > "$tmp/empty.cil"

compile policy.bin

# Reference: a regular file on stdin changes the policy and trips the check.
compile module.bin /dev/stdin < "$tmp/module.cil"
if cmp -s "$tmp/policy.bin" "$tmp/module.bin"; then
    fail 'secilc skipped a module in a regular file'
fi
if "$SECILCHECK" "$tmp/policy.bin" /dev/stdin < "$tmp/rules.cil" 2> "$tmp/error"; then
    fail 'secilcheck missed a violation in a regular file'
fi
grep -qF 'There was a neverallow violation' "$tmp/error"

# The same input through a pipe must behave in the same way.
cat "$tmp/module.cil" | compile pipe.bin /dev/stdin
if ! cmp -s "$tmp/module.bin" "$tmp/pipe.bin"; then
    fail 'secilc skipped a module in a pipe'
fi
if cat "$tmp/rules.cil" | "$SECILCHECK" "$tmp/policy.bin" /dev/stdin 2> "$tmp/error"; then
    fail 'secilcheck missed a violation in a pipe'
fi
grep -qF 'There was a neverallow violation' "$tmp/error"

# Input without any data stays valid and leaves the policy alone.
for empty in "$tmp/empty.cil" /dev/null /dev/stdin; do
    : | compile empty.bin "$empty"
    cmp "$tmp/policy.bin" "$tmp/empty.bin"
    : | "$SECILCHECK" "$tmp/policy.bin" "$empty"
done

echo 'PASS pipe input'
