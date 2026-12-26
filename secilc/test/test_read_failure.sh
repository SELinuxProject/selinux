#!/bin/sh
set -eu

BASEDIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT HUP INT TERM

# A directory and an empty file can both be opened and stat'ed but not read.
: > "$tmp/empty.cil"

for prog in secil2conf secil2tree; do
    "$BASEDIR/../$prog" -o "$tmp/$prog.out" "$BASEDIR/minimum.cil"
    for input in "$tmp" "$tmp/empty.cil"; do
        if "$BASEDIR/../$prog" -o "$tmp/$prog.out" "$BASEDIR/minimum.cil" \
            "$input" 2> "$tmp/error"; then
            echo "$prog: unexpected success reading $input" >&2
            exit 1
        fi
        grep -q 'Failure reading file' "$tmp/error"
    done
done
echo 'PASS secil2conf and secil2tree fail on unreadable input'
