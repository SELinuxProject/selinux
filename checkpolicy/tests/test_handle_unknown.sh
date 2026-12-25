#!/bin/sh
set -eu

BASEDIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
CHECKPOLICY=${CHECKPOLICY:-"${BASEDIR}/../checkpolicy"}
OUTDIR=$(mktemp -d "${TMPDIR:-/tmp}/handle-unknown.XXXXXX")
trap 'rm -rf "$OUTDIR"' EXIT HUP INT TERM

# expect <setting> <binary policy> [<option>...]
# Convert a binary policy to CIL and check its handleunknown statement.
expect() {
    want=$1 input=$2
    shift 2
    "$CHECKPOLICY" -b -C "$@" -o "$OUTDIR/out.cil" "$input" > /dev/null
    if ! grep -qx "(handleunknown $want)" "$OUTDIR/out.cil"; then
        echo "FAIL checkpolicy -b -C $* $input: expected handleunknown $want" >&2
        exit 1
    fi
}

for setting in allow deny reject; do
    "$CHECKPOLICY" -U "$setting" -o "$OUTDIR/$setting.bin" \
        "$BASEDIR/policy_minimal.conf" > /dev/null
    expect "$setting" "$OUTDIR/$setting.bin"
done

# -U has to apply to a binary input as it does to a source one, and the
# setting of the input has to be kept when -U is not given.
count=0
for from in allow deny reject; do
    "$CHECKPOLICY" -b -o "$OUTDIR/copy.bin" "$OUTDIR/$from.bin" > /dev/null
    cmp "$OUTDIR/$from.bin" "$OUTDIR/copy.bin"
    count=$((count + 1))
    for to in allow deny reject; do
        expect "$to" "$OUTDIR/$from.bin" -U "$to"
        "$CHECKPOLICY" -b -U "$to" -o "$OUTDIR/rewritten.bin" \
            "$OUTDIR/$from.bin" > /dev/null
        cmp "$OUTDIR/$to.bin" "$OUTDIR/rewritten.bin"
        count=$((count + 1))
    done
done
printf 'PASS %s handle-unknown binary policy rewrites\n' "$count"
