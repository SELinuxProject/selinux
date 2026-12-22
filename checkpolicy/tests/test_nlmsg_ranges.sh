#!/bin/sh
set -eu

BASEDIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
CHECKPOLICY=${CHECKPOLICY:-"${BASEDIR}/../checkpolicy"}
OUTDIR=$(mktemp -d "${TMPDIR:-/tmp}/nlmsg-ranges.XXXXXX")
trap 'rm -rf "$OUTDIR"' EXIT HUP INT TERM

# An nlmsg range that covers more than two blocks of 256 values has every
# value of the blocks in between as well.

# A policy with the given rules for test_t.
write_policy() {
    {
        printf '%s\n' 'class netlink_audit_socket' 'sid kernel' \
            'class netlink_audit_socket { nlmsg }' 'policycap netlink_xperm;' \
            'bool b true;' 'type test_t;' \
            'allow test_t self:netlink_audit_socket nlmsg;'
        printf '%s\n' "$@"
        printf '%s\n' 'role test_r;' 'role test_r types test_t;' \
            'user system_u roles test_r;' 'sid kernel system_u:test_r:test_t'
    } > "$OUTDIR/policy.conf"
}

# The rule of the given kind compiles to the given ranges, one per block.
compiled() {
    kind=$1
    range=$2
    shift 2
    write_policy \
        "$PREFIX $kind test_t self:netlink_audit_socket nlmsg $range; $SUFFIX"
    "$CHECKPOLICY" -o "$OUTDIR/policy.bin" "$OUTDIR/policy.conf"
    "$CHECKPOLICY" -b -F -o "$OUTDIR/roundtrip.conf" "$OUTDIR/policy.bin"
    sed -n "s/^ *$kind test_t self:netlink_audit_socket nlmsg { \(.*\) };/\1/p" \
        "$OUTDIR/roundtrip.conf" | LC_ALL=C sort > "$OUTDIR/actual"
    printf '%s\n' "$@" | LC_ALL=C sort > "$OUTDIR/expected"
    if ! cmp -s "$OUTDIR/expected" "$OUTDIR/actual"; then
        printf 'FAIL: %s nlmsg %s was compiled to:\n' "$kind" "$range" >&2
        cat "$OUTDIR/actual" >&2
        exit 1
    fi
}

# A neverallowxperm rule for the range is, or is not, violated by an
# allowxperm rule for each of the values.
count=0
neverallow() {
    range=$1
    expected=$2
    shift 2
    for value; do
        write_policy \
            "allowxperm test_t self:netlink_audit_socket nlmsg $value;" \
            "neverallowxperm test_t self:netlink_audit_socket nlmsg $range;"
        if "$CHECKPOLICY" -o "$OUTDIR/policy.bin" "$OUTDIR/policy.conf" \
            > "$OUTDIR/output" 2>&1; then
            result=accepted
        elif grep -q 'neverallowxperm on line .* violated by' \
            "$OUTDIR/output"; then
            result=rejected
        else
            result=failed
        fi
        if [ "$result" != "$expected" ]; then
            printf 'FAIL: %s, not %s: allowxperm nlmsg %s with neverallowxperm nlmsg %s\n' \
                "$result" "$expected" "$value" "$range" >&2
            cat "$OUTDIR/output" >&2
            exit 1
        fi
        count=$((count + 1))
    done
}

PREFIX=
SUFFIX=
for kind in allowxperm auditallowxperm dontauditxperm; do
    compiled "$kind" '{ 0x0-0x44b }' 0x0-0xff 0x100-0x1ff 0x200-0x2ff \
        0x300-0x3ff 0x400-0x44b
    compiled "$kind" '{ 0x3e8-0xbb7 }' 0x3e8-0x3ff 0x400-0x4ff 0x500-0x5ff \
        0x600-0x6ff 0x700-0x7ff 0x800-0x8ff 0x900-0x9ff 0xa00-0xaff \
        0xb00-0xbb7
    compiled "$kind" '{ 0x10 0x1f0-0x310 0x312 }' 0x10 0x1f0-0x1ff \
        0x200-0x2ff '0x300-0x310 0x312'
    # Up to two blocks, which have always been whole
    compiled "$kind" '{ 0x1f0-0x210 }' 0x1f0-0x1ff 0x200-0x210
    compiled "$kind" '~{ 0x0-0xfbff 0xfe01-0xffff }' 0xfc00-0xfcff \
        0xfd00-0xfdff 0xfe00
done

neverallow '{ 0x0-0x44b }' rejected 0x0 0xff 0x100 0x3e9 0x3ff 0x400 0x44b
neverallow '{ 0x0-0x44b }' accepted 0x44c 0xffff
neverallow '{ 0x1ff-0x3ff }' rejected 0x1ff 0x200 0x2ff 0x300 0x3ff
neverallow '{ 0x1ff-0x3ff }' accepted 0x1fe 0x400
neverallow '{ 0x10 0x1f0-0x310 0xfe80-0xffff }' rejected 0x10 0x2aa 0xfe80 \
    0xff00 0xffff
neverallow '{ 0x10 0x1f0-0x310 0xfe80-0xffff }' accepted 0x11 0x1ef 0x311 \
    0xfe7f
neverallow '~0x10' rejected 0x0 0xf 0x11 0xff 0x100 0x1234 0xfeff 0xff00 \
    0xffff
neverallow '~0x10' accepted 0x10
neverallow '~{ 0x100-0xfeff }' rejected 0x0 0xff 0xff00 0xffff
neverallow '~{ 0x100-0xfeff }' accepted 0x100 0x1234 0xfeff
# The wide range is the allowed one.
neverallow 0x3e9 rejected '{ 0x0-0x44b }' '~0x10'
neverallow 0x44c accepted '{ 0x0-0x44b }'

# In a conditional as well
PREFIX='if (b) {'
SUFFIX='}'
compiled allowxperm '{ 0x0-0x44b }' 0x0-0xff 0x100-0x1ff 0x200-0x2ff \
    0x300-0x3ff 0x400-0x44b
PREFIX='if (b) { } else {'
compiled allowxperm '~{ 0x0-0xfbff 0xfe01-0xffff }' 0xfc00-0xfcff \
    0xfd00-0xfdff 0xfe00

printf 'nlmsg ranges: %s neverallowxperm checks passed\n' "$count"
