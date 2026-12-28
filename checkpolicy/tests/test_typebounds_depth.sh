#!/bin/sh
set -eu

# libsepol refuses to read a policy in which the bounds of types loop or
# are more than three types deep.  checkpolicy and checkmodule have to
# refuse to compile one, and not write what cannot be read or leave it to
# the validation of their own output.

BASEDIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
CHECKPOLICY=${CHECKPOLICY:-"${BASEDIR}/../checkpolicy"}
CHECKMODULE=${CHECKMODULE:-"${BASEDIR}/../checkmodule"}
OUTDIR=$(mktemp -d "${TMPDIR:-/tmp}/typebounds-depth.XXXXXX")
trap 'rm -rf "$OUTDIR"' EXIT HUP INT TERM

fail() {
    echo "FAIL: $*" >&2
    exit 1
}

# write_policy KIND STATEMENTS...
# KIND is "base" for policy.conf or "module" for test.te.
write_policy() {
    kind=$1
    shift
    if [ "$kind" = module ]; then
        printf '%s\n' 'module test 1.0;' \
            'require { class file { read write }; }'
    else
        printf '%s\n' 'class file' 'sid kernel' 'class file { read write }'
    fi
    printf '%s\n' 'type a_t;' 'type b_t;' 'type c_t;' 'type d_t;' 'type e_t;' \
        "$@" \
        'allow a_t self:file { read write };'
    if [ "$kind" = base ]; then
        printf '%s\n' 'role test_r;' \
            'role test_r types { a_t b_t c_t d_t e_t };' \
            'user system_u roles test_r;' \
            'sid kernel system_u:test_r:a_t'
    fi
}

# refused TOOL DESCRIPTION COMMAND...
refused() {
    tool=$1
    what=$2
    shift 2
    if "$@" 2> "$OUTDIR/error"; then
        fail "$tool accepted $what"
    fi
    grep -q 'too deep or looped bounds' "$OUTDIR/error" ||
        fail "$tool: unexpected error for $what"
    if grep -q 'validation of policydb failed' "$OUTDIR/error"; then
        fail "$tool compiled $what"
    fi
}

count=0

# Three types above d_t are as deep as the kernel accepts.
chain='typebounds a_t b_t; typebounds b_t c_t; typebounds c_t d_t;'
write_policy base "$chain" > "$OUTDIR/policy.conf"
"$CHECKPOLICY" -o "$OUTDIR/policy.bin" "$OUTDIR/policy.conf"
"$CHECKPOLICY" -b -F -o "$OUTDIR/output.conf" "$OUTDIR/policy.bin"
grep -qx 'typebounds c_t d_t;' "$OUTDIR/output.conf" ||
    fail "no bound on d_t in the kernel policy"
"$CHECKMODULE" -o "$OUTDIR/base.mod" "$OUTDIR/policy.conf"
write_policy module "$chain" > "$OUTDIR/test.te"
"$CHECKMODULE" -m -o "$OUTDIR/test.mod" "$OUTDIR/test.te"
count=$((count + 1))

# A type that bounds itself, by a statement or by the name of a type whose
# parent is its own alias, two types that bound each other, and a fourth
# type above e_t.
for bounds in \
    'typebounds b_t b_t;' \
    'type s.child_t alias s;' \
    'typebounds b_t c_t; typebounds c_t b_t;' \
    "$chain typebounds d_t e_t;" \
    "typebounds d_t e_t; $chain"; do
    write_policy base "$bounds" > "$OUTDIR/policy.conf"
    refused checkpolicy "$bounds" \
        "$CHECKPOLICY" -o "$OUTDIR/policy.bin" "$OUTDIR/policy.conf"
    refused "checkmodule (base)" "$bounds" \
        "$CHECKMODULE" -o "$OUTDIR/base.mod" "$OUTDIR/policy.conf"

    write_policy module "$bounds" > "$OUTDIR/test.te"
    refused checkmodule "$bounds" \
        "$CHECKMODULE" -m -o "$OUTDIR/test.mod" "$OUTDIR/test.te"
    count=$((count + 1))
done

# The bounds of an optional block count with those of the global block and
# with those of another optional block.
for bounds in \
    'typebounds b_t c_t; optional { require { class file read; } typebounds c_t b_t; }' \
    'optional { require { class file read; } typebounds b_t c_t; } optional { require { class file write; } typebounds c_t b_t; }' \
    "$chain optional { require { class file read; } typebounds d_t e_t; }"; do
    write_policy base "$bounds" > "$OUTDIR/policy.conf"
    refused checkpolicy "$bounds" \
        "$CHECKPOLICY" -o "$OUTDIR/policy.bin" "$OUTDIR/policy.conf"
    count=$((count + 1))
done

printf 'PASS %s typebounds depth cases\n' "$count"
