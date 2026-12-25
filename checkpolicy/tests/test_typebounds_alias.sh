#!/bin/sh
set -eu

# A typebounds statement that names the bounded type through one of its
# aliases has to bound the type itself, like the same statement with the
# name of the type does.

BASEDIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
CHECKPOLICY=${CHECKPOLICY:-"${BASEDIR}/../checkpolicy"}
CHECKMODULE=${CHECKMODULE:-"${BASEDIR}/../checkmodule"}
OUTDIR=$(mktemp -d "${TMPDIR:-/tmp}/typebounds-alias.XXXXXX")
trap 'rm -rf "$OUTDIR"' EXIT HUP INT TERM

fail() {
    echo "FAIL: $*" >&2
    exit 1
}

# write_policy KIND REQUIRES STATEMENTS...
# KIND is "base" for policy.conf or "module" for test.te; REQUIRES is added
# to the require block of the module.
write_policy() {
    kind=$1
    requires=$2
    shift 2
    if [ "$kind" = module ]; then
        printf '%s\n' 'module test 1.0;' \
            "require { class file { read write }; $requires }"
    else
        printf '%s\n' 'class file' 'sid kernel' 'class file { read write }'
    fi
    printf '%s\n' 'type parent_t;' 'type other_t;' \
        'type child_t alias child_alias_t;' \
        "$@" \
        'allow parent_t self:file { read write };' \
        'allow child_t self:file read;'
    if [ "$kind" = base ]; then
        printf '%s\n' 'role test_r;' \
            'role test_r types { parent_t other_t child_t };' \
            'user system_u roles test_r;' \
            'sid kernel system_u:test_r:parent_t'
    fi
}

count=0

# The bound has to be on child_t in every output format.
for variant in name alias optional; do
    case $variant in
        name) bounds='typebounds parent_t child_t;' ;;
        alias) bounds='typebounds parent_t child_alias_t;' ;;
        optional) bounds='optional { require { class file { read }; } typebounds parent_t child_alias_t; }' ;;
    esac

    write_policy base '' "$bounds" > "$OUTDIR/policy.conf"
    "$CHECKPOLICY" -o "$OUTDIR/policy.bin" "$OUTDIR/policy.conf"
    "$CHECKPOLICY" -b -F -o "$OUTDIR/output.conf" "$OUTDIR/policy.bin"
    grep -qx 'typebounds parent_t child_t;' "$OUTDIR/output.conf" ||
        fail "$variant: no bound on child_t in the kernel policy"
    "$CHECKPOLICY" -C -o "$OUTDIR/policy.cil" "$OUTDIR/policy.conf"
    grep -q '^ *(typebounds parent_t child_t)$' "$OUTDIR/policy.cil" ||
        fail "$variant: no bound on child_t in the CIL policy"

    write_policy module '' "$bounds" > "$OUTDIR/test.te"
    "$CHECKMODULE" -m -C -o "$OUTDIR/test.cil" "$OUTDIR/test.te"
    grep -q '^ *(typebounds parent_t child_t)$' "$OUTDIR/test.cil" ||
        fail "$variant: no bound on child_t in the CIL module"
    count=$((count + 1))
done

# The same for an alias that the module requires before it declares it.
write_policy module 'type child_alias_t;' \
    'typebounds parent_t child_alias_t;' > "$OUTDIR/test.te"
"$CHECKMODULE" -m -C -o "$OUTDIR/test.cil" "$OUTDIR/test.te"
grep -q '^ *(typebounds parent_t child_t)$' "$OUTDIR/test.cil" ||
    fail "required alias: no bound on child_t in the CIL module"
count=$((count + 1))

# A type has one parent, whichever name the statements use for it.
for bounds in \
    'typebounds parent_t child_alias_t; typebounds other_t child_t;' \
    'typebounds parent_t child_t; typebounds other_t child_alias_t;'; do
    write_policy base '' "$bounds" > "$OUTDIR/policy.conf"
    if "$CHECKPOLICY" -o "$OUTDIR/policy.bin" "$OUTDIR/policy.conf" 2> "$OUTDIR/error"; then
        fail "checkpolicy accepted: $bounds"
    fi
    grep -q 'has inconsistent bounds parent_t/other_t' "$OUTDIR/error" ||
        fail "checkpolicy: unexpected error for: $bounds"

    write_policy module '' "$bounds" > "$OUTDIR/test.te"
    if "$CHECKMODULE" -m -o "$OUTDIR/test.mod" "$OUTDIR/test.te" 2> "$OUTDIR/error"; then
        fail "checkmodule accepted: $bounds"
    fi
    grep -q 'has inconsistent bounds parent_t/other_t' "$OUTDIR/error" ||
        fail "checkmodule: unexpected error for: $bounds"
    count=$((count + 1))
done

# The bound is enforced: child_t may not do what parent_t may not.
write_policy base '' 'typebounds parent_t child_alias_t;' \
    'allow child_t other_t:file write;' > "$OUTDIR/policy.conf"
if "$CHECKPOLICY" -o "$OUTDIR/policy.bin" "$OUTDIR/policy.conf" 2> "$OUTDIR/error"; then
    fail "checkpolicy accepted a rule that exceeds the bounds of parent_t"
fi
grep -q 'Child type child_t exceeds bounds of parent parent_t' "$OUTDIR/error" ||
    fail "checkpolicy: unexpected error for a rule that exceeds the bounds"
count=$((count + 1))

printf 'PASS %s typebounds alias cases\n' "$count"
