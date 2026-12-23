#!/bin/sh
set -eu

BASEDIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
CHECKPOLICY=${CHECKPOLICY:-"${BASEDIR}/../checkpolicy"}
CHECKMODULE=${CHECKMODULE:-"${BASEDIR}/../checkmodule"}
OUTDIR=$(mktemp -d "${TMPDIR:-/tmp}/optional-else.XXXXXX")
trap 'rm -rf "$OUTDIR"' EXIT HUP INT TERM

# An optional block in the else branch of another one would be enabled, or
# have its own else branch enabled, whether or not that else branch applies.
# The compilers refuse it; an else branch without a block in it and a block
# in a first branch are compiled as before.

met='require { type on_t; }'
unmet='require { type missing_t; }'
in_first='allow test_t on_t:file read;'
in_else='allow test_t on_t:file write;'
in_block='allow test_t on_t:file append;'
in_block_else='allow test_t on_t:file link;'
count=0

# A base policy with the given statements; on_t exists, missing_t does not.
write_policy() {
    {
        printf '%s\n' 'class file' 'sid kernel' \
            'class file { read write append link }' 'type test_t;' \
            'type on_t;' 'allow test_t self:file read;'
        printf '%s\n' "$@"
        printf '%s\n' 'role test_r;' 'role test_r types test_t;' \
            'user system_u roles test_r;' 'sid kernel system_u:test_r:test_t'
    } > "$OUTDIR/policy.conf"
}

# The same statements in a module.
write_module() {
    {
        printf '%s\n' 'module test 1.0;' \
            'require { type test_t; class file { read write append link }; }'
        printf '%s\n' "$@"
    } > "$OUTDIR/module.te"
}

# kept PERMISSIONS STATEMENT...: the policy compiles and test_t has exactly
# these permissions for on_t.
kept() {
    expected=$1
    shift
    write_policy "$@"
    "$CHECKPOLICY" -o "$OUTDIR/policy.bin" "$OUTDIR/policy.conf" > /dev/null
    "$CHECKPOLICY" -b -F -o "$OUTDIR/kernel.conf" "$OUTDIR/policy.bin" \
        > /dev/null
    actual=$(sed -n 's/^allow test_t on_t:file { \(.*\) };$/\1/p' \
        "$OUTDIR/kernel.conf")
    if [ "$actual" != "$expected" ]; then
        printf 'FAIL: %s\n  expected: %s\n  actual:   %s\n' "$*" \
            "$expected" "$actual" >&2
        exit 1
    fi
    count=$((count + 1))
}

# refused_by COMMAND...: the compiler fails and says why.
refused_by() {
    if "$@" > "$OUTDIR/output" 2>&1; then
        printf 'FAIL: accepted by %s:\n' "$1" >&2
        cat "$OUTDIR/policy.conf" >&2
        exit 1
    fi
    if ! grep -q 'an optional block cannot be in the else branch' \
        "$OUTDIR/output"; then
        printf 'FAIL: %s failed with:\n' "$1" >&2
        cat "$OUTDIR/output" >&2
        exit 1
    fi
    count=$((count + 1))
}

# refused STATEMENT...: neither compiler takes the statements, as a base
# policy or as a module.
refused() {
    write_policy "$@"
    write_module "$@"
    refused_by "$CHECKPOLICY" -o "$OUTDIR/policy.bin" "$OUTDIR/policy.conf"
    refused_by "$CHECKPOLICY" -C -o "$OUTDIR/policy.cil" "$OUTDIR/policy.conf"
    refused_by "$CHECKMODULE" -o "$OUTDIR/policy.mod" "$OUTDIR/policy.conf"
    refused_by "$CHECKMODULE" -m -o "$OUTDIR/module.mod" "$OUTDIR/module.te"
}

for outer in "$met" "$unmet"; do
    for inner in "$met" "$unmet"; do
        # the else branch of the outer block applies or not, and so do the
        # requirements of the block in it
        refused "optional { $outer $in_first } else { $in_else" \
            "optional { $inner $in_block } }"
        refused "optional { $outer $in_first } else { $in_else" \
            "optional { $inner $in_block } else { $in_block_else } }"
        # a block in a block in the else branch
        refused "optional { $outer } else {" \
            "optional { $inner optional { $met $in_block } } }"
    done
    # the else branch of a block in a first branch has one as well
    refused "optional { $met optional { $outer $in_first } else {" \
        "optional { $met $in_block } } }"
done

# An else branch without a block in it.
kept 'read' "optional { $met $in_first } else { $in_else }"
kept 'write' "optional { $unmet $in_first } else { $in_else }"

# A block in a first branch, also one with an else branch, and a block
# after an else branch.
kept 'read append' "optional { $met $in_first optional { $met $in_block } }" \
    "else { $in_else }"
kept 'read link' "optional { $met $in_first" \
    "optional { $unmet $in_block } else { $in_block_else } } else { $in_else }"
kept 'write' "optional { $unmet $in_first" \
    "optional { $met $in_block } else { $in_block_else } } else { $in_else }"
kept 'write' "optional { $unmet $in_first" \
    "optional { $unmet $in_block } else { $in_block_else } } else { $in_else }"
kept 'write append' "optional { $unmet $in_first } else { $in_else }" \
    "optional { $met $in_block } else { $in_block_else }"

echo "PASS: optional blocks in else branches ($count cases)"
