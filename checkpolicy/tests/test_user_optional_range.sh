#!/bin/sh
set -eu

# A user can be declared in optional blocks and outside of them. The level
# and range of the declaration outside of the blocks are those of the user:
# a block must not add categories to them, least of all a disabled one, and
# an enabled block that states another range is an error.

BASEDIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
CHECKPOLICY=${CHECKPOLICY:-"${BASEDIR}/../checkpolicy"}
OUTDIR=$(mktemp -d "${TMPDIR:-/tmp}/user-optional-range.XXXXXX")
trap 'rm -rf "$OUTDIR"' EXIT HUP INT TERM

# missing_t is declared nowhere, so a block that requires it is disabled.
off='require { type missing_t; }'
on='require { type staff_t; }'
global='user staff_u roles staff_r level s0 range s0 - s0:c0;'
count=0

# write_policy BLOCKS DECLARATION: an MLS policy with the optional blocks
# and, after them, the declaration of staff_u outside of the blocks.
write_policy() {
    {
        printf '%s\n' 'class file' 'sid kernel' 'class file { read }' \
            'sensitivity s0;' 'sensitivity s1;' 'dominance { s0 s1 }' \
            'category c0;' 'category c1;' 'category c2;' 'category c3;' \
            'level s0:c0.c3;' 'level s1:c0.c3;' \
            'mlsconstrain file { read } ( h1 dom h2 );' \
            'type kernel_t;' 'type staff_t;' \
            'allow kernel_t self:file read;' \
            'role system_r;' 'role system_r types kernel_t;' \
            'role staff_r;' 'role staff_r types staff_t;' 'role audit_r;' \
            "$1" \
            'user system_u roles system_r level s0 range s0 - s1:c0.c3;' \
            "$2" 'sid kernel system_u:system_r:kernel_t:s0'
    } > "$OUTDIR/policy.conf"
}

# compiled EXPECTED BLOCKS DECLARATION: the policy compiles and staff_u is
# as expected in it.
compiled() {
    write_policy "$2" "$3"
    "$CHECKPOLICY" -M -o "$OUTDIR/policy.bin" "$OUTDIR/policy.conf" \
        > /dev/null
    "$CHECKPOLICY" -M -b -F -o "$OUTDIR/kernel.conf" "$OUTDIR/policy.bin" \
        > /dev/null
    actual=$(sed -n 's/^user staff_u roles \(.*\);$/\1/p' \
        "$OUTDIR/kernel.conf")
    if [ "$actual" != "$1" ]; then
        printf 'FAIL: %s\n      %s\n  expected: %s\n  actual:   %s\n' \
            "$2" "$3" "$1" "$actual" >&2
        exit 1
    fi
    count=$((count + 1))
}

# refused BLOCKS DECLARATION: the policy does not compile.
refused() {
    write_policy "$1" "$2"
    if "$CHECKPOLICY" -M -o "$OUTDIR/policy.bin" "$OUTDIR/policy.conf" \
        > "$OUTDIR/output" 2>&1; then
        printf 'FAIL: accepted:\n  %s\n  %s\n' "$1" "$2" >&2
        exit 1
    fi
    count=$((count + 1))
}

compiled 'staff_r level s0 range s0 - s0:c0' '' "$global"

# A disabled block leaves nothing behind: no role, no category in the
# default level or in either end of the range, and no other sensitivity.
compiled 'staff_r level s0 range s0 - s0:c0' \
    "optional { $off user staff_u roles audit_r level s0 range s0 - s0:c0,c3; }" \
    "$global"
compiled 'staff_r level s0:c0 range s0:c0 - s0:c0' \
    "optional { $off user staff_u roles audit_r level s0:c1 range s0:c1 - s0:c0.c3; }" \
    'user staff_u roles staff_r level s0:c0 range s0:c0 - s0:c0;'
compiled 'staff_r level s0 range s0 - s0:c0' \
    "optional { $off user staff_u roles audit_r level s0 range s0 - s1:c0; }" \
    "$global"
compiled 'staff_r level s0 range s0 - s0' \
    "optional { $off user staff_u roles audit_r level s0 range s0 - s0:c3; }" \
    'user staff_u roles staff_r level s0 range s0;'
# also when it is one of several blocks, or in another block
compiled 'staff_r level s0 range s0 - s0:c0' \
    "optional { $off user staff_u roles audit_r level s0 range s0 - s0:c2; }
     optional { $off user staff_u roles audit_r level s0 range s0 - s0:c3; }" \
    "$global"
compiled 'staff_r level s0 range s0 - s0:c0' \
    "optional { $off
       optional { $on user staff_u roles audit_r level s0 range s0 - s0:c2; }
       user staff_u roles audit_r level s0 range s0 - s0:c3; }" \
    "$global"

# An enabled block adds its roles and has to state the same level and
# range, in whatever way the categories are written.
compiled '{ audit_r staff_r } level s0 range s0 - s0:c0' \
    "optional { $on user staff_u roles audit_r level s0 range s0 - s0:c0; }" \
    "$global"
compiled '{ audit_r staff_r } level s0 range s0 - s0:c0.c3' \
    "optional { $on user staff_u roles audit_r level s0 range s0 - s0:c0.c2,c3; }" \
    'user staff_u roles staff_r level s0 range s0 - s0:c3,c2,c1,c0;'
refused "optional { $on user staff_u roles audit_r level s0 range s0 - s0:c0,c3; }" \
    "$global"
refused "optional { $on user staff_u roles audit_r level s0 range s0; }" \
    "$global"
refused "optional { $on user staff_u roles audit_r level s0 range s0 - s1:c0; }" \
    "$global"

# A user that is only declared in blocks has the range of those.
compiled 'staff_r level s0 range s0 - s0:c0,c3' \
    "optional { $on user staff_u roles staff_r level s0 range s0 - s0:c0,c3; }" ''
compiled 'staff_r level s0 range s0 - s0:c0' \
    "optional { $off user staff_u roles audit_r level s0 range s0 - s0:c0; }
     optional { $on user staff_u roles staff_r level s0 range s0 - s0:c0; }" ''

echo "PASS: users in optional blocks ($count cases)"
