#!/bin/sh
set -eu

BASEDIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
CHECKPOLICY=${CHECKPOLICY:-"${BASEDIR}/../checkpolicy"}
OUTDIR=$(mktemp -d "${TMPDIR:-/tmp}/permissive-optional.XXXXXX")
trap 'rm -rf "$OUTDIR"' EXIT HUP INT TERM

enabled='require { type other_t; }'
disabled='require { type missing_t; }'
count=0

# check EXPECTED STATEMENT...: compile a policy with the statements and
# compare the permissive and neveraudit statements of the kernel policy.
check() {
    expected=$1
    shift
    {
        printf '%s\n' 'class file' 'sid kernel' 'class file { read write }' \
            'type test_t;' 'typealias test_t alias test_alias_t;' \
            'type other_t;' 'allow test_t self:file read;'
        printf '%s\n' "$@"
        printf '%s\n' 'role test_r;' 'role test_r types test_t;' \
            'user system_u roles test_r;' 'sid kernel system_u:test_r:test_t'
    } > "$OUTDIR/policy.conf"
    "$CHECKPOLICY" -o "$OUTDIR/policy.bin" "$OUTDIR/policy.conf"
    "$CHECKPOLICY" -b -F -o "$OUTDIR/kernel.conf" "$OUTDIR/policy.bin"
    actual=$(sed -n -e '/^permissive /p' -e '/^neveraudit /p' \
        "$OUTDIR/kernel.conf" | tr '\n' ' ')
    if [ "$actual" != "$expected" ]; then
        printf 'FAIL: %s\n  expected: %s\n  actual:   %s\n' "$*" \
            "$expected" "$actual" >&2
        exit 1
    fi
    count=$((count + 1))
}

for kind in permissive neveraudit; do
    set=$kind' test_t; '

    # outside of an optional block and in an enabled one the type is flagged
    check "$set" "$kind test_t;"
    check "$set" "$kind test_alias_t;"
    check "$set" "optional { $enabled $kind test_t; }"
    check "$set" "optional { $enabled $kind test_alias_t; }"
    check "$set" "optional { $enabled optional { $enabled $kind test_t; } }"
    check "$set" "optional { $disabled } else { $kind test_t; }"
    check "$set" "optional { $disabled $kind test_t; }" \
        "optional { $enabled $kind test_t; }"
    check "$kind new_t; " "optional { $enabled type new_t; $kind new_t; }"

    # a disabled optional block must not flag the type
    check '' "optional { $disabled $kind test_t; }"
    check '' "optional { $disabled $kind test_alias_t; }"
    check '' "optional { $enabled optional { $disabled $kind test_t; } }"
    check '' "optional { $enabled } else { $kind test_t; }"
    check '' "optional { $disabled $kind test_t; }" \
        "optional { $enabled allow test_t other_t:file read; }"
    check '' "optional { $disabled type new_t; $kind new_t; }"
done

# both statements, of which one is in a disabled optional block
check 'permissive test_t; ' 'permissive test_t;' \
    "optional { $disabled neveraudit test_t; }"
check 'neveraudit test_t; ' 'neveraudit test_t;' \
    "optional { $disabled permissive test_t; }"

printf 'PASS %s permissive and neveraudit optional cases\n' "$count"
