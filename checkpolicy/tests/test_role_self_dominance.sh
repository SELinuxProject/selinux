#!/bin/sh
#
# A role dominates itself, whichever of its declarations are in blocks that
# end up enabled. Role dominance is not part of the decompiled policy, so ask
# the security server in checkpolicy's debug mode: with the constraints below
# a role must be allowed read and denied write on itself.
#

set -eu

BASEDIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
CHECKPOLICY=${CHECKPOLICY:-"${BASEDIR}/../checkpolicy"}
OUTDIR=$(mktemp -d "${TMPDIR:-/tmp}/role-self-dominance.XXXXXX")
trap 'rm -rf "$OUTDIR"' EXIT HUP INT TERM

role='role test_r; role test_r types test_t;'
user='user test_u roles test_r;'
enabled="optional { require { class file { read }; } $role $user }"
disabled='optional { require { type missing_t; } role test_r; }'

# context_to_sid hands out SID 2, the kernel SID being 1; then
# compute_access_vector for that SID on itself.
printf '%s\n' 2 test_u:test_r:test_t 0 2 2 file q > "$OUTDIR/commands"
printf '%s\n' 'sid 2' 'allowed { read }' > "$OUTDIR/expected"

count=0
for variant in global disabled_first disabled_last \
    optional disabled_then_optional optional_then_disabled; do
    users=$user
    case $variant in
        global) decls=$role ;;
        disabled_first) decls="$disabled $role" ;;
        disabled_last) decls="$role $disabled" ;;
        optional) decls=$enabled users= ;;
        disabled_then_optional) decls="$disabled $enabled" users= ;;
        optional_then_disabled) decls="$enabled $disabled" users= ;;
    esac
    printf '%s\n' 'class file' 'sid kernel' 'class file { read write }' \
        'type test_t;' 'allow test_t self:file { read write };' \
        'role system_r;' 'role system_r types test_t;' \
        "$decls" \
        'user system_u roles system_r;' "$users" \
        'constrain file read ( r1 dom r2 and r1 domby r2 );' \
        'constrain file write ( r1 incomp r2 );' \
        'sid kernel system_u:system_r:test_t' > "$OUTDIR/policy.conf"
    "$CHECKPOLICY" -d "$OUTDIR/policy.conf" < "$OUTDIR/commands" \
        > "$OUTDIR/output"
    if ! grep -e '^sid ' -e '^allowed ' "$OUTDIR/output" |
        diff -u "$OUTDIR/expected" -; then
        echo "role does not dominate itself: $variant" >&2
        exit 1
    fi
    count=$((count + 1))
done
printf 'PASS %s role self-dominance cases\n' "$count"
