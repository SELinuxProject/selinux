#!/bin/sh
set -eu

BASEDIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
CHECKPOLICY=${CHECKPOLICY:-"${BASEDIR}/../checkpolicy"}
OUTDIR=$(mktemp -d "${TMPDIR:-/tmp}/empty-allowxperm.XXXXXX")
trap 'rm -rf "$OUTDIR"' EXIT HUP INT TERM

# A policy that allows test_t every ioctl and every nlmsg on itself, plus
# the given rule.
write_policy() {
    printf '%s\n' 'class file' 'class netlink_socket' 'sid kernel' \
        'class file { read ioctl }' 'class netlink_socket { nlmsg }' \
        'bool b true;' 'type test_t;' 'allow test_t self:file { read ioctl };' \
        'allow test_t self:netlink_socket nlmsg;' "$1" 'role test_r;' \
        'role test_r types test_t;' 'user system_u roles test_r;' \
        'sid kernel system_u:test_r:test_t' > "$OUTDIR/policy.conf"
}

# The rule compiles and the policy has the given number of allowxperm rules.
accepted() {
    write_policy "$2"
    "$CHECKPOLICY" -o "$OUTDIR/policy.bin" "$OUTDIR/policy.conf"
    "$CHECKPOLICY" -b -F -o "$OUTDIR/roundtrip.conf" "$OUTDIR/policy.bin"
    count=$(grep -c '^ *allowxperm ' "$OUTDIR/roundtrip.conf" || :)
    if [ "$count" -ne "$1" ]; then
        printf 'FAIL: %s allowxperm rules instead of %s from: %s\n' \
            "$count" "$1" "$2" >&2
        exit 1
    fi
}

# The rule is an error, because leaving it out would allow everything.
rejected() {
    write_policy "$1"
    if "$CHECKPOLICY" -o "$OUTDIR/policy.bin" "$OUTDIR/policy.conf" \
        > "$OUTDIR/output" 2>&1; then
        printf 'FAIL: compiled without error: %s\n' "$1" >&2
        exit 1
    fi
    if ! grep -q 'no extended permissions in allowxperm rule' \
        "$OUTDIR/output"; then
        printf 'FAIL: rejected for another reason: %s\n' "$1" >&2
        cat "$OUTDIR/output" >&2
        exit 1
    fi
}

accepted 0 ''
accepted 1 'allowxperm test_t self:file ioctl ~{ 0x0-0x641f 0x6421-0xffff };'
accepted 1 'allowxperm test_t self:netlink_socket nlmsg ~{ 0x1-0xffff };'
accepted 1 'if (b) { allowxperm test_t self:file ioctl ~{ 0x1-0xffff }; }'

rejected 'allowxperm test_t self:file ioctl ~{ 0x0-0xffff };'
rejected 'allowxperm test_t self:file ioctl ~{ 0x0-0x6420 0x6421-0xffff };'
rejected 'allowxperm test_t self:netlink_socket nlmsg ~{ 0x0-0xffff };'
rejected 'if (b) { allowxperm test_t self:file ioctl ~{ 0x0-0xffff }; }'

accepted 0 'auditallowxperm test_t self:file ioctl ~{ 0x0-0xffff };'
accepted 0 'dontauditxperm test_t self:file ioctl ~{ 0x0-0xffff };'
accepted 0 'neverallowxperm test_t self:file ioctl ~{ 0x0-0xffff };'

printf '%s\n' 'empty allowxperm: 4 rejections and 7 controls passed'
