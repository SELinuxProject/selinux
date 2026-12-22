#!/bin/sh
set -eu

BASEDIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
CHECKPOLICY=${CHECKPOLICY:-"${BASEDIR}/../checkpolicy"}
OUTDIR=$(mktemp -d "${TMPDIR:-/tmp}/neverallow-notself.XXXXXX")
trap 'rm -rf "$OUTDIR"' EXIT HUP INT TERM

count=0

# compile KEYWORD ALLOWED_TARGET NEVERALLOW_TARGETS
# Compile a policy that allows app_t ioctl on ALLOWED_TARGET files and
# forbids it on NEVERALLOW_TARGETS; return the exit status of checkpolicy.
compile() {
    case $1 in
        neverallow) xperms='' ;;
        neverallowxperm) xperms=' 0x1234' ;;
    esac
    printf '%s\n' 'class file' 'sid kernel' 'class file { ioctl }' \
        'type app_t;' 'type lib_t;' 'type key_t;' 'attribute none_a;' \
        "allow app_t $2:file ioctl;" \
        "allowxperm app_t $2:file ioctl 0x1234;" \
        "$1 app_t $3:file ioctl$xperms;" \
        'role test_r;' 'role test_r types { app_t lib_t key_t };' \
        'user system_u roles test_r;' 'sid kernel system_u:test_r:app_t' \
        > "$OUTDIR/policy.conf"
    rc=0
    "$CHECKPOLICY" -o "$OUTDIR/policy.bin" "$OUTDIR/policy.conf" \
        2> "$OUTDIR/stderr" || rc=$?
    count=$((count + 1))
    return "$rc"
}

for keyword in neverallow neverallowxperm; do
    # A type of the target set is covered wherever -self is written.
    for targets in \
        '{ lib_t key_t -self }' \
        '{ lib_t -self key_t }' \
        '{ -self lib_t key_t }' \
        '{ { lib_t -self } key_t }' \
        '{ -self key_t }' \
        '{ none_a key_t -self }' \
        '~{ self lib_t }' \
        '{ -self }' \
        '~self'; do
        if compile "$keyword" key_t "$targets"; then
            echo "FAIL: $keyword app_t $targets accepts access to key_t" >&2
            exit 1
        fi
        if ! grep -q 'violated by' "$OUTDIR/stderr" ||
           ! grep -q 'app_t key_t:file' "$OUTDIR/stderr"; then
            echo "FAIL: $keyword app_t $targets: unexpected error" >&2
            cat "$OUTDIR/stderr" >&2
            exit 1
        fi
    done

    # Types that are absent from or subtracted from the target set are not
    # covered, and -self does not add them. That holds for a set that names
    # types or attributes and expands to nothing as well: only -self with no
    # other name is every type but the source.
    for case in \
        'lib_t:{ key_t -self }' \
        'lib_t:{ -self key_t }' \
        'key_t:{ lib_t -self -key_t }' \
        'key_t:{ lib_t -key_t -self }' \
        'key_t:{ none_a -self }' \
        'lib_t:{ none_a -self }' \
        'key_t:{ none_a -key_t -self }' \
        'key_t:{ lib_t -lib_t -self }' \
        'key_t:~{ self app_t lib_t key_t }' \
        'self:{ lib_t -self key_t }'; do
        allowed=${case%%:*}
        targets=${case#*:}
        if ! compile "$keyword" "$allowed" "$targets"; then
            echo "FAIL: $keyword app_t $targets rejects access to $allowed" >&2
            cat "$OUTDIR/stderr" >&2
            exit 1
        fi
    done
done
printf 'neverallow -self: %s target set cases passed\n' "$count"
