#!/bin/sh
set -eu

BASEDIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
OPEN_INIT_PTY=${OPEN_INIT_PTY:-"${BASEDIR}/../run_init/open_init_pty"}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT HUP INT TERM

secret=correct-horse-battery
printf '%s\n' "$secret" > "$tmp/input"

# The program reads one line from its controlling terminal and prints nothing,
# so whatever shows up on stdout is the pty echoing the input.  The input is
# ready on stdin before open_init_pty starts; echo used to be turned off by
# the child while the parent was already relaying, hence the repetition.
runs=100
i=0
while [ "$i" -lt "$runs" ]; do
    if ! "$OPEN_INIT_PTY" /bin/sh -c \
        'read -r line < /dev/tty && [ -t 0 ] && [ -t 1 ] && [ -t 2 ] && [ "$line" = "$1" ]' \
        sh "$secret" < "$tmp/input" > "$tmp/output"; then
        echo 'the program did not receive its input on the pty' >&2
        exit 1
    fi
    if [ -s "$tmp/output" ]; then
        echo 'open_init_pty echoed the input to stdout:' >&2
        cat "$tmp/output" >&2
        exit 1
    fi
    i=$((i + 1))
done
printf 'PASS %s open_init_pty runs without echo\n' "$runs"
