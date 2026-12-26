#!/bin/sh
#
# When the standard input of open_init_pty ends, the program it runs has to
# see the end of its input too, and has to read exactly what was sent, with
# nothing put in.  Each script below checks by itself what it has read and
# reports it through its exit status.  A script that keeps waiting for input
# is stopped by timeout(1), which gives status 124.
#
set -u

OPEN_INIT_PTY=${OPEN_INIT_PTY:-./run_init/open_init_pty}

# Keep the freshly built libraries away from the system tools run below.
unset LD_LIBRARY_PATH

if ! "$OPEN_INIT_PTY" true < /dev/null; then
    echo "SKIP: $OPEN_INIT_PTY cannot get a pseudo terminal"
    exit 0
fi

# check NAME EXPECTED_STATUS SCRIPT; the script's input is the input of check
check() {
    timeout 20 "$OPEN_INIT_PTY" sh -c "$3" > /dev/null
    status=$?
    if [ "$status" -ne "$2" ]; then
        echo "FAIL: $1: expected status $2, got $status" >&2
        return 1
    fi
    echo "PASS: $1"
}

failed=0

printf 'yes\n' | check 'answer' 0 'read a && [ "$a" = yes ]' || failed=1
check 'no input' 0 '! read a && ! read b' < /dev/null || failed=1
check 'closed stdin' 0 '! read a' <&- || failed=1
printf 'a\nb\n' | check 'lines' 0 \
    '[ "$(cat)" = "$(printf "a\nb")" ]' || failed=1
printf 'a\nb' | check 'unfinished line' 0 \
    '[ "$(cat)" = "$(printf "a\nb")" ]' || failed=1
printf 'a\n' | check 'late reader' 0 \
    'sleep 1; [ "$(wc -c)" -eq 2 ]' || failed=1
check 'read from /dev/tty' 0 \
    '[ "$(wc -c < /dev/tty)" -eq 0 ]' < /dev/null || failed=1
check 'program that does not read' 3 \
    'sleep 1; exit 3' < /dev/null || failed=1
# Not in canonical mode nothing is put in: these reads end by themselves.
printf 'ab\n' | check 'non-canonical mode' 0 \
    'stty -icanon min 0 time 10 && [ "$(cat)" = ab ]' || failed=1
check 'non-canonical mode, read with timeout' 0 \
    'stty -icanon min 0 time 10 && [ "$(wc -c)" -eq 0 ]' < /dev/null || failed=1
check 'back in canonical mode' 0 \
    'stty -icanon; sleep 1; stty icanon; ! read a' < /dev/null || failed=1
check 'still a terminal' 0 \
    '! read a && [ -t 0 ] && stty > /dev/null' < /dev/null || failed=1

exit $failed
