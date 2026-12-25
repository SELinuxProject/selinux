#!/bin/sh
# A semodule that waits for the lock of the policy store, which another
# transaction holds, has to end when it is sent SIGINT, SIGQUIT or SIGTERM,
# and must not run its command once the lock is free.
#
# The store is a private one, so this needs neither root nor SELinux.
set -u

SEMODULE=${SEMODULE:-./semodule/semodule}

skip() {
    echo "SKIP: $0: $1"
    exit 0
}

command -v flock > /dev/null || skip 'no flock program'
# SIGQUIT is to leave no core file
ulimit -c 0 2> /dev/null
[ -d /proc/self/fd ] || skip 'no /proc'

tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT HUP INT TERM
store=$tmp/var/lib/selinux/test
lock=semanage.trans.LOCK

mkdir -p "$tmp/etc/selinux"
cat > "$tmp/etc/selinux/semanage.conf" << EOT
module-store = direct
disable-genhomedircon = true
[setfiles]
path = /bin/true
args =
[end]
[sefcontext_compile]
path = /bin/true
args =
[end]
EOT
cat > "$tmp/base.cil" << 'EOT'
(class file (read))
(classorder (file))
(sid kernel)
(sidorder (kernel))
(sensitivity s0)
(sensitivityorder (s0))
(level low (s0))
(user user_u)
(role role_r)
(type type_t)
(userrole user_u role_r)
(roletype role_r type_t)
(userlevel user_u low)
(userrange user_u (low low))
(sidcontext kernel (user_u role_r type_t (low low)))
(allow type_t self (file (read)))
(filecon "/" any (user_u role_r type_t (low low)))
EOT
if ! "$SEMODULE" -p "$tmp" -s test -n -i "$tmp/base.cil" > "$tmp/log" 2>&1; then
    cat "$tmp/log"
    echo "FAIL: could not set up the store"
    exit 1
fi

commit_num() {
    od -An -tu4 "$store/active/commit_num"
}

failed=0
count=0

# wait_signal SIGNAL STATUS: semodule -B waits for the lock, is sent SIGNAL
# and has to end with STATUS without a commit.
wait_signal() {
    sig=$1 want=$2
    before=$(commit_num)

    # hold the lock as a transaction of another process does
    exec 9> "$store/$lock"
    flock -n 9 || { echo "FAIL: could not take the lock"; exit 1; }

    # A shell without job control starts a background command with SIGINT
    # and SIGQUIT ignored: env puts them back.
    ( exec $default "$SEMODULE" -p "$tmp" -s test -n -B ) 9>&- > "$tmp/log" 2>&1 &
    pid=$!

    n=0
    until ls -l /proc/$pid/fd 2> /dev/null | grep -q "$lock"; do
        n=$((n + 1))
        if [ $n -ge 100 ] || ! kill -0 $pid 2> /dev/null; then
            exec 9>&-
            wait $pid
            cat "$tmp/log"
            echo "FAIL: SIG$sig: semodule did not wait for the lock"
            failed=1
            return
        fi
        sleep 0.1
    done
    # let it block in the wait
    sleep 0.3

    kill -$sig $pid
    n=0
    while kill -0 $pid 2> /dev/null && [ $n -lt 50 ]; do
        n=$((n + 1))
        sleep 0.1
    done
    if kill -0 $pid 2> /dev/null; then
        ended=no
    else
        ended=yes
    fi

    # the other transaction ends
    exec 9>&-
    wait $pid
    status=$?
    after=$(commit_num)

    count=$((count + 1))
    if [ $ended = yes ] && [ $status = $want ] && [ "$before" = "$after" ]; then
        echo "ok: SIG$sig ends a semodule that waits for the lock"
    else
        cat "$tmp/log"
        echo "FAIL: SIG$sig: ended=$ended, status $status (expected $want)," \
            "commit number$before ->$after"
        failed=1
    fi
}

default=
wait_signal TERM 143
if env --default-signal=INT,QUIT true 2> /dev/null; then
    default='env --default-signal=INT,QUIT'
    wait_signal INT 130
    wait_signal QUIT 131
fi

# and a semodule that is not disturbed still commits
before=$(commit_num)
if "$SEMODULE" -p "$tmp" -s test -n -B > "$tmp/log" 2>&1 &&
    [ "$before" != "$(commit_num)" ]; then
    echo "ok: semodule -B commits when the lock is free"
else
    cat "$tmp/log"
    echo "FAIL: semodule -B with a free lock"
    failed=1
fi

[ $failed = 0 ] || exit 1
echo "PASS: semodule lock wait ($count signals)"
