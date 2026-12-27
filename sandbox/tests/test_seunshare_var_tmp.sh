#!/bin/sh
# Regression test for seunshare -t on systems where /var/tmp is a symbolic
# link: which links are followed, which are refused, and where the sandbox
# /var/tmp ends up. Everything happens in a scratch root directory inside a
# private mount (and, unless run by root, user) namespace, so neither
# privilege nor an SELinux kernel is required.
set -eu

SEUNSHARE=${SEUNSHARE:-./seunshare}
PATH=$PATH:/usr/sbin:/sbin

skip() {
    echo "SKIP: $0: $1"
    exit 0
}

# bind_all FROM TO NAME...: give TO an entry NAME for each FROM/NAME, binding
# directories and copying symbolic links as they are
bind_all() {
    from=$1 to=$2
    shift 2
    for name; do
        if [ -L "$from/$name" ]; then
            cp -P "$from/$name" "$to"
        elif [ -d "$from/$name" ]; then
            mkdir "$to/$name"
            mount --rbind "$from/$name" "$to/$name"
        fi
    done
}

case ${1:-} in
'')
    userns=--map-root-user
    [ "$(id -u)" != 0 ] || userns=
    unshare $userns --mount true 2> /dev/null || skip 'cannot unshare'
    root=$(mktemp -d)
    trap 'rmdir "$root"' EXIT
    unshare $userns --mount sh "$0" --setup "$root"
    exit
    ;;
--setup)
    root=$2
    trap "skip 'cannot set up the root directory'" EXIT
    mount -t tmpfs -o mode=755 tmpfs "$root"
    mkdir "$root/usr" "$root/root"
    bind_all '' "$root" bin dev etc lib lib32 lib64 proc sbin
    bind_all /usr "$root/usr" bin lib lib32 lib64 libexec sbin

    # seunshare calls /usr/bin/rsync, which may not be installed. Put a
    # stand-in there that copies the -t directory in and does nothing else.
    mkdir "$root/usr/.bin"
    mount --rbind /usr/bin "$root/usr/.bin"
    mount -t tmpfs -o mode=755 tmpfs "$root/usr/bin"
    (cd "$root/usr/bin" && ln -s ../.bin/* .)
    rm -f "$root/usr/bin/rsync"
    cat > "$root/usr/bin/rsync" <<'RSYNC'
#!/bin/sh
[ "$1" = -trlHDq ] || exit 0
# -trlHDq --from0 --files-from=- -- . DIRECTORY
tr '\0' '\n' | while read -r name; do
    cp -PR ".$name" "$6" || exit 1
done
RSYNC
    chmod 755 "$root/usr/bin/rsync"

    cp "$0" "$root/root/test.sh"
    cp "$SEUNSHARE" "$root/root/seunshare"
    cp "$(ldd "$SEUNSHARE" | awk '/libselinux/ { print $3 }')" "$root/root"
    exec chroot "$root" /bin/sh /root/test.sh --run
    ;;
esac

export LD_LIBRARY_PATH=/root
# the leak check needs to fork, which fails after the sandbox's PID namespace
# has lost its init
export ASAN_OPTIONS="${ASAN_OPTIONS:+$ASAN_OPTIONS:}detect_leaks=0"
umask 022
failed=0

mkdir -m 1777 /tmp /tmp/dir
mkdir -m 777 /open
mkdir /var /var/tmp /srv /srv/dir /open/dir /open/sub /victim /root/t
touch /tmp/host /tmp/dir/host /srv/dir/host /open/dir/host /victim/host
touch /root/t/sandbox
ln -s /victim /root/t/dir

out=$(/root/seunshare -t /root/t -- /bin/true 2>&1) || case $out in
    */var/tmp*) ;;
    *) skip "seunshare does not work here: $out" ;;
esac

# check ok|refused TARGET COMMAND: make /var/tmp a symbolic link to TARGET, or
# a directory if TARGET is empty, and run COMMAND in the sandbox
check() {
    rm -rf /var/tmp
    if [ -n "$2" ]; then
        ln -s "$2" /var/tmp
    else
        mkdir /var/tmp
        touch /var/tmp/host
    fi

    result=ok
    out=$(/root/seunshare -t /root/t -- /bin/sh -c "echo ran; $3" 2>&1) ||
        result=refused
    case $result:$out in
        refused:*ran*) result='command failed' ;;
    esac
    if [ "$result" = "$1" ]; then
        echo "PASS: /var/tmp -> ${2:-directory}: $result"
    else
        echo "FAIL: /var/tmp -> ${2:-directory}: expected $1, got $result: $out"
        failed=1
    fi
}

# covered DIR: a command that succeeds if /tmp, /var/tmp and DIR all hold the
# content of the -t directory instead of the host's, and the topmost mount on
# /tmp and on DIR is nosuid,nodev,noexec
covered() {
    echo "for d in /tmp /var/tmp $1; do
        test -e \$d/sandbox && test ! -e \$d/host || exit 1
    done
    for d in /tmp $1; do
        grep \" \$d \" /proc/self/mountinfo | tail -n 1 |
            grep -q nosuid,nodev,noexec || exit 1
    done"
}

check ok '' "$(covered /var/tmp)"
check ok ../tmp "$(covered /tmp)"
check ok /srv/dir/ "$(covered /srv/dir)"
check ok /open/dir "$(covered /open/dir)"

# whatever the mode of the directory the link leads to
for mode in 1777 1770 775 755 700; do
    chmod $mode /tmp /srv/dir
    check ok /tmp "$(covered /tmp)"
    check ok /srv/dir "$(covered /srv/dir)"
done
chmod 1777 /tmp

# further links in directories that only root can write to, as the last
# name and on the way
ln -s dir /srv/link
ln -s ../srv /srv/self
check ok /srv/link "$(covered /srv/dir)"
check ok /srv/self/link "$(covered /srv/dir)"
check ok /open/../srv/link "$(covered /srv/dir)"

# the -t directory has a link called "dir": the mount must not follow it
check ok /tmp/dir 'test -e /tmp/sandbox && test -e /victim/host'

# nor a link or ".." below a directory that others can write to
ln -s /victim /open/link
ln -s /victim /open/sub/link
for mode in 777 1777 775 1775 757; do
    chmod $mode /open
    check refused /open/link true
    check refused /open/link/. true
    check refused /open/sub/link true
    check refused /open/sub/../dir true
done
chmod 755 /open
check ok /open/link "$(covered /victim)"
# a user namespace of one user has no other owner to give the directory to
if chown 1 /open 2> /dev/null; then
    check refused /open/link true
fi

check refused /srv/missing true
check refused /srv/dir/host true
check refused tmp true

# in a group-writable /var a directory is still fine, a link no longer is
chmod 775 /var
check ok '' "$(covered /var/tmp)"
check refused /srv/dir true
chmod 755 /var

# /var can be a symbolic link as well
mv /var /srv/var
ln -s srv/var /var
check ok '' "$(covered /srv/var/tmp)"
check ok ../dir "$(covered /srv/dir)"

exit $failed
