#!/bin/sh
#
# setfiles -r must accept every spelling of the alternate root: the pathnames
# to label are canonicalized with realpath(3) before they are matched against
# it, so a relative root, a root with redundant components or a root reached
# through a symbolic link has to be canonicalized in the same way.
#
# Runs with -n (no labels are changed), so neither root nor SELinux is needed.
# With SELinux enabled, setfiles reports nothing to relabel on a file system
# without labels, and checks the contexts against the policy of the host. The
# test is skipped where setfiles without -r is verified to be limited by that.
#
set -eu

# The libselinux that setfiles is tested with may be built with sanitizers,
# which the system utilities used below cannot load: keep it to setfiles.
SETFILES_LIBRARY_PATH=${LD_LIBRARY_PATH:-}
unset LD_LIBRARY_PATH

BASEDIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
# shellcheck source=setfiles_probe.sh
. "$BASEDIR/setfiles_probe.sh"
SETFILES=${SETFILES:-"${BASEDIR}/../setfiles/setfiles"}
OUTDIR=$(mktemp -d "${TMPDIR:-/tmp}/setfiles-alt-root.XXXXXX")
trap 'rm -rf "$OUTDIR"' EXIT HUP INT TERM
# The expected output names the files by their canonical pathnames.
OUTDIR=$(CDPATH= cd -- "$OUTDIR" && pwd -P)

mkdir -p "$OUTDIR/real/rootfs/etc" "$OUTDIR/real/other" \
    "$OUTDIR/real/rootfs-peer"
ln -s real "$OUTDIR/link"
ln -s / "$OUTDIR/slash"
cat > "$OUTDIR/file_contexts" <<'EOF'
/		system_u:object_r:root_t:s0
/etc(/.*)?	system_u:object_r:etc_t:s0
EOF

count=0

run_setfiles() {
    LD_LIBRARY_PATH="$SETFILES_LIBRARY_PATH" "$SETFILES" -n -F -v -r "$1" \
        "$OUTDIR/file_contexts" "$2" > "$OUTDIR/output" 2>&1
}

fail() {
    cat "$OUTDIR/output"
    echo "FAIL: setfiles -r $1 file_contexts $2: $3" >&2
    exit 1
}

# labels_etc ALT_ROOTPATH PATHNAME: rootfs/etc has to be labeled as /etc
labels_etc() {
    run_setfiles "$1" "$2" || fail "$1" "$2" "failed"
    grep -q "^Would relabel $OUTDIR/real/rootfs/etc from .* to system_u:object_r:etc_t:s0\$" \
        "$OUTDIR/output" || fail "$1" "$2" "rootfs/etc is not labeled as /etc"
    count=$((count + 1))
}

# The same label without -r, to see whether the host lets setfiles report it.
printf '%s(/.*)?\tsystem_u:object_r:etc_t:s0\n' "$OUTDIR/real/rootfs" \
    > "$OUTDIR/file_contexts.probe"
probe_setfiles system_u:object_r:etc_t:s0 "$OUTDIR/real/rootfs/etc" \
    env LD_LIBRARY_PATH="$SETFILES_LIBRARY_PATH" "$SETFILES" -n -F -v \
    "$OUTDIR/file_contexts.probe" "$OUTDIR/real/rootfs"

# Relative pathnames are relative to the parent directory of the root.
cd "$OUTDIR/real"

labels_etc "$OUTDIR/real/rootfs" "$OUTDIR/real/rootfs"
labels_etc rootfs rootfs
labels_etc ./rootfs/ rootfs
labels_etc ../real/rootfs "$OUTDIR/real/rootfs"
labels_etc "$OUTDIR/real//rootfs/." "$OUTDIR/real/rootfs"
labels_etc "$OUTDIR/link/rootfs" "$OUTDIR/link/rootfs"
labels_etc "$OUTDIR/link/rootfs" rootfs/etc

# A pathname outside of the alternate root still has to be rejected, also if
# its name starts with that of the root.
for root in rootfs "$OUTDIR/real/rootfs"; do
    for path in other rootfs-peer; do
        if run_setfiles "$root" "$path"; then
            fail "$root" "$path" "succeeded"
        fi
        grep -q "$OUTDIR/real/$path is not located in alt_rootpath" \
            "$OUTDIR/output" ||
            fail "$root" "$path" "failed for another reason"
        count=$((count + 1))
    done
done

# "/" is not an alternate root, however it is spelled.
for root in / // /. /../ "$OUTDIR/slash"; do
    if run_setfiles "$root" rootfs; then
        fail "$root" rootfs "succeeded"
    fi
    grep -qF "invalid alt_rootpath: $root" "$OUTDIR/output" ||
        fail "$root" rootfs "failed for another reason"
    count=$((count + 1))
done

# excludes_etc EXCLUDE PATHNAME [OPTION...]: rootfs/etc is not labeled, but
# rootfs is, if EXCLUDE names the former, in whatever way.
excludes_etc() {
    exclude=$1
    path=$2
    shift 2
    LD_LIBRARY_PATH="$SETFILES_LIBRARY_PATH" "$SETFILES" -n -F -v \
        -e "$exclude" "$@" "$path" > "$OUTDIR/output" 2>&1 &&
        grep -q "^Would relabel $OUTDIR/real/rootfs from " "$OUTDIR/output" &&
        ! grep -q "^Would relabel $OUTDIR/real/rootfs/etc" "$OUTDIR/output" || {
        cat "$OUTDIR/output"
        echo "FAIL: setfiles -e $exclude $* $path" >&2
        exit 1
    }
    count=$((count + 1))
}

# The excluded directories are matched against the same canonical pathnames.
ln -s "$OUTDIR/link/rootfs/etc" "$OUTDIR/etc-link"
for exclude in "$OUTDIR/real/rootfs/etc" "$OUTDIR/link/rootfs/etc" \
    "$OUTDIR/link//rootfs/./etc/" "$OUTDIR/link/rootfs/etc/." \
    "$OUTDIR/etc-link" "$OUTDIR/etc-link/../etc"; do
    excludes_etc "$exclude" "$OUTDIR/link/rootfs" \
        -r "$OUTDIR/link/rootfs" "$OUTDIR/file_contexts"
    excludes_etc "$exclude" "$OUTDIR/link/rootfs" "$OUTDIR/file_contexts.probe"
done

# A symbolic link that another user can replace is not followed, as in
# fixfiles: one of the caller in a directory that others can write to, unless
# that has the sticky bit.
mkdir "$OUTDIR/real/open" "$OUTDIR/real/sticky"
chmod 777 "$OUTDIR/real/open"
chmod 1777 "$OUTDIR/real/sticky"
ln -s "$OUTDIR/real/rootfs/etc" "$OUTDIR/real/open/link"
ln -s "$OUTDIR/real/rootfs/etc" "$OUTDIR/real/sticky/link"
ln -s open/link "$OUTDIR/real/to-open"
excludes_etc "$OUTDIR/real/sticky/link" "$OUTDIR/link/rootfs" \
    "$OUTDIR/file_contexts.probe"
for exclude in "$OUTDIR/real/open/link" "$OUTDIR/link/open/link/" \
    "$OUTDIR/real/to-open"; do
    LD_LIBRARY_PATH="$SETFILES_LIBRARY_PATH" "$SETFILES" -n -F -v \
        -e "$exclude" "$OUTDIR/file_contexts.probe" "$OUTDIR/link/rootfs" \
        > "$OUTDIR/output" 2>&1 &&
        grep -q "^Would relabel $OUTDIR/real/rootfs/etc from " \
            "$OUTDIR/output" &&
        grep -q "$OUTDIR/real/open/link is a symbolic link that another user owns or can replace" \
            "$OUTDIR/output" || {
        cat "$OUTDIR/output"
        echo "FAIL: setfiles -e $exclude: followed a link that others can replace" >&2
        exit 1
    }
    count=$((count + 1))
done

# Neither is a symbolic link that belongs to another user: whoever owns
# a directory on the way to an excluded one must not be able to have another
# directory left out. This takes a second user: root has one, and so has a
# user namespace with the subordinate user IDs of the caller. Either has to
# be able to give the link away: a user namespace may come without the
# capability for that.
two_users=
[ "$(id -u)" = 0 ] || two_users="unshare --map-root-user --map-auto"
ln -s "$OUTDIR/real/rootfs/etc" "$OUTDIR/real/planted"
ln -s planted "$OUTDIR/real/to-planted"
if ! $two_users chown -h 1:1 "$OUTDIR/real/planted" 2> /dev/null; then
    echo "SKIP: the link of another user: neither root nor a user namespace can change the owner of a link"
else
    for exclude in "$OUTDIR/real/planted" "$OUTDIR/link/planted/" \
        "$OUTDIR/real/to-planted"; do
        $two_users env LD_LIBRARY_PATH="$SETFILES_LIBRARY_PATH" "$SETFILES" \
            -n -F -v -e "$exclude" "$OUTDIR/file_contexts.probe" \
            "$OUTDIR/link/rootfs" > "$OUTDIR/output" 2>&1 &&
            grep -q "^Would relabel $OUTDIR/real/rootfs/etc from " \
                "$OUTDIR/output" &&
            grep -q "$OUTDIR/real/planted is a symbolic link that another user owns or can replace" \
                "$OUTDIR/output" || {
            cat "$OUTDIR/output"
            echo "FAIL: setfiles -e $exclude: followed the link of another user" >&2
            exit 1
        }
        count=$((count + 1))
    done
fi

printf '%s\n' "setfiles alt root: $count cases passed"
