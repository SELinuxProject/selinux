#!/bin/bash
#
# file_contexts and the files that go with it, .homedirs, .local, .subs and
# .subs_dist, may each be in another one of /etc/selinux and /usr/lib/selinux.
# libselinux looks up each of them in both, but only if it is not given the
# path of file_contexts, which it then takes all of them from.
#
# Check that fixfiles without a path, which runs setfiles, uses the files of
# both directories as restorecon does: it passes an empty spec file, and
# setfiles has the default file contexts looked up for that.
#
# Run a copy of fixfiles that reads a scratch configuration and a scratch
# mount table, first with a stand-in for setfiles that records its arguments.
# Then, where a mount namespace can be had for it, with the scratch
# configuration as its /etc/selinux and /usr/lib/selinux and with the
# setfiles of this build, to see the contexts that the files would get.
# setfiles is given -n and changes no label.
#
set -u

# The libselinux that setfiles is tested with may be built with sanitizers,
# which the system utilities used below cannot load: keep it to setfiles.
SETFILES_LIBRARY_PATH=${LD_LIBRARY_PATH:-}
unset LD_LIBRARY_PATH

FIXFILES=${FIXFILES:-./scripts/fixfiles}
SETFILES=${SETFILES:-./setfiles/setfiles}
BASE=system_u:object_r:etc_t:s0
OTHER=system_u:object_r:usr_t:s0
tmp=$(mktemp -d "${TMPDIR:-/tmp}/fixfiles-spec-file.XXXXXX") || exit 1
# An overlay leaves a directory behind that cannot be read.
trap 'chmod -R u+rwx "$tmp" 2> /dev/null; rm -rf "$tmp"' EXIT
tmp=$(cd -- "$tmp" && pwd -P) || exit 1

fail() {
	echo "FAIL: $*" >&2
	exit 1
}

# layout ROOT OTHER_ROOT SUFFIX - put file_contexts into ROOT, and into
# OTHER_ROOT a file_contexts.SUFFIX that changes the context of fs/dir.
layout() {
	local files=targeted/contexts/files
	rm -rf "$tmp/etc/targeted" "$tmp/usr/targeted"
	mkdir -p "$tmp/etc/$files" "$tmp/usr/$files"
	printf '%s(/.*)?\t%s\n' "$tmp/fs" "$BASE" "$tmp/alias" "$OTHER" \
		> "$tmp/$1/$files/file_contexts"
	case $3 in
	subs*) echo "$tmp/fs/dir $tmp/alias" ;;
	*) printf '%s(/.*)?\t%s\n' "$tmp/fs/dir" "$OTHER" ;;
	esac > "$tmp/$2/$files/file_contexts.$3"
}

# run OPTION... - run fixfiles with its output in $out and the arguments of
# setfiles in $args, without the name of the temporary root of -M
run() {
	rm -f "$tmp/args"
	out=$(bash "$tmp/fixfiles" "$@" < /dev/null 2>&1) ||
		fail "fixfiles $*: $out"
	args=$(sed "s|$tmp/run/fixfiles\.[^]/]*||g" "$tmp/args" 2> /dev/null) ||
		fail "fixfiles $* ran nothing"
}

# check_layouts - with the files in different roots, and in the same one,
# setfiles is not given the path of file_contexts.  The real one then finds
# the entry for fs/dir, also below the temporary root of -M.
check_layouts() {
	local roots suffix bind
	count=0
	for roots in "usr etc" "etc usr" "etc etc" "usr usr"; do
		for suffix in local homedirs subs subs_dist; do
			# shellcheck disable=SC2086
			layout $roots "$suffix"
			for bind in "" -M; do
				# shellcheck disable=SC2086
				run -F $bind check
				[ "$args" = "[-v][-F][-n][-q][]${bind:+[-r][]}[$tmp/fs]" ] ||
					fail "$roots $suffix: fixfiles $bind check runs setfiles $args"
				[ ! -e "$tmp/real" ] ||
					grep -q "/fs/dir/file from .* to $OTHER\$" <<< "$out" ||
					fail "$roots $suffix: fixfiles $bind check: $out"
				count=$((count + 1))
			done
		done
	done
}

# private_dir DIR SOURCE - make SOURCE the directory DIR of this mount
# namespace.  A directory that the host does not have is made in an overlay
# on the one above it, and never on the host.
private_dir() {
	local parent=${1%/*} upper
	if [ ! -d "$1" ]; then
		upper=$(mktemp -d "$tmp/overlay.XXXXXX") &&
			mkdir "$upper/upper" "$upper/work" &&
			mount -t overlay overlay -o \
				"lowerdir=$parent,upperdir=$upper/upper,workdir=$upper/work" \
				"$parent" &&
			mkdir "$1" || return 1
	fi
	mount --bind "$2" "$1"
}

# with_setfiles - in a mount namespace of its own: make the scratch roots
# /etc/selinux and /usr/lib/selinux, and run the setfiles of this build.
# Without selinuxfs, setfiles takes any context and reports each file: with
# it, that depends on the policy and on the file systems of the host.
with_setfiles() {
	if ! { { [ ! -d /sys/fs/selinux ] ||
		mount -t tmpfs none /sys/fs/selinux; } &&
		private_dir /etc/selinux "$tmp/etc" &&
		private_dir /usr/lib/selinux "$tmp/usr"; } 2> /dev/null; then
		echo "SKIP: the contexts that setfiles finds: cannot mount the configuration roots"
		return 0
	fi
	: > "$tmp/real"
	check_layouts
	echo "PASS: fixfiles has setfiles find the file contexts of both roots in $count modes"
}

real=$(realpath -- "$SETFILES") && [ -x "$real" ] ||
	fail "$SETFILES is not built"
mkdir -p "$tmp/bin" "$tmp/fake" "$tmp/run" "$tmp/fs/dir"
: > "$tmp/fs/dir/file"
echo "/dev/vda $tmp/fs ext4 rw,seclabel,relatime 0 0" > "$tmp/mounts"

# Record each argument in brackets, so that an empty one shows.  Then run the
# real program, once the test asks for it with $tmp/real.
cat > "$tmp/bin/setfiles" <<-EOF
	#!/bin/bash
	printf '[%s]' "\$@" >> "$tmp/args"
	echo >> "$tmp/args"
	[ -e "$tmp/real" ] || exit 0
	LD_LIBRARY_PATH="$SETFILES_LIBRARY_PATH" exec "$real" "\$@"
	EOF
# Without a mount namespace, the stand-in for mount copies the directories.
printf '#!/bin/bash\n[ "$1" = -m ] && shift && exec "$@"\n' > "$tmp/fake/unshare"
printf '#!/bin/bash\ncp -r "$2/." "$3"\n' > "$tmp/fake/mount"
printf '#!/bin/bash\n' > "$tmp/fake/umount"
chmod +x "$tmp/bin/setfiles" "$tmp/fake/"*

sed -e "s|^SELINUX_CONFDIRS=.*|SELINUX_CONFDIRS='$tmp/etc $tmp/usr'|" \
	-e "s|^SETFILES=.*|SETFILES='$tmp/bin/setfiles'|" \
	-e "s|/proc/self/mounts)|'$tmp/mounts')|" \
	-e 's|/usr/sbin/genhomedircon|/nonexistent|g' \
	-e "s|mktemp -p /run|mktemp -p '$tmp/run'|" \
	"$FIXFILES" > "$tmp/fixfiles"
[ "$(grep -c -F "$tmp" "$tmp/fixfiles")" = 4 ] &&
	grep -q -F "'$tmp/mounts')" "$tmp/fixfiles" &&
	! grep -q genhomedircon "$tmp/fixfiles" ||
	fail "cannot redirect $FIXFILES"

PATH="$tmp/fake:$PATH" check_layouts

# The file of old is still named where no root has a file_contexts.
rm -rf "$tmp/etc/targeted" "$tmp/usr/targeted"
run check
[ "$args" = "[-v][-n][-q][/etc/security/selinux/file_contexts][$tmp/fs]" ] ||
	fail "no file_contexts: fixfiles check runs setfiles $args"
PATH="$tmp/fake:$PATH" run -M check
[ "$args" = "[-v][-n][-q][/etc/security/selinux/file_contexts][-r][][$tmp/fs]" ] ||
	fail "no file_contexts: fixfiles -M check runs setfiles $args"
count=$((count + 2))
echo "PASS: fixfiles passes the spec file for the default file contexts in $count modes"

if ! unshare --user --map-root-user --mount true 2> /dev/null; then
	echo "SKIP: the contexts that setfiles finds: no user and mount namespace"
	exit 0
fi
export tmp BASE OTHER
export -f fail layout run check_layouts private_dir with_setfiles
unshare --user --map-root-user --mount bash -c with_setfiles
