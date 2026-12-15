#!/bin/bash
#
# Check that fixfiles passes the directories in fixfiles_exclude_dirs to
# setfiles and restorecon literally, whatever characters they contain, and
# in the form that these compare with the paths they walk.
#
# Check as well that the mount points are told apart and passed to setfiles
# literally, although /proc/self/mounts escapes their names and setfiles
# expands its arguments with glob(3).
#
# Run a copy of fixfiles that reads a scratch configuration and a scratch
# mount table and runs stand-ins that record their arguments.
#
set -u

FIXFILES=${FIXFILES:-./scripts/fixfiles}
tmp=$(mktemp -d "${TMPDIR:-/tmp}/fixfiles-exclude.XXXXXX") || exit 1
trap 'rm -rf "$tmp"' EXIT
# fixfiles passes on the canonical names.
tmp=$(cd -- "$tmp" && pwd -P) || exit 1

fail() {
	echo "FAIL: $*" >&2
	exit 1
}

mkdir -p "$tmp/conf/targeted/contexts/files" "$tmp/bin" "$tmp/run" "$tmp/fs" \
	"$tmp/fs/private[1]" "$tmp/fs/private1" "$tmp/fs/with space" \
	"$tmp/fs/my-e dir" "$tmp/fs/dots/sub" "$tmp/fs/slashes" \
	"$tmp/fs/peer " "$tmp/fs/peer" "$tmp/fs/blank " "$tmp/fs/blank" \
	"$tmp/fs/data/linked" "$tmp/fs/target"
ln -s "$tmp/fs/data" "$tmp/fs/absolute"
ln -s fs/target "$tmp/link"
echo '/.* system_u:object_r:default_t:s0' > \
	"$tmp/conf/targeted/contexts/files/file_contexts"
echo '/old system_u:object_r:default_t:s0' > "$tmp/previous"

# Record each argument in brackets, so that split names show.
for name in setfiles restorecon; do
	cat > "$tmp/bin/$name" <<-EOF
	#!/bin/bash
	printf '[%s]' "\$@" >> "$tmp/args"
	echo >> "$tmp/args"
	EOF
done
printf '#!/bin/bash\necho "0 /some/file"\n' > "$tmp/bin/rpm"
chmod +x "$tmp/bin/"*
export PATH="$tmp/bin:$PATH"

sed -e "s|^SELINUX_CONFDIRS=.*|SELINUX_CONFDIRS='$tmp/conf'|" \
	-e "s|^SETFILES=.*|SETFILES='$tmp/bin/setfiles'|" \
	-e "s|^RESTORECON=.*|RESTORECON='$tmp/bin/restorecon'|" \
	-e "s|/proc/self/mounts)|'$tmp/mounts')|" \
	-e 's|/usr/sbin/genhomedircon|/nonexistent|g' \
	-e "s|mktemp -p /run|mktemp -p '$tmp/run'|" \
	"$FIXFILES" > "$tmp/fixfiles"
[ "$(grep -c -F "$tmp" "$tmp/fixfiles")" = 5 ] &&
	grep -q -F "'$tmp/mounts')" "$tmp/fixfiles" &&
	! grep -q genhomedircon "$tmp/fixfiles" ||
	fail "cannot redirect $FIXFILES"

# set_mounts NAME... - set the mount table, with the names as the kernel
# writes them
set_mounts() {
	local name
	for name; do
		name=${name//\\/\\134}
		name=${name// /\\040}
		name=${name//$'\t'/\\011}
		name=${name//$'\n'/\\012}
		printf '%s\n' "/dev/vda $name ext4 rw,seclabel,relatime 0 0"
	done > "$tmp/mounts"
}

# run OPTION... - run fixfiles with stdout in $out and the recorded
# arguments in $args
run() {
	rm -f "$tmp/args"
	out=$(bash "$tmp/fixfiles" "$@" < /dev/null 2>&1) ||
		fail "fixfiles $*: $out"
	args=$(cat "$tmp/args" 2>/dev/null) || fail "fixfiles $* ran nothing"
}

cat > "$tmp/conf/fixfiles_exclude_dirs" <<EOF
# a comment
relative
$tmp/fs/missing
$tmp/fs/private[1]
$tmp/fs/with space
$tmp/fs/my-e dir/
$tmp/.//fs/././dots//sub/.
$tmp///fs/slashes///
$tmp/fs/absolute/linked
$tmp/link
EOF
# Blanks around a name are ignored, unless a slash follows them.
printf ' \t%s \t\n' "$tmp/fs/peer" >> "$tmp/conf/fixfiles_exclude_dirs"
echo "$tmp/fs/blank /" >> "$tmp/conf/fixfiles_exclude_dirs"
excludes="[-e][$tmp/fs/private[1]][-e][$tmp/fs/with space]"
excludes+="[-e][$tmp/fs/my-e dir][-e][$tmp/fs/dots/sub][-e][$tmp/fs/slashes]"
excludes+="[-e][$tmp/fs/data/linked][-e][$tmp/fs/target]"
excludes+="[-e][$tmp/fs/peer][-e][$tmp/fs/blank ]"
set_mounts "$tmp/fs"

count=0
check() {
	run "$@"
	[[ $args == *"$excludes"* ]] ||
		fail "fixfiles $*: expected $excludes, got $args"
	[[ $args != *private1* ]] || fail "fixfiles $*: excluded private1: $args"
	[[ $args != *"[$tmp/fs/peer ]"* && $args != *"[$tmp/fs/blank]"* ]] ||
		fail "fixfiles $*: excluded the wrong sibling: $args"
	count=$((count + 1))
}

check check
check check "$tmp/fs"
check -R some-package check
check -N 2000-01-01 check
if [ -x /usr/bin/diff ]; then
	check -C "$tmp/previous" check
fi

run check
for name in "private[1]" "with space" "my-e dir" dots/sub slashes peer \
	"blank " data/linked target; do
	grep -q -x -F "skipping the directory $tmp/fs/$name" <<< "$out" ||
		fail "$name is not reported: $out"
done

# With -M setfiles walks a bind mount of the file system below a temporary
# directory.  The stand-in for mount copies the directories there.
printf '#!/bin/bash\n[ "$1" = -m ] && shift && exec "$@"\n' > "$tmp/bin/unshare"
printf '#!/bin/bash\ncp -r "$2/." "$3"\n' > "$tmp/bin/mount"
printf '#!/bin/bash\n' > "$tmp/bin/umount"
chmod +x "$tmp/bin/"*
# An excluded directory on another file system is not there.
mkdir "$tmp/other"
echo "$tmp/other" >> "$tmp/conf/fixfiles_exclude_dirs"
run -M check
args=$(sed "s|$tmp/run/fixfiles\.[^]/]*||g" <<< "$args")
[[ $args == "[-v]$excludes[-n][-q]["*"/file_contexts][-r][][$tmp/fs]" ]] ||
	fail "fixfiles -M check: expected $excludes, got $args"
count=$((count + 1))
# The name of the mount point is escaped there as well.
mkdir "$tmp/fs/a[b] c"
set_mounts "$tmp/fs/a[b] c"
run -M check
[[ $args == *"/fs/a\\[b\\] c]" ]] ||
	fail "-M does not pass the mount point literally: $args"

# Only the mounts that are excluded, or below an excluded directory, go.
set_mounts "$tmp/fs/private1" "$tmp/fs/slashes" "$tmp/fs/dots" \
	"$tmp/fs/dots/sub/mount"
run check
[[ $args == *"file_contexts][$tmp/fs/dots][$tmp/fs/private1]" ]] ||
	fail "wrong mounts are relabeled: $args"

# A mount point whose name looks like the escaped name of an excluded one, or
# like a pattern, is a different one.  setfiles gets the names escaped.
set_mounts "$tmp/fs/with space" "$tmp/fs/with space/below" \
	"$tmp/fs/with\\040space" "$tmp/fs/a b"$'\t\n' "$tmp/fs/[x]*?{y,z}"
run check
expected="[$tmp/fs/\\[x\\]\\*\\?\\{y,z}][$tmp/fs/a b"$'\t\n'"]"
expected+="[$tmp/fs/with\\\\040space]"
[[ $args == *"file_contexts]$expected" ]] ||
	fail "mount points are not passed literally: expected $expected, got $args"
# With -N there is one restorecon for each mount point that is not excluded.
run -N 2000-01-01 check
[ "$(wc -l < "$tmp/args")" = 3 ] ||
	fail "-N does not check the three mounts that are not excluded: $args"

# Each mount point is listed once, and only if it supports labeling.
cat > "$tmp/mounts" <<EOF
/dev/vda $tmp/fs ext4 rw,seclabel 0 0
/dev/vdb $tmp/fs/nolabel ext4 rw,relatime 0 0
/dev/vdc $tmp/fs/ro\\040only ext4 ro,seclabel 0 0
/dev/vda $tmp/fs ext4 rw,seclabel 0 0
EOF
run check
[[ $args == *"file_contexts][$tmp/fs]" ]] ||
	fail "wrong mounts are relabeled: $args"
grep -q -x -F "$tmp/fs/ro only" <<< "$out" ||
	fail "the read-only mount is not reported: $out"

# An excluded / is only the root mount, however it is spelled.
for name in / // /. /./; do
	echo "$name" > "$tmp/conf/fixfiles_exclude_dirs"
	set_mounts / "$tmp/fs"
	run check
	[[ $args == *"[-e][/]"*"file_contexts][$tmp/fs]" ]] ||
		fail "wrong mounts are relabeled with $name excluded: $args"
	run -M check
	[[ $args != *"[-e]"* ]] ||
		fail "-M with $name excluded skips a file system: $args"
done

# A link can lead to a name that ends with newlines, which is not its sibling.
mkdir "$tmp/fs/newline"$'\n\n' "$tmp/fs/newline"
ln -s newline$'\n\n' "$tmp/fs/to-newline"
echo "$tmp/fs/to-newline" > "$tmp/conf/fixfiles_exclude_dirs"
set_mounts "$tmp/fs"
run check
[[ $args == *"[-e][$tmp/fs/newline"$'\n\n'"]"* ]] ||
	fail "newlines at the end of a name are lost: $args"

echo "PASS: fixfiles excludes directories literally in $count modes"
