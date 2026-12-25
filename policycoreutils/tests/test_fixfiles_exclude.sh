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
# mount table and runs stand-ins that record their arguments.  For the
# symbolic links that are not followed, the stand-ins go on to run the
# setfiles of this build, which resolves the names that it is passed again:
# what counts is what it visits.
#
set -u

FIXFILES=${FIXFILES:-./scripts/fixfiles}
SETFILES=${SETFILES:-./setfiles/setfiles}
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

# Record each argument in brackets, so that split names show.  Then run the
# real program, if the test has put it into $tmp/real.  The empty spec file
# that fixfiles passes stands for the default file contexts, which are those
# of the scratch configuration here.
for name in setfiles restorecon; do
	cat > "$tmp/bin/$name" <<-EOF
	#!/bin/bash
	printf '[%s]' "\$@" >> "$tmp/args"
	echo >> "$tmp/args"
	[ -x "$tmp/real/$name" ] || exit 0
	for arg; do
		shift
		set -- "\$@" "\${arg:-$tmp/conf/targeted/contexts/files/file_contexts}"
	done
	exec "$tmp/real/$name" "\$@"
	EOF
done
# A stat that names the file types as one with a translation does.
mkdir "$tmp/translated"
cat > "$tmp/translated/stat" <<-EOF
	#!/bin/bash
	PATH=\${PATH#"$tmp/translated:"}
	stat "\$@" | sed -e 's/symbolic link/symbolische Verknüpfung/' \\
		-e 's/directory/Verzeichnis/'
	exit "\${PIPESTATUS[0]}"
	EOF
chmod +x "$tmp/translated/stat"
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
[[ $args == "[-v]$excludes[-n][-q][][-r][][$tmp/fs]" ]] ||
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
[[ $args == *"[-q][][$tmp/fs/dots][$tmp/fs/private1]" ]] ||
	fail "wrong mounts are relabeled: $args"

# A mount point whose name looks like the escaped name of an excluded one, or
# like a pattern, is a different one.  setfiles gets the names escaped.
set_mounts "$tmp/fs/with space" "$tmp/fs/with space/below" \
	"$tmp/fs/with\\040space" "$tmp/fs/a b"$'\t\n' "$tmp/fs/[x]*?{y,z}"
run check
expected="[$tmp/fs/\\[x\\]\\*\\?\\{y,z}][$tmp/fs/a b"$'\t\n'"]"
expected+="[$tmp/fs/with\\\\040space]"
[[ $args == *"[-q][]$expected" ]] ||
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
[[ $args == *"[-q][][$tmp/fs]" ]] ||
	fail "wrong mounts are relabeled: $args"
grep -q -x -F "$tmp/fs/ro only" <<< "$out" ||
	fail "the read-only mount is not reported: $out"

# An excluded / is only the root mount, however it is spelled.
for name in / // /. /./; do
	echo "$name" > "$tmp/conf/fixfiles_exclude_dirs"
	set_mounts / "$tmp/fs"
	run check
	[[ $args == *"[-e][/]"*"[-q][][$tmp/fs]" ]] ||
		fail "wrong mounts are relabeled with $name excluded: $args"
	run -M check
	[[ $args != *"[-e]"* ]] ||
		fail "-M with $name excluded skips a file system: $args"
	# -N, and -B with it, look at the same mounts: one restorecon.
	run -N 2000-01-01 check
	[ "$(wc -l < "$tmp/args")" = 1 ] && [[ $args == *"[-e][/]"* ]] ||
		fail "-N with $name excluded checks the wrong mounts: $args"
done

# A link can lead to a name that ends with newlines, which is not its sibling.
mkdir "$tmp/fs/newline"$'\n\n' "$tmp/fs/newline"
ln -s newline$'\n\n' "$tmp/fs/to-newline"
echo "$tmp/fs/to-newline" > "$tmp/conf/fixfiles_exclude_dirs"
set_mounts "$tmp/fs"
run check
[[ $args == *"[-e][$tmp/fs/newline"$'\n\n'"]"* ]] ||
	fail "newlines at the end of a name are lost: $args"

# A link is only followed if it belongs to root or to the caller, and if
# nobody else can put another one in its place: whoever owns or can write to
# a directory on the way to an excluded one must not be able to have another
# directory left out.  The name as given is still excluded.  setfiles and
# restorecon have the same rule for -e.
mkdir "$tmp/fs/open" "$tmp/fs/sticky" "$tmp/fs/kept"
: > "$tmp/fs/kept/file"
chmod 777 "$tmp/fs/open"
chmod 1777 "$tmp/fs/sticky"
ln -s ../kept "$tmp/fs/open/link"
ln -s ../kept "$tmp/fs/sticky/link"
ln -s open/link "$tmp/fs/to-open"
set_mounts "$tmp/fs" "$tmp/fs/kept"
warning="is a symbolic link that another user owns or can replace"

# From here on, setfiles and restorecon are run as well, to see what they
# visit.  setfiles reports it where the host lets it, with -F and a context
# that the policy knows and that the files do not have.  restorecon goes by
# the policy of the host, which may have no label for the file, and says so.
visited() {
	grep -q -F "Would relabel $tmp/fs/kept/file from " <<< "$1" ||
		grep -q -x -F "Warning no default label for $tmp/fs/kept/file" \
			<<< "$1"
}
. "$(dirname -- "$0")/setfiles_probe.sh"
[ -x "$SETFILES" ] || fail "$SETFILES is not built"
real=
real_restorecon=
if ! context=$(distinct_context "$tmp/fs/kept/file"); then
	echo "SKIP: what setfiles visits: no valid context that $tmp/fs/kept/file does not have"
else
	printf '/.*\t%s\n' "$context" > \
		"$tmp/conf/targeted/contexts/files/file_contexts"
	note=$(probe_setfiles "$context" "$tmp/fs/kept/file" "$SETFILES" -n -F \
		-v "$tmp/conf/targeted/contexts/files/file_contexts" \
		"$tmp/fs/kept") || fail "$note"
	if [ -n "$note" ]; then
		echo "SKIP: what setfiles visits: ${note##*SKIP: }"
	else
		real=$(realpath -- "$SETFILES")
		mkdir "$tmp/real"
		ln -s "$real" "$tmp/real/setfiles"
		ln -s "$real" "$tmp/real/restorecon"
		if visited "$("$tmp/real/restorecon" -n -F -v \
			"$tmp/fs/kept/file" 2>&1)"; then
			real_restorecon=$real
		else
			echo "SKIP: what restorecon visits: it has nothing to report for $tmp/fs/kept/file"
		fi
	fi
fi

# check_followed - the link in the sticky directory is followed: the
# directory that it leads to is excluded, by fixfiles and by setfiles.
check_followed() {
	echo "$tmp/fs/sticky/link" > "$tmp/conf/fixfiles_exclude_dirs"
	run -F check
	[[ $args == *"[-e][$tmp/fs/kept]"*"[-q][][$tmp/fs]" ]] ||
		fail "a link in a sticky directory is not followed: $args"
	[[ $out != *"$warning"* ]] ||
		fail "a link of the caller is reported: $out"
	# The report of setfiles shows a directory that is left out.
	if [ -n "$real" ]; then
		[[ $out == *"Would relabel $tmp/fs/open from "* ]] &&
			! visited "$out" ||
			fail "setfiles does not leave out $tmp/fs/kept alone: $out"
	fi
	count=$((count + 1))
}
check_followed
# Links are told from directories in every language.
PATH="$tmp/translated:$PATH" check_followed

# check_not_followed NAME LINK [COMMAND...] - with NAME excluded, the
# directory that LINK leads to is relabeled, and LINK is reported.
check_not_followed() {
	local name=$1 link=$2
	shift 2
	echo "$name" > "$tmp/conf/fixfiles_exclude_dirs"
	for mode in check "-N 2000-01-01 check"; do
		rm -f "$tmp/args"
		# shellcheck disable=SC2086
		out=$("$@" bash "$tmp/fixfiles" -F $mode < /dev/null 2>&1) ||
			fail "fixfiles $mode with $name excluded: $out"
		args=$(cat "$tmp/args" 2> /dev/null) ||
			fail "fixfiles $mode with $name excluded ran nothing"
		[[ $args == *"[-e][$name]"* && $args != *"[-e][$tmp/fs/kept]"* ]] ||
			fail "fixfiles $mode: $name is followed: $args"
		# Its mount is relabeled: named to setfiles, or with a
		# restorecon of its own for -N.
		[[ $args == *"[-q][][$tmp/fs][$tmp/fs/kept]" ]] ||
			[ "$mode $(wc -l < "$tmp/args")" = "-N 2000-01-01 check 2" ] ||
			fail "fixfiles $mode: $tmp/fs/kept is left out: $args"
		grep -q -F "fixfiles: $link $warning" <<< "$out" ||
			fail "fixfiles $mode: $link is not reported: $out"
		# These arguments look the same if setfiles or restorecon
		# follows the link that fixfiles did not.
		seen=$real
		[ "$mode" = check ] || seen=$real_restorecon
		[ -z "$seen" ] || visited "$out" ||
			fail "fixfiles $mode: $name: $tmp/fs/kept is not visited: $out"
		count=$((count + 1))
	done
}

check_not_followed "$tmp/fs/open/link" "$tmp/fs/open/link"
check_not_followed "$tmp/fs/to-open" "$tmp/fs/open/link"

# The link of another user takes a second user: root has one, and so has a
# user namespace with the subordinate user IDs of the caller.  Either has to
# be able to give the link away: a user namespace may come without the
# capability for that.
real_unshare=$(PATH=${PATH#"$tmp/bin:"} command -v unshare)
two_users=
[ "$(id -u)" = 0 ] || two_users="$real_unshare --map-root-user --map-auto"
ln -s kept "$tmp/fs/planted"
ln -s planted "$tmp/fs/to-planted"
if $two_users chown -h 1:1 "$tmp/fs/planted" 2> /dev/null; then
	check_not_followed "$tmp/fs/planted" "$tmp/fs/planted" $two_users
	check_not_followed "$tmp/fs/to-planted/" "$tmp/fs/planted" $two_users
else
	echo "SKIP: the link of another user: neither root nor a user namespace can change the owner of a link"
fi

echo "PASS: fixfiles excludes directories literally in $count modes"
