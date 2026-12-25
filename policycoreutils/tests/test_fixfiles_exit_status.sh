#!/bin/sh
#
# fixfiles must not exit with 0 when setfiles or restorecon failed while it
# relabeled all file systems (with and without -M), the files of packages
# (-R), recently changed files (-N) or files whose rule changed (-C).
#
# fixfiles runs from a copy that takes its mount table, its configuration and
# setfiles/restorecon from a scratch directory, and the commands it needs for
# -M, -R and -N are stand-ins found first in PATH. Neither root nor an SELinux
# kernel is needed and nothing outside the scratch directory is touched.
#

set -u

BASEDIR=$(dirname -- "$0")
FIXFILES=${FIXFILES:-${BASEDIR}/../scripts/fixfiles}
WORK=$(mktemp -d "${TMPDIR:-/tmp}/fixfiles-exit-status.XXXXXX") || exit 1
LOG="${WORK}/labeled"
PASS=0
FAIL=0

cleanup() {
	rm -rf "${WORK}"
}
trap cleanup EXIT

mkdir "${WORK}/bin"

# setfiles and restorecon: log every path, fail like setfiles if one is "bad".
cat > "${WORK}/bin/setfiles" <<EOF
#!/bin/bash
status=0
paths="\$*"
case " \$* " in *" -f - "*) paths="\$paths \$(tr '\\0' '\\n')" ;; esac
for path in \$paths; do
	echo "\$path" >> "${LOG}"
	case "\$path" in */bad) status=255 ;; esac
done
exit \$status
EOF
ln -s setfiles "${WORK}/bin/restorecon"

# unshare -m COMMAND...: run COMMAND here; there is nothing to unshare from.
cat > "${WORK}/bin/unshare" <<EOF
#!/bin/bash
shift
exec "\$@"
EOF

# mount --bind and umount: nothing to do.
cat > "${WORK}/bin/mount" <<EOF
#!/bin/bash
exit 0
EOF
cp "${WORK}/bin/mount" "${WORK}/bin/umount"

# rpm -q --qf ... PACKAGE: each package owns one installed file.
cat > "${WORK}/bin/rpm" <<EOF
#!/bin/bash
echo "0 /fixfiles-test/\${!#}"
EOF

# find FILESYSTEM -mount -newermt DATE -print0: the file system itself is new.
cat > "${WORK}/bin/find" <<EOF
#!/bin/bash
printf '%s\\0' "\$1"
EOF

chmod +x "${WORK}/bin/setfiles" "${WORK}/bin/unshare" "${WORK}/bin/mount" \
	"${WORK}/bin/umount" "${WORK}/bin/rpm" "${WORK}/bin/find"

sed -e "s|^SETFILES=.*|SETFILES=${WORK}/bin/setfiles|" \
    -e "s|^RESTORECON=.*|RESTORECON=${WORK}/bin/restorecon|" \
    -e "s|^SELINUX_CONFDIRS=.*|SELINUX_CONFDIRS=${WORK}/etc|" \
    -e "s|/proc/self/mounts|${WORK}/mounts|g" \
    -e "s|/usr/sbin/genhomedircon|${WORK}/bin/genhomedircon|g" \
    -e "s|mktemp -p /run|mktemp -p ${WORK}|" \
    -e "s|find /tmp/ -mindepth 1 -delete|:|" \
    "${FIXFILES}" > "${WORK}/fixfiles"

# Never run a copy that could still reach the labels of this system.
if grep -q -e '/proc/self/mounts' -e '/sbin/' "${WORK}/fixfiles" ||
   ! grep -q -x "SETFILES=${WORK}/bin/setfiles" "${WORK}/fixfiles"; then
	echo "FAIL: cannot point ${FIXFILES} at ${WORK}" >&2
	exit 1
fi

# mounts NAME...: the labeled, read-write file systems fixfiles will find.
mounts() {
	: > "${WORK}/mounts"
	for name in "$@"; do
		echo "/dev/${name} /fixfiles-test/${name} ext4 rw,seclabel,relatime 0 0" >> "${WORK}/mounts"
	done
}

# file_contexts NAME...: the rules installed now; there were none before.
mkdir -p "${WORK}/etc/targeted/contexts/files"
: > "${WORK}/file_contexts.pre"
file_contexts() {
	: > "${WORK}/etc/targeted/contexts/files/file_contexts"
	for name in "$@"; do
		echo "/fixfiles-test/${name} system_u:object_r:etc_t:s0" >> "${WORK}/etc/targeted/contexts/files/file_contexts"
	done
}

# expect STATUS PATH ARGUMENTS...: fixfiles ARGUMENTS must exit with STATUS
# and must have handed PATH to setfiles or restorecon.
expect() {
	want=$1
	path=$2
	shift 2

	: > "${LOG}"
	echo n | PATH="${WORK}/bin:${PATH}" bash "${WORK}/fixfiles" "$@" > "${WORK}/output" 2>&1
	got=$?

	if [ "${got}" -ne "${want}" ]; then
		echo "FAIL: fixfiles $* exits with ${got}, expected ${want}" >&2
	elif ! grep -q "/fixfiles-test/${path}\$" "${LOG}"; then
		echo "FAIL: fixfiles $* did not label /fixfiles-test/${path}" >&2
	else
		echo "==== fixfiles $* exits with ${got}"
		PASS=$((PASS + 1))
		return
	fi
	sed -e 's/^/    /' "${WORK}/output" >&2
	FAIL=$((FAIL + 1))
}

# Nothing fails: exit status 0.
mounts good
file_contexts good
expect 0 good restore
expect 0 good check
expect 0 good verify
expect 0 good relabel
expect 0 good -M restore
expect 0 good -R good restore
expect 0 good -N 2000-01-01 restore
[ -x /usr/bin/diff ] && expect 0 good -C "${WORK}/file_contexts.pre" restore

# setfiles fails on one of the file systems it is given.
mounts bad good
file_contexts bad good
expect 255 good restore
expect 255 good check
expect 255 good verify
expect 255 good relabel

# -M: setfiles runs once per file system and fails on the first one; the
# second one is still labeled.
expect 255 good -M restore

# -R: restorecon runs once per package and fails on the first one; the second
# one is still labeled.
expect 255 good -R bad,good restore

# -N: restorecon runs once per file system and fails on the first one; the
# second one is still labeled.
expect 255 good -N 2000-01-01 restore

# -C: restorecon fails on one of the paths whose rule changed.
[ -x /usr/bin/diff ] && expect 255 good -C "${WORK}/file_contexts.pre" restore

echo "==== ${PASS} passed, ${FAIL} failed"
[ "${FAIL}" -eq 0 ]
