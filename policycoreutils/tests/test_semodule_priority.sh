#!/bin/sh
#
# semodule -X/--priority must only accept a decimal priority between 1 and
# 999. Anything else has to fail with "Invalid priority" instead of being
# truncated to a valid value and used for the operations that follow.
#
set -eu

SEMODULE=${SEMODULE:-./semodule/semodule}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT HUP INT TERM

# Private store: nothing is read from or written to the host configuration,
# and the policy is neither loaded nor used to relabel anything.
# System mkdir may link libselinux without the sanitizer runtime.
LD_LIBRARY_PATH= mkdir -p "$tmp/root/etc/selinux" "$tmp/root/var/lib/selinux"
cat > "$tmp/root/etc/selinux/semanage.conf" <<'CONF'
module-store = direct
[setfiles]
path = /bin/true
[end]
[sefcontext_compile]
path = /bin/true
[end]
CONF

cat > "$tmp/prio.cil" <<'CIL'
(handleunknown allow)
(sid kernel)
(sidorder (kernel))
(sidcontext kernel (system_u system_r kernel_t ((s0) (s0))))
(user system_u)
(role system_r)
(type kernel_t)
(userrole system_u system_r)
(roletype system_r kernel_t)
(sensitivity s0)
(sensitivityorder (s0))
(userlevel system_u (s0))
(userrange system_u ((s0) (s0)))
(class file (read))
(classorder (file))
(allow kernel_t kernel_t (file (read)))
CIL

run_semodule() {
	"$SEMODULE" -p "$tmp/root" -s test -n "$@"
}

fail() {
	echo "FAIL: $*" >&2
	exit 1
}

# 65636 is 65536 + 100 and -65436 is 100 - 65536; the two 20 digit values
# are 2^64 + 100 and 100 - 2^64. In 4O0 the middle character is a letter.
for priority in 0 1000 65536 65636 -1 -65436 \
		18446744073709551716 -18446744073709551516 \
		4O0 200x 100,400 0x64 1e2 x ''; do
	if run_semodule -X "$priority" -i "$tmp/prio.cil" \
		> "$tmp/out" 2> "$tmp/err"; then
		cat "$tmp/err" >&2
		fail "-X '$priority' was accepted"
	fi
	if ! grep -q 'Invalid priority' "$tmp/err"; then
		cat "$tmp/err" >&2
		fail "-X '$priority' did not report an invalid priority"
	fi
	run_semodule -lfull > "$tmp/list"
	if grep -q ' prio ' "$tmp/list"; then
		cat "$tmp/list" >&2
		fail "-X '$priority' installed a module"
	fi
done

for priority in 1 400 999; do
	if ! run_semodule -X "$priority" -i "$tmp/prio.cil" \
		> "$tmp/out" 2> "$tmp/err"; then
		cat "$tmp/err" >&2
		fail "-X $priority was rejected"
	fi
	run_semodule -lfull > "$tmp/list"
	if ! grep -q "^$(printf '%03d' "$priority") prio " "$tmp/list"; then
		cat "$tmp/list" >&2
		fail "-X $priority did not install at priority $priority"
	fi
done

if [ "$(grep -c ' prio ' "$tmp/list")" -ne 3 ]; then
	cat "$tmp/list" >&2
	fail "expected exactly three installed copies"
fi

echo "semodule priority tests passed"
