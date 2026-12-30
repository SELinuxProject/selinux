#!/bin/sh
#
# semodule -n must not load a policy at any point of the transaction.
# Beginning a transaction recovers from an earlier failed commit, which
# reloads the previous policy.  With -n no reload must be attempted then
# either: the option used to be passed to the library only just before
# the commit.  When every load is refused, as happens once
# secure_mode_policyload is set, a transaction with -n still succeeds.
#
set -eu

SEMODULE=${SEMODULE:-./semodule/semodule}
SHIM=${SHIM:-$(pwd)/tests/loaded_store.so}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT HUP INT TERM

# Private store, with a load_policy of the test: it counts its runs and
# fails while the file "refuse" is there.
# System mkdir may link libselinux without the sanitizer runtime.
LD_LIBRARY_PATH= mkdir -p "$tmp/root/etc/selinux" "$tmp/root/var/lib/selinux"
cat > "$tmp/root/etc/selinux/semanage.conf" <<CONF
module-store = direct
[setfiles]
path = /bin/true
[end]
[sefcontext_compile]
path = /bin/true
[end]
[load_policy]
path = /bin/sh
args = $tmp/load.sh
[end]
CONF
cat > "$tmp/load.sh" <<LOAD
unset LD_PRELOAD
echo run >> "$tmp/runs"
test ! -e "$tmp/refuse"
LOAD
: > "$tmp/runs"

cat > "$tmp/base.cil" <<'CIL'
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
echo '(type refused_t)' > "$tmp/refused.cil"

record=$tmp/root/etc/selinux/test/.semanage-prev/record

# The store of the test is the one that libsemanage loads the policy of.
run_semodule() {
	LD_PRELOAD="$SHIM" LOADED_STORE="$tmp/root/etc/selinux/test" \
		"$SEMODULE" -p "$tmp/root" -s test "$@" 2> "$tmp/err"
}

runs() {
	wc -l < "$tmp/runs" | tr -d ' '
}

fail() {
	echo "FAIL: $*" >&2
	exit 1
}

run_semodule -i "$tmp/base.cil" || { cat "$tmp/err" >&2; fail "the first commit fails"; }
[ "$(runs)" -eq 1 ] || fail "the policy of the test store is not loaded: $(runs) runs"

# Every load is refused: the commit fails and cannot load the policy of
# before again, which is left to the next transaction.
: > "$tmp/refuse"
if run_semodule -i "$tmp/refused.cil"; then
	fail "a commit goes through while the policy is refused"
fi
[ -e "$record" ] || { cat "$tmp/err" >&2; fail "nothing is left for the next transaction"; }
before=$(runs)

# With -n that transaction begins, and no policy is loaded for it.
run_semodule -n -B ||
	{ cat "$tmp/err" >&2; fail "semodule -n -B does not go through"; }
[ "$(runs)" -eq "$before" ] || fail "semodule -n has load_policy run"
[ ! -e "$record" ] || fail "semodule -n -B leaves the record of the failed commit"
# Nothing is left for a later transaction to load: that is said.
grep -q "The previous policy was not reloaded" "$tmp/err" ||
	{ cat "$tmp/err" >&2; fail "semodule -n -B does not say that the previous policy was not reloaded"; }
if run_semodule -n -l | grep -q '^refused$'; then
	fail "the module of the failed commit is in the store"
fi

# and with the loads working again, one that loads
rm "$tmp/refuse"
run_semodule -B || { cat "$tmp/err" >&2; fail "semodule -B fails afterwards"; }
[ "$(runs)" -gt "$before" ] || fail "semodule -B does not load the policy"

echo "semodule noreload: passed"
