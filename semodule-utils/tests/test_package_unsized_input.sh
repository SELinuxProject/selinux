#!/bin/sh
#
# A pipe or a procfs file has an st_size of 0 whatever it contains.
# semodule_package may treat such an input as empty only if it really is.
#
set -eu

# semodule_package is the one built in this tree, not the installed one
top=$(dirname -- "$0")/..
CHECKMODULE=${CHECKMODULE:-checkmodule}
SEMODULE_PACKAGE=${SEMODULE_PACKAGE:-$top/semodule_package/semodule_package}
fixtures=$(dirname -- "$0")/bad-data/fixtures
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT HUP INT TERM

# usage: package OPTION PATH
package() {
	rm -f "$tmp/out.pp"
	"$SEMODULE_PACKAGE" -o "$tmp/out.pp" -m "$tmp/base.mod" "$1" "$2"
}

expect_refused() {
	if package "$1" "$2" 2>"$tmp/err"; then
		echo "FAIL: $1 $2: data dropped without an error" >&2
		exit 1
	fi
	if [ -e "$tmp/out.pp" ] ||
	   ! grep -q 'Failed to determine the size' "$tmp/err"; then
		echo "FAIL: $1 $2: unexpected failure" >&2
		cat "$tmp/err" >&2
		exit 1
	fi
}

expect_empty() {
	package "$1" "$2"
	cmp "$tmp/bare.pp" "$tmp/out.pp"
}

# a base module, since only base may carry the -s and -u sections
"$CHECKMODULE" -o "$tmp/base.mod" "$fixtures/base/minimal_base.conf"
"$SEMODULE_PACKAGE" -o "$tmp/bare.pp" -m "$tmp/base.mod"
: > "$tmp/empty"

for opt in -f -s -u -n; do
	echo data | expect_refused "$opt" /dev/stdin
	expect_refused "$opt" /proc/self/status

	: | expect_empty "$opt" /dev/stdin
	expect_empty "$opt" /dev/null
	expect_empty "$opt" "$tmp/empty"
done

echo "semodule_package unsized input tests passed"
