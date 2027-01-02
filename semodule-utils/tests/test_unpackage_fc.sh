#!/bin/sh
#
# The fcfile given to semodule_unpackage has to end up with the file contexts
# of the package that was unpacked, and so be empty when the package has none.
#
set -eu

# the programs are the ones built in this tree, not the installed ones
top=$(dirname -- "$0")/..
CHECKMODULE=${CHECKMODULE:-checkmodule}
SEMODULE_PACKAGE=${SEMODULE_PACKAGE:-$top/semodule_package/semodule_package}
SEMODULE_UNPACKAGE=${SEMODULE_UNPACKAGE:-$top/semodule_package/semodule_unpackage}

fixtures=$(dirname -- "$0")/bad-data/fixtures
fc=$fixtures/file_contexts/good.mod.fc
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT HUP INT TERM

fail() {
	echo "FAIL: $*" >&2
	exit 1
}

"$CHECKMODULE" -M -m -o "$tmp/test_good.mod" "$fixtures/modules/good.te"
"$SEMODULE_PACKAGE" -o "$tmp/fc.pp" -m "$tmp/test_good.mod" -f "$fc"
"$SEMODULE_PACKAGE" -o "$tmp/nofc.pp" -m "$tmp/test_good.mod"

"$SEMODULE_UNPACKAGE" "$tmp/fc.pp" "$tmp/out.mod" "$tmp/out.fc"
cmp "$fc" "$tmp/out.fc" || fail "file contexts were not extracted"

"$SEMODULE_UNPACKAGE" "$tmp/nofc.pp" "$tmp/out.mod" "$tmp/out.fc"
[ ! -s "$tmp/out.fc" ] || fail "fcfile still has the previous package's content"

"$SEMODULE_PACKAGE" -o "$tmp/want.pp" -m "$tmp/out.mod"
"$SEMODULE_PACKAGE" -o "$tmp/got.pp" -m "$tmp/out.mod" -f "$tmp/out.fc"
cmp "$tmp/want.pp" "$tmp/got.pp" || fail "repackaging added file contexts"

"$SEMODULE_UNPACKAGE" "$tmp/nofc.pp" "$tmp/out.mod" "$tmp/new.fc"
[ -f "$tmp/new.fc" ] || fail "missing fcfile was not created"
[ ! -s "$tmp/new.fc" ] || fail "newly created fcfile is not empty"

if "$SEMODULE_UNPACKAGE" "$tmp/nofc.pp" "$tmp/out.mod" "$tmp" 2>/dev/null; then
	fail "fcfile that cannot be opened was not reported"
fi

"$SEMODULE_UNPACKAGE" "$tmp/nofc.pp" "$tmp/out.mod"

echo "PASS semodule_unpackage fcfile"
