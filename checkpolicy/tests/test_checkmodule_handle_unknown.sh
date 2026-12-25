#!/bin/sh
set -eu

BASEDIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
CHECKMODULE=${CHECKMODULE:-"${BASEDIR}/../checkmodule"}
OUTDIR=$(mktemp -d "${TMPDIR:-/tmp}/checkmodule-handle-unknown.XXXXXX")
trap 'rm -rf "$OUTDIR"' EXIT HUP INT TERM

fail() {
    echo "FAIL $*" >&2
    exit 1
}

# Print the handle_unknown setting of a CIL file written by checkmodule -C.
cil_setting() {
    sed -n 's/^(handleunknown \(.*\))$/\1/p' "$1"
}

# Print the handle_unknown setting of a binary base module.
module_setting() {
    "$CHECKMODULE" -b -C -o "$OUTDIR/check.cil" "$1" > /dev/null
    cil_setting "$OUTDIR/check.cil"
}

count=0
for in in allow deny reject; do
    "$CHECKMODULE" -U "$in" -o "$OUTDIR/$in.mod" \
        "$BASEDIR/policy_minimal.conf" > /dev/null
    got=$(module_setting "$OUTDIR/$in.mod")
    [ "$got" = "$in" ] || fail "checkmodule -U $in wrote $got"

    # Without -U, rewriting a binary base module keeps its setting.
    "$CHECKMODULE" -b -o "$OUTDIR/out.mod" "$OUTDIR/$in.mod" > /dev/null
    got=$(module_setting "$OUTDIR/out.mod")
    [ "$got" = "$in" ] || fail "checkmodule -b: $in became $got"
    count=$((count + 1))

    # With -U, the requested setting reaches binary and CIL output alike.
    for want in allow deny reject; do
        "$CHECKMODULE" -b -U "$want" -o "$OUTDIR/out.mod" \
            "$OUTDIR/$in.mod" > /dev/null
        got=$(module_setting "$OUTDIR/out.mod")
        [ "$got" = "$want" ] || fail "checkmodule -b -U $want: $in became $got"

        "$CHECKMODULE" -b -C -U "$want" -o "$OUTDIR/out.cil" \
            "$OUTDIR/$in.mod" > /dev/null
        got=$(cil_setting "$OUTDIR/out.cil")
        [ "$got" = "$want" ] ||
            fail "checkmodule -b -C -U $want: $in became $got"
        count=$((count + 2))
    done
done

# The setting is only valid in a base module, for binary input as for source.
cat > "$OUTDIR/nonbase.te" <<'EOT'
module nonbase 1.0;
require {
	class CLASS1 { PERM1 };
	type TYPE1;
}
allow TYPE1 self:CLASS1 PERM1;
EOT
"$CHECKMODULE" -m -o "$OUTDIR/nonbase.mod" "$OUTDIR/nonbase.te" > /dev/null
for want in allow reject; do
    if "$CHECKMODULE" -b -U "$want" -o "$OUTDIR/out.mod" \
        "$OUTDIR/nonbase.mod" > /dev/null 2>&1; then
        fail "checkmodule -b -U $want accepted for a non-base module"
    fi
    count=$((count + 1))
done
"$CHECKMODULE" -b -U deny -o "$OUTDIR/out.mod" "$OUTDIR/nonbase.mod" > /dev/null
"$CHECKMODULE" -b -o "$OUTDIR/out.mod" "$OUTDIR/nonbase.mod" > /dev/null
cmp "$OUTDIR/nonbase.mod" "$OUTDIR/out.mod"
count=$((count + 2))

printf 'PASS %s checkmodule binary-input handle_unknown cases\n' "$count"
