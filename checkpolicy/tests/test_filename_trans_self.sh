#!/bin/sh
#
# Named type_transition rules whose target set holds self together with
# the source type, directly or through an attribute.
#
set -eu

BASEDIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
CHECKPOLICY=${CHECKPOLICY:-"${BASEDIR}/../checkpolicy"}
CHECKMODULE=${CHECKMODULE:-"${BASEDIR}/../checkmodule"}
OUTDIR=$(mktemp -d "${TMPDIR:-/tmp}/filename-trans-self.XXXXXX")
trap 'rm -rf "$OUTDIR"' EXIT HUP INT TERM

# write_conf FILE RULE...
write_conf() {
    conf=$1
    shift
    {
        printf '%s\n' 'class dir' 'sid kernel' 'class dir { read add_name }' \
            'attribute userdomain;' \
            'type user_t, userdomain;' \
            'type staff_t, userdomain;' \
            'type user_tmp_t;' \
            'type staff_tmp_t;' \
            'allow userdomain self:dir { read add_name };'
        printf '%s\n' "$@"
        printf '%s\n' 'role r;' \
            'role r types { user_t staff_t user_tmp_t staff_tmp_t };' \
            'user u roles r;' 'sid kernel u:r:user_t'
    } > "$conf"
}

count=0

# Each pair holds a rule using self and the same rule with self expanded
# by hand; both must compile to the same kernel policy.
while IFS='|' read -r with_self expanded; do
    write_conf "$OUTDIR/self.conf" "$with_self"
    write_conf "$OUTDIR/expanded.conf" "$expanded"
    "$CHECKPOLICY" -o "$OUTDIR/self.bin" "$OUTDIR/self.conf"
    "$CHECKPOLICY" -o "$OUTDIR/expanded.bin" "$OUTDIR/expanded.conf"
    "$CHECKPOLICY" -b -F -o "$OUTDIR/self.out" "$OUTDIR/self.bin"
    "$CHECKPOLICY" -b -F -o "$OUTDIR/expanded.out" "$OUTDIR/expanded.bin"
    diff -u "$OUTDIR/expanded.out" "$OUTDIR/self.out"
    grep -q '^type_transition user_t user_t:dir user_tmp_t "scratch";$' "$OUTDIR/self.out"
    count=$((count + 1))
done <<'EOF'
type_transition user_t self:dir user_tmp_t "scratch";|type_transition user_t user_t:dir user_tmp_t "scratch";
type_transition user_t { self user_t }:dir user_tmp_t "scratch";|type_transition user_t user_t:dir user_tmp_t "scratch";
type_transition user_t { user_t self }:dir user_tmp_t "scratch";|type_transition user_t user_t:dir user_tmp_t "scratch";
type_transition user_t { self staff_t }:dir user_tmp_t "scratch";|type_transition user_t { user_t staff_t }:dir user_tmp_t "scratch";
type_transition user_t { self userdomain }:dir user_tmp_t "scratch";|type_transition user_t userdomain:dir user_tmp_t "scratch";
type_transition userdomain { self userdomain }:dir user_tmp_t "scratch";|type_transition userdomain userdomain:dir user_tmp_t "scratch";
type_transition userdomain { self user_t }:dir user_tmp_t "scratch";|type_transition user_t user_t:dir user_tmp_t "scratch"; type_transition staff_t { user_t staff_t }:dir user_tmp_t "scratch";
EOF

# The module compiler runs the same check.
cat > "$OUTDIR/self_mod.te" <<'EOF'
module self_mod 1.0;
require { class dir { read add_name }; }
attribute userdomain;
type user_t, userdomain;
type staff_t, userdomain;
type user_tmp_t;
type_transition user_t { self userdomain }:dir user_tmp_t "scratch";
EOF
"$CHECKMODULE" -m -o "$OUTDIR/self_mod.mod" "$OUTDIR/self_mod.te"
count=$((count + 1))

# A pair that a second rule repeats is still a duplicate, whichever of
# the two rules reaches it through self.
while IFS='|' read -r first second; do
    write_conf "$OUTDIR/dup.conf" "$first" "$second"
    if "$CHECKPOLICY" -o "$OUTDIR/dup.bin" "$OUTDIR/dup.conf" 2> "$OUTDIR/dup.err"; then
        echo "unexpected duplicate filename transition acceptance: $first $second" >&2
        exit 1
    fi
    if ! grep -q 'duplicate filename transition for: filename_trans scratch user_t user_t:dir' "$OUTDIR/dup.err"; then
        echo "unexpected error for: $first $second" >&2
        cat "$OUTDIR/dup.err" >&2
        exit 1
    fi
    count=$((count + 1))
done <<'EOF'
type_transition user_t { self userdomain }:dir user_tmp_t "scratch";|type_transition user_t user_t:dir user_tmp_t "scratch";
type_transition user_t { self userdomain }:dir user_tmp_t "scratch";|type_transition user_t self:dir staff_tmp_t "scratch";
type_transition user_t user_t:dir user_tmp_t "scratch";|type_transition user_t { self userdomain }:dir user_tmp_t "scratch";
type_transition user_t self:dir user_tmp_t "scratch";|type_transition userdomain { self staff_t }:dir user_tmp_t "scratch";
EOF

printf 'PASS %s filename transition self cases\n' "$count"
