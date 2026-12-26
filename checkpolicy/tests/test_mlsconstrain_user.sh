#!/bin/sh
set -eu

# The grammar places mlsconstrain and mlsvalidatetrans in front of the user
# statements; a user declared further down must still be usable in them.

BASEDIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
CHECKPOLICY=${CHECKPOLICY:-"${BASEDIR}/../checkpolicy"}
CHECKMODULE=${CHECKMODULE:-"${BASEDIR}/../checkmodule"}
tmp=$(mktemp -d "${TMPDIR:-/tmp}/mlsconstrain-user.XXXXXX")
trap 'rm -rf "$tmp"' EXIT HUP INT TERM

# Write an MLS policy that carries the statement $1 in its MLS section.  The
# optional block requires a user before it is declared and declares another.
generate() {
    cat > "$tmp/input.conf" <<EOF
class file
sid kernel
class file { read write }
sensitivity s0;
sensitivity s1;
dominance { s0 s1 }
level s0;
level s1;
$1
type type_t;
allow type_t self:file read;
role role_r;
role role_r types type_t;
optional {
    require { user third_u; }
    user optional_u roles role_r level s0 range s0;
}
user first_u roles role_r level s0 range s0 - s1;
user second_u roles role_r level s0 range s0 - s1;
user third_u roles role_r level s0 range s0 - s1;
sid kernel first_u:role_r:type_t:s0
EOF
}

# Both compilers take the statement, the binary policy written back as a
# policy.conf still has it word for word, and that file compiles identically.
count=0
accept() {
    generate "$1"
    "$CHECKMODULE" -M -o "$tmp/base.mod" "$tmp/input.conf" > /dev/null
    "$CHECKPOLICY" -M -o "$tmp/policy.bin" "$tmp/input.conf" > /dev/null
    "$CHECKPOLICY" -M -b -F -o "$tmp/output.conf" "$tmp/policy.bin" > /dev/null
    if ! grep -qxF "$1" "$tmp/output.conf"; then
        echo "statement missing from the decompiled policy.conf: $1" >&2
        exit 1
    fi
    "$CHECKPOLICY" -M -o "$tmp/output.bin" "$tmp/output.conf" > /dev/null
    cmp "$tmp/policy.bin" "$tmp/output.bin"
    count=$((count + 1))
}

# The compiler refuses the statement $1 and reports the error $2.
reject() {
    generate "$1"
    if "$CHECKPOLICY" -M -o "$tmp/policy.bin" "$tmp/input.conf" > /dev/null 2> "$tmp/error" ||
        ! grep -qF "$2" "$tmp/error"; then
        echo "wanted the error '$2' from: $1" >&2
        cat "$tmp/error" >&2
        exit 1
    fi
    count=$((count + 1))
}

accept 'mlsconstrain file { write } (l1 domby l2 or u1 == first_u);'
accept 'mlsconstrain file { write } (l1 domby l2 or u2 != second_u);'
accept 'mlsconstrain file { write } (l1 domby l2 or u1 == { first_u third_u });'
accept 'mlsvalidatetrans file (l1 domby l2 or u3 == third_u);'

# Naming a user that does not exist, or one that only an optional block
# declares, remains an error, the same as it is for a role.
reject 'mlsconstrain file { write } (l1 domby l2 or u1 == missing_u);' \
    'unknown user missing_u'
reject 'mlsconstrain file { write } (l1 domby l2 or u1 == optional_u);' \
    'user optional_u is not within scope'

printf 'PASS %s MLS constraint user tests\n' "$count"
