#!/bin/sh
set -eu

# A typealias statement declares the alias, not the type it names. An
# optional block that requires a type and gives it an alias must not count
# as a declaration of that type.

BASEDIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
CHECKPOLICY=${CHECKPOLICY:-"${BASEDIR}/../checkpolicy"}
tmp=$(mktemp -d "${TMPDIR:-/tmp}/typealias-optional.XXXXXX")
trap 'rm -rf "$tmp"' EXIT HUP INT TERM

cat > "$tmp/prefix" <<'EOF'
class file
sid kernel
class file { read write }
type source_t;
type ordinary_t;
allow source_t self:file read;
EOF
cat > "$tmp/suffix" <<'EOF'
role role_r;
role role_r types { source_t ordinary_t };
user user_u roles role_r;
sid kernel user_u:role_r:source_t
EOF

# compile NAME: compile the statements on stdin and decompile the result
compile() {
    cat "$tmp/prefix" - "$tmp/suffix" > "$tmp/$1.conf"
    "$CHECKPOLICY" -o "$tmp/$1.bin" "$tmp/$1.conf"
    "$CHECKPOLICY" -b -F -o "$tmp/$1.out" "$tmp/$1.bin" > /dev/null
}

# check NAME EXPECTED STATEMENT...: the statements must compile to the same
# policy as EXPECTED, which is written without optional blocks
count=0
check() {
    name=$1
    expected=$2
    shift 2
    printf '%s\n' "$expected" | compile expected
    printf '%s\n' "$@" | compile "$name"
    if ! diff -u "$tmp/expected.out" "$tmp/$name.out"; then
        echo "FAIL $name" >&2
        exit 1
    fi
    count=$((count + 1))
}

# absent_t is declared only in an optional block that is disabled
absent='optional { require { type missing_t; } type absent_t; }'
typealias='typealias absent_t alias absent_alias_t;'
allow_write='allow ordinary_t self:file write;'
allow_read='allow ordinary_t self:file read;'

# Neither the block that gives absent_t an alias nor another block that
# requires absent_t is enabled, whatever the order of the blocks.
check absent '' \
    "$absent" \
    "optional { require { type absent_t; } $typealias $allow_write }" \
    "optional { require { type absent_t; } $allow_read }"
check absent_last '' \
    "optional { require { type absent_t; } $allow_read }" \
    "optional { require { type absent_t; } $typealias $allow_write }" \
    "$absent"
# The else branch of the aliasing block is taken.
check absent_else "$allow_read" \
    "$absent" \
    "optional { require { type absent_t; } $typealias $allow_write }" \
    "else { $allow_read }"

# An alias of an available type is declared by its block and can be
# required by other blocks, before and after its declaration.
typealias='typealias ordinary_t alias ordinary_alias_t;'
allow_write='allow ordinary_alias_t self:file write;'
check present "$typealias $allow_write" \
    "optional { require { type ordinary_t; } $typealias $allow_write }"
check required_before "$typealias $allow_write" \
    "optional { require { type ordinary_alias_t; } $allow_write }" \
    "$typealias"
check required_after "$typealias $allow_write" \
    "$typealias" \
    "optional { require { type ordinary_alias_t; } $allow_write }"
check required_optional "$typealias $allow_write $allow_read" \
    "optional { require { type ordinary_alias_t; } $allow_write }" \
    "optional { require { type ordinary_t; } $typealias $allow_read }"

printf 'PASS %s typealias in optional block cases\n' "$count"
