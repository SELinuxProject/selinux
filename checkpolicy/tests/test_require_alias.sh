#!/bin/sh
set -eu

CHECKPOLICY=${CHECKPOLICY:-./checkpolicy}
CHECKMODULE=${CHECKMODULE:-./checkmodule}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT HUP INT TERM

cat > "$tmp/prefix" <<'EOF'
class file
sid kernel
class file { read write }
type primary_t;
type other_t;
allow other_t self:file read;
EOF
cat > "$tmp/suffix" <<'EOF'
role role_r;
role role_r types { primary_t other_t };
user user_u roles role_r;
sid kernel user_u:role_r:other_t
EOF

# The typealias statement in a block that is disabled, in one that is enabled
# and in the global block, and blocks that depend on the alias.
disabled='optional { require { type missing_t; } typealias primary_t alias alias_t; }'
enabled='optional { require { type other_t; } typealias primary_t alias alias_t; }'
global='typealias primary_t alias alias_t;'
require='optional { require { type alias_t; } allow alias_t other_t:file write; }'
again='optional { require { type alias_t; } allow alias_t self:file read; }'
chained='optional { require { type alias_t; } typealias alias_t alias second_t; allow second_t other_t:file write; }'
second='optional { require { type alias_t; } typealias alias_t alias second_t; }
optional { require { type second_t; } allow second_t other_t:file write; }'

compile() {
    cat "$tmp/prefix" > "$tmp/input.conf"
    printf '%s\n' "$@" >> "$tmp/input.conf"
    cat "$tmp/suffix" >> "$tmp/input.conf"
    "$CHECKPOLICY" -o "$tmp/policy.bin" "$tmp/input.conf" > /dev/null
}

# A requirement on an alias is met by the block that declares the alias and
# not by its primary type, which is available in all of these policies.  The
# rule of the requiring block is written for the alias and applies to the
# primary type.
count=0
check() {
    expected=$1
    shift
    compile "$@"
    "$CHECKPOLICY" -b -F -o "$tmp/output.conf" "$tmp/policy.bin" > /dev/null
    if grep -qxF 'allow primary_t other_t:file { write };' "$tmp/output.conf"; then
        actual=enabled
    else
        actual=disabled
    fi
    if [ "$actual" != "$expected" ]; then
        echo "block requiring an alias is $actual, expected $expected:" >&2
        printf '%s\n' "$@" >&2
        exit 1
    fi
    count=$((count + 1))
}

check disabled 'optional { require { type missing_t; } type alias_t; }' "$require"
check disabled "$disabled" "$require"
check enabled "$enabled" "$require"
check enabled "$global" "$require"
check disabled "$require" "$disabled"
check disabled "$disabled" "$require" "$again"
check enabled "$enabled" "$require" "$again"
check enabled "$enabled" "$again" "$require"
check enabled "optional { require { type other_t; } $global $require }"
check disabled "optional { require { type missing_t; } $global $require }"
check enabled "$require" "$enabled"
check enabled "$require" "$global"
check enabled "$enabled" "$chained"
check enabled "$enabled" "$second"

# An alias is still not an attribute.
if compile "$enabled" 'optional { require { attribute alias_t; } allow alias_t other_t:file write; }' 2> "$tmp/error"; then
    echo 'unexpected acceptance of a type alias required as an attribute' >&2
    exit 1
fi
count=$((count + 1))

# The CIL form of a module names the alias in the block that requires it and
# keeps the typealias statement, also for the type with the value 1.
cat > "$tmp/require_alias.te" <<EOF
module require_alias 1.0;
require { type primary_t; type other_t; class file write; }
$enabled
$require
EOF
"$CHECKMODULE" -m -C -o "$tmp/require_alias.cil" "$tmp/require_alias.te" > /dev/null
for statement in \
    '(typealias alias_t)' \
    '(typealiasactual alias_t primary_t)' \
    '(typeattributeset cil_gen_require alias_t)' \
    '(allow alias_t other_t (file (write)))'; do
    if ! grep -qF "$statement" "$tmp/require_alias.cil"; then
        echo "missing from the CIL form of the module: $statement" >&2
        exit 1
    fi
    count=$((count + 1))
done
printf 'PASS %s required-alias compiler cases\n' "$count"
