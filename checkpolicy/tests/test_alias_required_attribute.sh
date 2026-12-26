#!/bin/sh
set -eu

# An identifier required as an attribute by some block must not also become a
# type alias, no matter which of the two statements the compiler sees first.

BASEDIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
CHECKPOLICY=${CHECKPOLICY:-"${BASEDIR}/../checkpolicy"}
CHECKMODULE=${CHECKMODULE:-"${BASEDIR}/../checkmodule"}
tmp=$(mktemp -d "${TMPDIR:-/tmp}/alias-required-attribute.XXXXXX")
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
cat > "$tmp/header" <<'EOF'
module alias_required_attribute 1.0;
require { type primary_t; type other_t; class file write; }
EOF

# Each helper reads statements from stdin and compiles them, once embedded in
# a monolithic policy and once as the body of a module.
policy() {
    cat "$tmp/prefix" - "$tmp/suffix" > "$tmp/policy.conf"
    "$CHECKPOLICY" -o "$tmp/policy.bin" "$tmp/policy.conf"
}

module() {
    cat "$tmp/header" - > "$tmp/alias_required_attribute.te"
    "$CHECKMODULE" -m -o "$tmp/alias_required_attribute.mod" "$tmp/alias_required_attribute.te"
}

# check EXPECTED STATEMENT...: run both compilers over the statements.  They
# are "accepted" on success and "rejected" only when the compiler complains
# about the attribute/type clash; any other failure is a broken test case.
count=0
check() {
    expected=$1
    shift
    for compiler in policy module; do
        if printf '%s\n' "$@" | "$compiler" > /dev/null 2> "$tmp/error"; then
            actual=accepted
        elif grep -qF 'Identifier reader used as both an attribute and a type' "$tmp/error"; then
            actual=rejected
        else
            actual=failed
        fi
        if [ "$actual" != "$expected" ]; then
            echo "$compiler: $actual, expected $expected:" >&2
            printf '%s\n' "$@" >&2
            cat "$tmp/error" >&2
            exit 1
        fi
        count=$((count + 1))
    done
}

rule='allow reader other_t:file write;'
as_attribute="optional { require { attribute reader; } $rule }"
as_type="optional { require { type reader; } $rule }"

for alias in \
    'typealias primary_t alias reader;' \
    'typealias primary_t alias { first_t reader };' \
    'type new_t alias reader;' \
    'optional { require { type other_t; } typealias primary_t alias reader; }' \
    'optional { require { type missing_t; } typealias primary_t alias reader; }'; do
    check rejected "$as_attribute" "$alias"
    check rejected "$alias" "$as_attribute"
    # Requiring the name as a type leaves it free to be declared as an alias.
    check accepted "$as_type" "$alias"
    check accepted "$alias" "$as_type"
done
check rejected "optional { require { attribute reader; } typealias primary_t alias reader; $rule }"

# Without an alias the unmet requirement is harmless, and the attribute may
# still be declared for real afterwards.
check accepted "$as_attribute"
check accepted "$as_attribute" 'attribute reader;'
printf 'PASS %s alias and required attribute compiler cases\n' "$count"
