#!/bin/sh
#
# The kernel does not load a policy in which the bounds of a type, a role or
# a user are more than three deep, and libsepol does not read one in which
# those of a type are. secilc has to refuse it, and to compile the deepest
# bounds that are allowed into a policy that checkpolicy reads.
#
set -eu

BASEDIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
SECILC=${SECILC:-"${BASEDIR}/../secilc"}
CHECKPOLICY=${CHECKPOLICY:-checkpolicy}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT HUP INT TERM

fail() {
    echo "FAIL: $*" >&2
    exit 1
}

# policy KIND DEPTH: a policy in which the last of DEPTH + 1 types, roles or
# users has DEPTH of them above it
policy() {
    cat << 'EOF2'
(class CLASS (PERM))
(classorder (CLASS))
(sid SID)
(sidorder (SID))
(user USER)
(role ROLE)
(type TYPE)
(category CAT)
(categoryorder (CAT))
(sensitivity SENS)
(sensitivityorder (SENS))
(sensitivitycategory SENS (CAT))
(allow TYPE self (CLASS (PERM)))
(roletype ROLE TYPE)
(userrole USER ROLE)
(userlevel USER (SENS))
(userrange USER ((SENS)(SENS (CAT))))
(sidcontext SID (USER ROLE TYPE ((SENS)(SENS))))
EOF2
    i=0
    while [ "$i" -le "$2" ]; do
        echo "($1 $1$i)"
        if [ "$1" = user ]; then
            echo "(userrole user$i ROLE)"
            echo "(userlevel user$i (SENS))"
            echo "(userrange user$i ((SENS)(SENS (CAT))))"
        fi
        if [ "$i" -gt 0 ]; then
            echo "($1bounds $1$((i - 1)) $1$i)"
        fi
        i=$((i + 1))
    done
}

for kind in type role user; do
    policy "$kind" 3 > "$tmp/policy.cil"
    rm -f "$tmp/policy.bin"
    "$SECILC" -o "$tmp/policy.bin" -f /dev/null "$tmp/policy.cil" ||
        fail "$kind bounds that are three deep are refused"
    "$CHECKPOLICY" -b -o "$tmp/policy.out" "$tmp/policy.bin" > /dev/null ||
        fail "the policy with $kind bounds that are three deep is not read"

    policy "$kind" 4 > "$tmp/policy.cil"
    rm -f "$tmp/policy.bin"
    if "$SECILC" -o "$tmp/policy.bin" -f /dev/null "$tmp/policy.cil" \
        2> "$tmp/error"; then
        fail "$kind bounds that are four deep are compiled"
    fi
    grep -q "The bounds of $kind ${kind}4 are too deep" "$tmp/error" || {
        cat "$tmp/error" >&2
        fail "no message for $kind bounds that are four deep"
    }
    [ ! -e "$tmp/policy.bin" ] ||
        fail "a policy with $kind bounds that are four deep is written"

    # a loop is still reported as one
    {
        policy "$kind" 5
        echo "(${kind}bounds ${kind}5 ${kind}0)"
    } > "$tmp/policy.cil"
    if "$SECILC" -o "$tmp/policy.bin" -f /dev/null "$tmp/policy.cil" \
        2> "$tmp/error"; then
        fail "$kind bounds that loop are compiled"
    fi
    grep -q "Circular bounds found for $kind" "$tmp/error" || {
        cat "$tmp/error" >&2
        fail "no message for $kind bounds that loop"
    }
done

echo 'PASS bounds depth'
