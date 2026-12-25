#!/bin/sh
#
# checkpolicy writes an attribute that has "expandattribute ... true" into
# the binary policy with its name and without its types. A neverallow rule on
# it covers nothing there, whatever the types of the attribute are allowed.
# secilcheck has to say that the rule is not checked.
#
set -eu

BASEDIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
SECILCHECK=${SECILCHECK:-"${BASEDIR}/../secilcheck"}
CHECKPOLICY=${CHECKPOLICY:-checkpolicy}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT HUP INT TERM

fail() {
    echo "FAIL: $*" >&2
    exit 1
}

cat > "$tmp/policy.conf" << 'EOF'
class process
class file
sid kernel
class process { transition }
class file { read write }
attribute expanded_domain;
expandattribute expanded_domain true;
attribute kept_domain;
attribute empty_domain;
type kernel_t;
type app_t, expanded_domain, kept_domain;
type shadow_t;
allow app_t shadow_t:file write;
allow kept_domain shadow_t:file read;
role system_r;
role system_r types { kernel_t app_t };
user system_u roles system_r;
sid kernel system_u:system_r:kernel_t
EOF
"$CHECKPOLICY" -o "$tmp/policy.bin" "$tmp/policy.conf" > /dev/null

# check STATUS WARNED-ATTRIBUTE RULE...: run secilcheck on the rules, and
# compare its exit status and the attribute that it warns of ("" for none)
check() {
    status=$1
    attribute=$2
    shift 2
    printf '%s\n' "$@" > "$tmp/rules.cil"
    rc=0
    "$SECILCHECK" "$tmp/policy.bin" "$tmp/rules.cil" 2> "$tmp/error" || rc=$?
    if [ "$rc" != "$status" ]; then
        cat "$tmp/error" >&2
        fail "status $rc, expected $status: $*"
    fi
    warning="attribute $attribute has no types in the policy"
    if [ -n "$attribute" ]; then
        grep -qF "$warning" "$tmp/error" ||
            fail "no warning of $attribute: $*"
    elif grep -qF 'has no types in the policy' "$tmp/error"; then
        cat "$tmp/error" >&2
        fail "warning: $*"
    fi
}

# an attribute that has its types in the policy is checked
check 255 '' '(neverallow kept_domain shadow_t (file (write)))'
check 0 '' '(neverallow kept_domain shadow_t (process (transition)))'

# an expanded attribute is not, as the source or as the target
check 0 expanded_domain '(neverallow expanded_domain shadow_t (file (write)))'
check 0 expanded_domain '(neverallow shadow_t expanded_domain (file (read)))'
check 0 expanded_domain '(neverallow expanded_domain self (file (write)))'

# an attribute that never had a type looks the same in the policy
check 0 empty_domain '(neverallow empty_domain shadow_t (file (write)))'

# a violation of another rule is still found
check 255 expanded_domain \
    '(neverallow expanded_domain shadow_t (file (write)))' \
    '(neverallow kept_domain shadow_t (file (read)))'

# with the types given, the rule is checked
check 255 '' '(typeattributeset expanded_domain (app_t))' \
    '(neverallow expanded_domain shadow_t (file (write)))'

echo 'PASS expanded attribute'
