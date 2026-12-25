#!/bin/sh
set -eu

# A type attribute may be made a member of another type attribute. Its types
# only take its place when the policy is expanded, yet the types of a role are
# already needed while parsing, to check the contexts, and so are the type sets
# of the rules that must not be given twice for the same types.

BASEDIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
CHECKPOLICY=${CHECKPOLICY:-"${BASEDIR}/../checkpolicy"}
CHECKMODULE=${CHECKMODULE:-"${BASEDIR}/../checkmodule"}
OUTDIR=$(mktemp -d "${TMPDIR:-/tmp}/nested-attributes.XXXXXX")
trap 'rm -rf "$OUTDIR"' EXIT HUP INT TERM

# With -C, checkpolicy and checkmodule exit without freeing the policy they
# parsed. Keep the leak check of a sanitizer build from failing the test for it.
ASAN_OPTIONS="${ASAN_OPTIONS:+$ASAN_OPTIONS:}detect_leaks=0"
export ASAN_OPTIONS

CONF="$OUTDIR/policy.conf"
ERR="$OUTDIR/stderr.txt"
PASS=0

# ATTR_MID is a member of ATTR_OUT, and ATTR_IN is a member of ATTR_MID and of
# ATTR_SIDE. TYPE_BOTH gets into ATTR_OUT twice: directly and through ATTR_IN.
write_conf() {
	context_type=$1
	statements=$2

	cat > "$CONF" <<EOF
class CLASS1
sid kernel
class CLASS1 { PERM1 }
attribute ATTR_OUT;
attribute ATTR_MID;
attribute ATTR_IN;
attribute ATTR_SIDE;
attribute ATTR_LATE;
typeattribute ATTR_MID ATTR_OUT;
typeattribute ATTR_IN ATTR_MID, ATTR_SIDE;
type TYPE_OUT, ATTR_OUT;
type TYPE_MID, ATTR_MID;
type TYPE_IN, ATTR_IN;
type TYPE_BOTH, ATTR_OUT, ATTR_IN;
type TYPE_NONE;
type TYPE_NEW1;
type TYPE_NEW2;
allow TYPE_NONE self:CLASS1 PERM1;
role ROLE1;
role ROLE_NEW1;
role ROLE_NEW2;
$statements
user USER1 roles { ROLE1 ROLE_NEW1 ROLE_NEW2 };
sid kernel USER1:ROLE1:$context_type
EOF
}

fail() {
	echo "FAIL ($1)" >&2
	cat "$CONF" "$ERR" >&2
	exit 1
}

# The policy is compiled to a kernel policy, to a base module and to CIL, and
# both binary results are read back.
expect_accepted() {
	desc=$1

	write_conf "$2" "$3"
	"$CHECKPOLICY" -o "$OUTDIR/policy.bin" "$CONF" > /dev/null 2> "$ERR" ||
		fail "$desc: checkpolicy"
	"$CHECKPOLICY" -b "$OUTDIR/policy.bin" > /dev/null 2> "$ERR" ||
		fail "$desc: reading the kernel policy"
	"$CHECKPOLICY" -C -o "$OUTDIR/policy.cil" "$CONF" > /dev/null 2> "$ERR" ||
		fail "$desc: checkpolicy -C"
	"$CHECKMODULE" -o "$OUTDIR/base.mod" "$CONF" > /dev/null 2> "$ERR" ||
		fail "$desc: checkmodule"
	"$CHECKMODULE" -b -o "$OUTDIR/copy.mod" "$OUTDIR/base.mod" \
		> /dev/null 2> "$ERR" || fail "$desc: reading the base module"
	"$CHECKMODULE" -C -o "$OUTDIR/base.cil" "$CONF" > /dev/null 2> "$ERR" ||
		fail "$desc: checkmodule -C"

	PASS=$((PASS + 1))
}

# The policy is rejected with the given message. "parsing" means that the error
# comes before the policy is expanded, so writing CIL has to fail as well;
# "expanding" means that it only comes from the expansion.
expect_refused() {
	desc=$1
	pattern=$2
	when=$3

	write_conf "$4" "$5"
	for tool in "$CHECKPOLICY" "$CHECKMODULE"; do
		if "$tool" -o "$OUTDIR/refused" "$CONF" > /dev/null 2> "$ERR"; then
			fail "$desc: not refused"
		fi
		grep -Fq "$pattern" "$ERR" || fail "$desc: expected '$pattern'"

		[ "$when" = "parsing" ] || continue
		if "$tool" -C -o "$OUTDIR/refused" "$CONF" > /dev/null 2> "$ERR"; then
			fail "$desc: not refused with -C"
		fi
		grep -Fq "$pattern" "$ERR" ||
			fail "$desc: expected '$pattern' with -C"
	done

	PASS=$((PASS + 1))
}

# The types of a role: the context of the initial SID is checked against them.
INVALID="invalid security context"

for type in TYPE_OUT TYPE_MID TYPE_IN TYPE_BOTH; do
	expect_accepted "$type in ATTR_OUT" "$type" \
		"role ROLE1 types ATTR_OUT;"
done
expect_refused "TYPE_NONE not in ATTR_OUT" "$INVALID" parsing TYPE_NONE \
	"role ROLE1 types ATTR_OUT;"

expect_accepted "type left after excluding another type" TYPE_IN \
	"role ROLE1 types { ATTR_OUT -TYPE_MID };"
expect_refused "excluded type" "$INVALID" parsing TYPE_IN \
	"role ROLE1 types { ATTR_OUT -TYPE_IN };"

expect_accepted "type left after excluding ATTR_MID" TYPE_OUT \
	"role ROLE1 types { ATTR_OUT -ATTR_MID };"
for type in TYPE_MID TYPE_IN TYPE_BOTH; do
	expect_refused "$type excluded with ATTR_MID" "$INVALID" parsing \
		"$type" "role ROLE1 types { ATTR_OUT -ATTR_MID };"
done

expect_accepted "type left after excluding ATTR_SIDE" TYPE_MID \
	"role ROLE1 types { ATTR_OUT -ATTR_SIDE };"
expect_refused "named type excluded with ATTR_SIDE" "$INVALID" parsing \
	TYPE_BOTH "role ROLE1 types { TYPE_BOTH TYPE_OUT -ATTR_SIDE };"

expect_refused "loop of attributes" "Found loop in type attributes" expanding \
	TYPE_IN "typeattribute ATTR_OUT ATTR_IN;
role ROLE1 types ATTR_OUT;"

# The rules that the parser compares, so that a second rule for the same types
# is refused. Each helper prints one rule for the given set of types; the
# number selects the result of the rule.
role_trans() {
	printf '%s\n' "role_transition ROLE1 $1:CLASS1 ROLE_NEW$2;"
}

source_trans() {
	printf '%s\n' "type_transition $1 TYPE_NONE:CLASS1 TYPE_NEW$2 \"NAME1\";"
}

target_trans() {
	printf '%s\n' "type_transition TYPE_NONE $1:CLASS1 TYPE_NEW$2 \"NAME1\";"
}

self_trans() {
	printf '%s\n' "type_transition $1 self:CLASS1 TYPE_NEW$2 \"NAME1\";"
}

ROLE_TYPES="role ROLE1 types TYPE_NONE;"

for rule in role_trans source_trans target_trans self_trans; do
	# The two sets have no type in common.
	expect_accepted "$rule: member excluded with ATTR_MID" TYPE_NONE \
		"$ROLE_TYPES
$($rule "{ ATTR_OUT -ATTR_MID }" 1)
$($rule TYPE_BOTH 2)"
	expect_accepted "$rule: ATTR_IN excluded from one set" \
		TYPE_NONE "$ROLE_TYPES
$($rule "{ ATTR_MID -ATTR_IN }" 1)
$($rule ATTR_SIDE 2)"
	expect_accepted "$rule: each member of ATTR_IN in one set" TYPE_NONE \
		"$ROLE_TYPES
$($rule "{ ATTR_MID -TYPE_IN }" 1)
$($rule "{ ATTR_SIDE -TYPE_BOTH }" 2)"
	expect_accepted "$rule: attribute without types in both sets" \
		TYPE_NONE "$ROLE_TYPES
attribute ATTR_EMPTY;
attribute ATTR_ONE;
attribute ATTR_TWO;
typeattribute ATTR_EMPTY ATTR_ONE, ATTR_TWO;
typeattribute TYPE_OUT ATTR_ONE;
typeattribute TYPE_MID ATTR_TWO;
$($rule ATTR_ONE 1)
$($rule ATTR_TWO 2)"

	# Types that two sets only share through ATTR_MID are not compared by
	# the parser: an optional block may still take them out of a set.
	expect_accepted "$rule: member excluded in an optional block" \
		TYPE_NONE "$ROLE_TYPES
optional {
	require { type TYPE_IN; attribute ATTR_LATE; }
	typeattribute TYPE_IN ATTR_LATE;
}
$($rule "{ ATTR_OUT -ATTR_LATE }" 1)
$($rule TYPE_IN 2)"
	expect_accepted "$rule: one of two branches" TYPE_NONE "$ROLE_TYPES
optional {
	require { type TYPE_MISSING; }
	$($rule ATTR_OUT 1)
} else {
	$($rule TYPE_IN 2)
}"
	expect_accepted "$rule: same result" TYPE_NONE "$ROLE_TYPES
$($rule ATTR_OUT 1)
$($rule TYPE_MID 1)"
	expect_refused "$rule: other result" "Conflicting" expanding \
		TYPE_NONE "$ROLE_TYPES
$($rule ATTR_OUT 1)
$($rule TYPE_MID 2)"
	expect_refused "$rule: other result for a member left" "Conflicting" \
		expanding TYPE_NONE "$ROLE_TYPES
$($rule "{ ATTR_MID -TYPE_BOTH }" 1)
$($rule ATTR_SIDE 2)"

	# The parser does compare the types that a set names, the members of
	# the attributes that it names, and an attribute among those members.
	expect_refused "$rule: named type" "duplicate" parsing TYPE_NONE \
		"$ROLE_TYPES
$($rule "{ TYPE_IN TYPE_NONE }" 1)
$($rule TYPE_IN 2)"
	expect_refused "$rule: member" "duplicate" parsing TYPE_NONE \
		"$ROLE_TYPES
$($rule ATTR_OUT 1)
$($rule TYPE_BOTH 2)"
	expect_refused "$rule: attribute that is a member" "duplicate" \
		parsing TYPE_NONE "$ROLE_TYPES
$($rule ATTR_MID 1)
$($rule ATTR_SIDE 2)"
	expect_refused "$rule: attribute that is a member, another type excluded" \
		"duplicate" parsing TYPE_NONE "$ROLE_TYPES
$($rule "{ ATTR_MID -TYPE_MID }" 1)
$($rule ATTR_SIDE 2)"
done

echo "PASS $PASS nested type attribute cases"
