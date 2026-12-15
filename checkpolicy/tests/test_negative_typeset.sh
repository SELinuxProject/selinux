#!/bin/sh
set -eu

BASEDIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
CHECKPOLICY=${CHECKPOLICY:-"${BASEDIR}/../checkpolicy"}
CHECKMODULE=${CHECKMODULE:-"${BASEDIR}/../checkmodule"}
OUTDIR=$(mktemp -d "${TMPDIR:-/tmp}/negative-typeset.XXXXXX")
trap 'rm -rf "$OUTDIR"' EXIT HUP INT TERM

WARN_EMPTY="type set has no positive types and evaluates to the empty set"
WARN_COMP="complemented type set has no positive types and matches all types"
WARN_NOTSELF="type set has no positive types and matches all types except self, other exclusions are ignored"
PASS=0

write_conf() {
	out=$1
	mls=$2
	extra=$3

	{
		printf '%s\n' \
			'class CLASS1' \
			'sid kernel' \
			'class CLASS1 { PERM1 ioctl }'
		if [ "$mls" = "1" ]; then
			printf '%s\n' \
				'sensitivity s0;' \
				'dominance { s0 }' \
				'category c0;' \
				'level s0:c0;' \
				'mlsconstrain CLASS1 { PERM1 } l1 == l2;'
		fi
		printf '%s\n' \
			'attribute ATTR1;' \
			'type TYPE1, ATTR1;' \
			'type TYPE2, ATTR1;' \
			'allow TYPE1 self:CLASS1 PERM1;' \
			'role ROLE1;' \
			'role ROLE1 types { TYPE1 TYPE2 };'
		printf '%s\n' "$extra"
		if [ "$mls" = "1" ]; then
			printf '%s\n' \
				'user USER1 roles ROLE1 level s0 range s0 - s0;' \
				'sid kernel USER1:ROLE1:TYPE1:s0 - s0'
		else
			printf '%s\n' \
				'user USER1 roles ROLE1;' \
				'sid kernel USER1:ROLE1:TYPE1'
		fi
	} > "$out"
}

expect_conf_warn() {
	desc=$1
	mls=$2
	rule=$3
	pattern=$4

	conf="$OUTDIR/policy.conf"
	bin="$OUTDIR/policy.bin"
	err="$OUTDIR/stderr.txt"
	opts=""
	if [ "$mls" = "1" ]; then
		opts="-M"
	fi

	write_conf "$conf" "$mls" "$rule"

	rm -f "$bin"
	# Without -E: succeeds with a warning on stderr.
	"$CHECKPOLICY" $opts -o "$bin" "$conf" 2> "$err"
	if ! grep -Fq "$pattern" "$err"; then
		echo "FAIL ($desc): expected warning '$pattern'" >&2
		cat "$err" >&2
		exit 1
	fi

	rm -f "$bin"
	# With -E: fails and produces no output file.
	if "$CHECKPOLICY" $opts -E -o "$bin" "$conf" 2> "$err"; then
		echo "FAIL ($desc): expected failure with -E" >&2
		exit 1
	fi
	if [ -f "$bin" ]; then
		echo "FAIL ($desc): unexpected output file on -E failure" >&2
		exit 1
	fi
	if ! grep -Fq "$pattern" "$err"; then
		echo "FAIL ($desc): expected error '$pattern' with -E" >&2
		cat "$err" >&2
		exit 1
	fi

	PASS=$((PASS + 1))
}

expect_conf_clean() {
	desc=$1
	mls=$2
	rule=$3

	conf="$OUTDIR/policy.conf"
	bin="$OUTDIR/policy.bin"
	err="$OUTDIR/stderr.txt"
	opts=""
	if [ "$mls" = "1" ]; then
		opts="-M"
	fi

	write_conf "$conf" "$mls" "$rule"
	rm -f "$bin"
	if ! "$CHECKPOLICY" $opts -E -o "$bin" "$conf" 2> "$err"; then
		echo "FAIL ($desc): unexpected failure with -E" >&2
		cat "$err" >&2
		exit 1
	fi
	if [ ! -s "$bin" ]; then
		echo "FAIL ($desc): expected non-empty output" >&2
		exit 1
	fi

	PASS=$((PASS + 1))
}

expect_mod_warn() {
	desc=$1
	rule=$2
	pattern=$3

	te="$OUTDIR/testmod.te"
	mod="$OUTDIR/testmod.mod"
	err="$OUTDIR/stderr.txt"

	cat > "$te" <<EOF
module testmod 1.0;
require {
	attribute ATTR1;
	type TYPE1, TYPE2;
	role ROLE1;
	class CLASS1 { PERM1 };
}
$rule
EOF

	rm -f "$mod"
	"$CHECKMODULE" -m -o "$mod" "$te" 2> "$err"
	if ! grep -Fq "$pattern" "$err"; then
		echo "FAIL ($desc): expected warning '$pattern'" >&2
		cat "$err" >&2
		exit 1
	fi

	rm -f "$mod"
	if "$CHECKMODULE" -m -E -o "$mod" "$te" 2> "$err"; then
		echo "FAIL ($desc): expected failure with -E" >&2
		exit 1
	fi
	if [ -f "$mod" ]; then
		echo "FAIL ($desc): unexpected output module on -E failure" >&2
		exit 1
	fi

	PASS=$((PASS + 1))
}

expect_mod_clean() {
	desc=$1
	rule=$2

	te="$OUTDIR/testmod.te"
	mod="$OUTDIR/testmod.mod"
	err="$OUTDIR/stderr.txt"

	cat > "$te" <<EOF
module testmod 1.0;
require {
	attribute ATTR1;
	type TYPE1, TYPE2;
	role ROLE1;
	class CLASS1 { PERM1 };
}
$rule
EOF

	rm -f "$mod"
	if ! "$CHECKMODULE" -m -E -o "$mod" "$te" 2> "$err"; then
		echo "FAIL ($desc): unexpected failure with -E" >&2
		cat "$err" >&2
		exit 1
	fi

	PASS=$((PASS + 1))
}

# Negative-only type sets must warn (and fail with -E).
expect_conf_warn "neverallow source" 0 \
	"neverallow { -TYPE1 } self:CLASS1 PERM1;" "$WARN_EMPTY"
expect_conf_warn "allow source" 0 \
	"allow { -TYPE1 } self:CLASS1 PERM1;" "$WARN_EMPTY"
expect_conf_warn "allow target" 0 \
	"allow TYPE1 { -TYPE2 }:CLASS1 PERM1;" "$WARN_EMPTY"
expect_conf_warn "neverallow complemented" 0 \
	"neverallow ~{ -TYPE1 } self:CLASS1 ioctl;" "$WARN_COMP"
expect_conf_warn "neverallowxperm source" 0 \
	"neverallowxperm { -TYPE1 } self:CLASS1 ioctl 0x1;" "$WARN_EMPTY"
expect_conf_warn "neverallow target -self with negset" 0 \
	"neverallow TYPE1 { -self -TYPE2 }:CLASS1 ioctl;" "$WARN_NOTSELF"
expect_conf_warn "neverallow target complemented self with negset" 0 \
	"neverallow TYPE1 ~{ self -TYPE2 }:CLASS1 ioctl;" "$WARN_NOTSELF"
expect_conf_warn "neverallowxperm target -self with negset" 0 \
	"neverallowxperm TYPE1 { -self -TYPE2 }:CLASS1 ioctl 0x1;" "$WARN_NOTSELF"
expect_conf_warn "neverallowxperm target complemented self with negset" 0 \
	"neverallowxperm TYPE1 ~{ self -TYPE2 }:CLASS1 ioctl 0x1;" "$WARN_NOTSELF"
expect_conf_warn "type_transition source" 0 \
	"type_transition { -TYPE1 } TYPE2:CLASS1 TYPE1;" "$WARN_EMPTY"
expect_conf_warn "filename type_transition source" 0 \
	'type_transition { -TYPE1 } TYPE2:CLASS1 TYPE1 "foo";' "$WARN_EMPTY"
expect_conf_warn "role_transition target" 0 \
	"role_transition ROLE1 { -TYPE1 }:CLASS1 ROLE1;" "$WARN_EMPTY"
expect_conf_warn "range_transition source" 1 \
	"range_transition { -TYPE1 } TYPE2:CLASS1 s0;" "$WARN_EMPTY"

expect_mod_warn "module allow negative-only" \
	"allow { -TYPE1 } self:CLASS1 PERM1;" "$WARN_EMPTY"
expect_mod_warn "module neverallow complemented negative-only" \
	"neverallow ~{ -TYPE1 } self:CLASS1 PERM1;" "$WARN_COMP"

# Valid type sets must compile cleanly with -E.
expect_conf_clean "set subtraction with positive attr" 0 \
	"allow { ATTR1 -TYPE1 } self:CLASS1 PERM1;"
expect_conf_clean "set subtraction with empty attr" 0 \
	"attribute EMPTY_ATTR; allow { EMPTY_ATTR -TYPE1 } self:CLASS1 PERM1;"
expect_conf_clean "self-canceling set" 0 \
	"allow { TYPE1 -TYPE1 } self:CLASS1 PERM1;"
expect_conf_clean "set complement" 0 \
	"neverallow ~TYPE1 self:CLASS1 ioctl;"
expect_conf_clean "complemented subtraction with positive attr" 0 \
	"neverallow ~{ ATTR1 -TYPE1 } self:CLASS1 ioctl;"
expect_conf_clean "star wildcard" 0 \
	"neverallow * self:CLASS1 ioctl;"
expect_conf_clean "neverallow -self" 0 \
	"neverallow TYPE1 { -self }:CLASS1 ioctl;"
expect_conf_clean "neverallow ~self" 0 \
	"neverallow TYPE1 ~self:CLASS1 ioctl;"
expect_conf_clean "neverallow attr -self with negset" 0 \
	"neverallow TYPE1 { ATTR1 -self -TYPE2 }:CLASS1 ioctl;"
expect_conf_clean "allow target self with negset" 0 \
	"allow TYPE1 { self -TYPE2 }:CLASS1 PERM1;"
expect_conf_clean "allow target negset with self" 0 \
	"allow TYPE1 { -TYPE2 self }:CLASS1 PERM1;"
expect_conf_clean "allowxperm target self with negset" 0 \
	"allowxperm TYPE1 { self -TYPE2 }:CLASS1 ioctl 0x1;"
expect_conf_clean "neverallow target self with negset" 0 \
	"neverallow TYPE1 { self -TYPE2 }:CLASS1 ioctl;"
expect_conf_clean "type_transition target self with negset" 0 \
	"type_transition TYPE1 { self -TYPE2 }:CLASS1 TYPE1;"
expect_conf_clean "filename type_transition target self with negset" 0 \
	'type_transition TYPE1 { self -TYPE2 }:CLASS1 TYPE1 "foo";'
# Accumulated role-types declarations are excluded from the warning.
expect_conf_clean "role types negative-only" 0 \
	"role ROLE2; role ROLE2 types { -TYPE1 };"
expect_conf_clean "role types subtraction after positive types" 0 \
	"role ROLE1 types { -TYPE2 };"
expect_conf_clean "role types positive then negative" 0 \
	"role ROLE2; role ROLE2 types { TYPE1 TYPE2 }; role ROLE2 types { -TYPE2 };"
expect_conf_clean "role types negative then positive" 0 \
	"role ROLE2; role ROLE2 types { -TYPE2 }; role ROLE2 types { TYPE1 TYPE2 };"
expect_mod_clean "module set subtraction with positive attr" \
	"allow { ATTR1 -TYPE1 } self:CLASS1 PERM1;"
expect_mod_clean "module target self with negset" \
	"allow TYPE1 { self -TYPE2 }:CLASS1 PERM1;"
expect_mod_clean "module role types negative-only" \
	"role ROLE1 types { -TYPE1 };"

printf 'PASS %s negative-only type set tests\n' "$PASS"
