#!/bin/sh
#
# A "~" permission set that selects no permission of a class drops that
# class from an access vector rule.  Check that the remaining classes of
# the rule are kept, whatever the position of the dropped classes.
#
set -eu

BASEDIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
CHECKPOLICY=${CHECKPOLICY:-"${BASEDIR}/../checkpolicy"}
CHECKMODULE=${CHECKMODULE:-"${BASEDIR}/../checkmodule"}
OUTDIR=$(mktemp -d "${TMPDIR:-/tmp}/empty-complement.XXXXXX")
trap 'rm -rf "$OUTDIR"' EXIT HUP INT TERM

# "~read" is empty for one_a, one_b, one_c and one_d, "write" for two and
# "search" for three.  Rules list their classes in declaration order.
cat > "$OUTDIR/prefix" <<'EOF'
class one_a
class two
class one_b
class one_c
class three
class one_d
sid kernel
class one_a { read }
class two { read write }
class one_b { read }
class one_c { read }
class three { read search }
class one_d { read }
type test_t;
bool test_b false;
allow test_t self:two read;
EOF
cat > "$OUTDIR/suffix" <<'EOF'
role test_r;
role test_r types test_t;
user test_u roles test_r;
sid kernel test_u:test_r:test_t
EOF

# write_policy FILE STATEMENT...
write_policy() {
    file=$1
    shift
    {
        cat "$OUTDIR/prefix"
        printf '%s\n' "$@"
        cat "$OUTDIR/suffix"
    } > "$file"
}

# run COMMAND...: fail with the command's messages unless it succeeds
run() {
    if ! "$@" > "$OUTDIR/log" 2>&1; then
        cat "$OUTDIR/log" >&2
        printf 'FAIL: %s\n' "$*" >&2
        exit 1
    fi
}

count=0
for position in head middle tail adjacent several all; do
    kept='two three'
    case $position in
        head) classes='one_a two three' ;;
        middle) classes='two one_b three' ;;
        tail) classes='two three one_d' ;;
        adjacent) classes='two one_b one_c three' ;;
        several) classes='one_a two one_b one_c three one_d' ;;
        all) classes='one_a one_b one_c one_d'; kept='' ;;
    esac
    for kind in allow auditallow dontaudit neverallow conditional; do
        # A conditional whose only rule is dropped is kept, empty: skip it.
        if [ "$kind" = conditional ] && [ -z "$kept" ]; then
            continue
        fi
        case $kind in
            conditional) keyword=allow ;;
            *) keyword=$kind ;;
        esac
        rule="$keyword test_t self:{ $classes } ~read;"
        expected=
        for class in $kept; do
            case $class in
                two) perm=write ;;
                three) perm=search ;;
            esac
            expected="$expected $keyword test_t self:$class $perm;"
        done
        if [ "$kind" = conditional ]; then
            rule="if (test_b) { $rule }"
            expected="if (test_b) { $expected }"
        fi
        write_policy "$OUTDIR/input.conf" "$rule"
        write_policy "$OUTDIR/expected.conf" "$expected"

        # Kernel policy: the same rules as when they are spelled out.
        for policy in input expected; do
            run "$CHECKPOLICY" -o "$OUTDIR/$policy.bin" "$OUTDIR/$policy.conf"
            run "$CHECKPOLICY" -b -F -o "$OUTDIR/$policy.out" \
                "$OUTDIR/$policy.bin"
        done
        diff -u "$OUTDIR/expected.out" "$OUTDIR/input.out"

        # Base module: likewise, in no particular order.
        for policy in input expected; do
            run "$CHECKMODULE" -o "$OUTDIR/$policy.mod" "$OUTDIR/$policy.conf"
            run "$CHECKMODULE" -b -C -o "$OUTDIR/$policy.cil" \
                "$OUTDIR/$policy.mod"
            sort "$OUTDIR/$policy.cil" > "$OUTDIR/$policy.sorted"
        done
        diff -u "$OUTDIR/expected.sorted" "$OUTDIR/input.sorted"

        # A neverallow rule still covers the classes that are left.
        if [ "$kind" = neverallow ] && [ -n "$kept" ]; then
            write_policy "$OUTDIR/violation.conf" "$rule" \
                'allow test_t self:three search;'
            if "$CHECKPOLICY" -o "$OUTDIR/violation.bin" \
                "$OUTDIR/violation.conf" > "$OUTDIR/log" 2>&1 ||
                ! grep -q 'neverallow .* violated by allow test_t test_t:three' \
                    "$OUTDIR/log"; then
                cat "$OUTDIR/log" >&2
                printf 'FAIL: neverallow not enforced: %s\n' "$rule" >&2
                exit 1
            fi
        fi
        count=$((count + 1))
    done
done
printf 'PASS %s empty-complement compiler cases\n' "$count"
