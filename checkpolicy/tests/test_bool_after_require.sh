#!/bin/sh
set -eu

# A boolean or tunable may be declared after an optional block that requires
# it. The declaration must then still set the default value and decide between
# boolean and tunable, exactly as if it had come before the optional block,
# and must not leave anything behind for the statement that follows it.

BASEDIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
CHECKPOLICY=${CHECKPOLICY:-"${BASEDIR}/../checkpolicy"}
OUTDIR=$(mktemp -d "${TMPDIR:-/tmp}/bool-after-require.XXXXXX")
trap 'rm -rf "$OUTDIR"' EXIT HUP INT TERM

count=0
for decl in bool tunable; do
    for req in bool tunable; do
        for value in true false; do
            for next in 'allow app_t self:file read;' 'type extra_t;'; do
                for order in before after; do
                    {
                        printf '%s\n' 'class file' 'sid kernel' \
                            'class file { read write }' \
                            'type app_t;' 'type data_t;'
                        if [ "$order" = before ]; then
                            printf '%s readonly %s;\n' "$decl" "$value"
                        fi
                        printf '%s\n' 'optional {' \
                            "    require { $req readonly; type app_t, data_t; class file { write }; }" \
                            '    if (!readonly) { allow app_t data_t:file write; }' \
                            '}'
                        if [ "$order" = after ]; then
                            printf '%s readonly %s;\n' "$decl" "$value"
                        fi
                        printf '%s\n' "$next" \
                            'optional { require { type app_t; } allow app_t data_t:file read; }' \
                            'role app_r;' 'role app_r types { app_t data_t };' \
                            'user app_u roles app_r;' \
                            'sid kernel app_u:app_r:app_t'
                    } > "$OUTDIR/$order.conf"
                    "$CHECKPOLICY" -o "$OUTDIR/$order.bin" "$OUTDIR/$order.conf"
                    "$CHECKPOLICY" -b -F -o "$OUTDIR/$order.out" "$OUTDIR/$order.bin"
                done
                # The position of the declaration must not change the policy.
                diff -u "$OUTDIR/before.out" "$OUTDIR/after.out"
                if [ "$decl" = bool ]; then
                    grep -q "^bool readonly $value;\$" "$OUTDIR/after.out"
                elif [ "$value" = false ]; then
                    # The tunable is resolved at compile time.
                    grep -q '^allow app_t data_t:file { read write };$' "$OUTDIR/after.out"
                fi
                count=$((count + 1))
            done
        done
    done
done
printf 'bool after require: %s declaration orders compared\n' "$count"
