#!/bin/sh
set -eu

# A nested optional block inherits the requirements of the blocks around it
# when it ends in pass 2, so every requirement of the enclosing block has to
# be recorded in pass 1, wherever it is written in that block.

BASEDIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
CHECKPOLICY=${CHECKPOLICY:-"${BASEDIR}/../checkpolicy"}
CHECKMODULE=${CHECKMODULE:-"${BASEDIR}/../checkmodule"}
OUTDIR=$(mktemp -d "${TMPDIR:-/tmp}/require-user.XXXXXX")
trap 'rm -rf "$OUTDIR"' EXIT HUP INT TERM

# $1: name, $2: statements placed between the rules and the user definitions
compile() {
    {
        printf '%s\n' 'class process' 'class file' 'sid kernel' \
            'class process { signal }' 'class file { read write }' \
            'type kernel_t;' 'type etc_t;' \
            'allow kernel_t self:process signal;'
        printf '%s\n' "$2"
        printf '%s\n' 'role system_r;' 'role system_r types kernel_t;' \
            'user system_u roles system_r;' \
            'sid kernel system_u:system_r:kernel_t'
    } > "$OUTDIR/$1.conf"
    "$CHECKPOLICY" -o "$OUTDIR/$1.bin" "$OUTDIR/$1.conf"
    "$CHECKPOLICY" -b -F -o "$OUTDIR/$1.out" "$OUTDIR/$1.bin"
}

# $1: requirement before the nested block, $2: requirement after it
blocks() {
    printf '%s\n' 'optional {' \
        '    require { type etc_t; }' \
        "    $1" \
        '    allow kernel_t etc_t:file read;' \
        '    optional {' \
        '        require { type kernel_t; }' \
        '        allow kernel_t etc_t:file write;' \
        '    }' \
        "    $2" \
        '}'
}

compile disabled ''
compile enabled 'allow kernel_t etc_t:file { read write };'

count=0
for requirement in 'type missing_t;' 'role missing_r;' 'user missing_u;'; do
    compile before "$(blocks "require { $requirement }" '')"
    diff -u "$OUTDIR/disabled.out" "$OUTDIR/before.out"
    compile after "$(blocks '' "require { $requirement }")"
    diff -u "$OUTDIR/disabled.out" "$OUTDIR/after.out"
    count=$((count + 2))
done

# A user that is declared enables both blocks, wherever it is required.
compile before "$(blocks 'require { user system_u; }' '')"
diff -u "$OUTDIR/enabled.out" "$OUTDIR/before.out"
compile after "$(blocks '' 'require { user system_u; }')"
diff -u "$OUTDIR/enabled.out" "$OUTDIR/after.out"
count=$((count + 2))

# A user requirement counts as the require section of a module block.
printf '%s\n' 'module require_user 1.0;' \
    'require { type test_t; class file read; }' \
    'optional {' \
    '    require { user test_u; }' \
    '    allow test_t self:file read;' \
    '}' > "$OUTDIR/require_user.te"
"$CHECKMODULE" -m -o "$OUTDIR/require_user.mod" "$OUTDIR/require_user.te"
count=$((count + 1))

printf 'PASS %s user requirement cases\n' "$count"
