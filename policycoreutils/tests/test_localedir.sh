#!/bin/sh
set -eu

# newrole, run_init and load_policy hand a directory that is fixed at compile
# time to bindtextdomain(), and the messages looked up there are used as
# printf formats. DESTDIR only names the place a staged install is copied
# to; it must not end up in that directory, or the installed programs look
# for their message catalogs in a path that need not exist, nor be owned by
# root, on the system they finally run on.

MAKE=${MAKE:-make}
basedir=$(dirname -- "$0")/..
stage=/nonexistent/stage

count=0
for prog in newrole run_init load_policy; do
    # Dry run: print the compiler commands, build nothing.
    cmds=$($MAKE -n -B -C "$basedir/$prog" DESTDIR="$stage" all)
    dirs=$(printf '%s\n' "$cmds" |
        sed -n 's/.*-DLOCALEDIR="\\"\([^"\\]*\)\\"".*/\1/p' | sort -u)
    case $dirs in
        '')
            echo "$prog: no LOCALEDIR in the compiler flags" >&2
            exit 1 ;;
        *"$stage"*)
            echo "$prog: LOCALEDIR depends on DESTDIR: $dirs" >&2
            exit 1 ;;
    esac
    count=$((count + 1))
done
printf 'PASS %s compiled-in LOCALEDIR cases\n' "$count"
