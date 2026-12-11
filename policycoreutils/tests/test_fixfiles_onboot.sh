#!/bin/sh
# "fixfiles onboot" forces a full relabel when SELinux is disabled. Check
# that the other options recorded for the boot-time relabel survive that.
set -eu

FIXFILES=${FIXFILES:-./scripts/fixfiles}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT HUP INT TERM

# Run a copy that writes to a scratch file instead of /.autorelabel, with a
# selinuxenabled that reports the state under test.
AUTORELABEL="$tmp/autorelabel"
export AUTORELABEL
sed 's|/\.autorelabel|"$AUTORELABEL"|g' "$FIXFILES" > "$tmp/fixfiles"
if grep -F -q '/.autorelabel' "$tmp/fixfiles" ||
   ! grep -F -q '"$AUTORELABEL"' "$tmp/fixfiles"; then
    echo 'cannot redirect /.autorelabel' >&2
    exit 1
fi
mkdir "$tmp/enabled" "$tmp/disabled"
printf '#!/bin/sh\nexit 0\n' > "$tmp/enabled/selinuxenabled"
printf '#!/bin/sh\nexit 1\n' > "$tmp/disabled/selinuxenabled"
chmod +x "$tmp/enabled/selinuxenabled" "$tmp/disabled/selinuxenabled"

count=0
# check STATE EXPECTED [OPTION...]
check() {
    state=$1
    expected=$2
    shift 2
    rm -f "$AUTORELABEL"
    PATH="$tmp/$state:$PATH" bash "$tmp/fixfiles" "$@" onboot > /dev/null
    # The file is word-split when it is passed back to fixfiles at boot.
    recorded=$(tr -s ' \n' '  ' < "$AUTORELABEL" | sed 's/ $//')
    if [ "$recorded" != "$expected" ]; then
        echo "SELinux $state: fixfiles $* onboot recorded '$recorded'," \
            "expected '$expected'" >&2
        exit 1
    fi
    count=$((count + 1))
}

check enabled ''
check enabled '-I' -I
check enabled '-F -D -M -T 4' -F -D -M -T 4

check disabled '-F'
check disabled '-F -M' -F -M
check disabled '-F -I -M -T 4' -I -M -T 4
# A time limit or a matching directory digest must not cut the relabel short.
check disabled '-F' -B
check disabled '-F -I -M' -D -M

printf 'PASS %s fixfiles onboot cases\n' "$count"
