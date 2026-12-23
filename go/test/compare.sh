#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Differential test of the Go semanage against the Python semanage.
#
# Every test case runs twice on identical copies of the policy store,
# once with each implementation, and the standard output, standard
# error, exit status and the complete resulting store (every file under
# /etc/selinux) are compared.
#
# Usage (inside the test container, after setup.sh):
#   bash /src/go/test/compare.sh [CASES_FILE] [FILTER]
#
# A case is one line of CASES_FILE; it holds the arguments of one or
# more semanage invocations separated by " &&& ". The arguments are
# evaluated by the shell, so they can use quotes and redirections.
# Lines starting with "#" and empty lines are ignored. "@sh CMD" runs
# CMD as a shell command (the same for both implementations) to prepare
# files used by later steps or to set environment variables for them;
# a failing "@sh" step fails the case. "@empty" runs semanage without
# arguments.
set -uo pipefail

CASES=${1:-/src/go/test/cases.txt}
FILTER=${2:-}
PY=/usr/sbin/semanage
GO=/usr/local/sbin/semanage-go
PRISTINE=/var/tmp/selinux-pristine
# cases may replace or remove the policy.xml of selinux-policy-devel
POLXML=/usr/share/selinux/devel/policy.xml
POLXML_PRISTINE=/var/tmp/policy.xml-pristine
OUT=/var/tmp/compare
rm -rf "$OUT"
mkdir -p "$OUT"

if [ ! -d "$PRISTINE" ]; then
	cp -a /etc/selinux "$PRISTINE"
	if [ -e "$POLXML" ]; then
		cp -a "$POLXML" "$POLXML_PRISTINE"
	fi
fi

restore() {
	rm -rf /etc/selinux
	cp -a "$PRISTINE" /etc/selinux
	rm -f "$POLXML"
	if [ -e "$POLXML_PRISTINE" ]; then
		cp -a "$POLXML_PRISTINE" "$POLXML"
	fi
	rm -rf /var/tmp/work
	mkdir -p /var/tmp/work
}

manifest() {
	(cd /etc/selinux && find . -printf '%y %m %p %l\n' | sort &&
		find . -type f -print0 | sort -z | xargs -r -0 sha256sum)
}

run_case() (
	impl=$1 case=$2 dir=$3
	n=0
	restore
	mkdir -p "$dir"
	cd /var/tmp/work || exit 1
	rest=$case
	while [ -n "$rest" ]; do
		if [[ "$rest" == *" &&& "* ]]; then
			step=${rest%% &&& *}
			rest=${rest#* &&& }
		else
			step=$rest
			rest=
		fi
		n=$((n + 1))
		if [[ "$step" == "@sh "* ]]; then
			# reported next to $dir, which is compared as a whole
			if ! eval "${step#@sh }" >/dev/null 2>"$dir.sh-err"; then
				echo "@sh step $n failed: ${step#@sh }" >>"$dir.sh-failed"
				cat "$dir.sh-err" >>"$dir.sh-failed"
			fi
			continue
		fi
		if [ "$step" = "@empty" ]; then
			step=
		fi
		eval "$impl $step" >"$dir/out.$n" 2>"$dir/err.$n" </dev/null
		echo $? >"$dir/rc.$n"
	done
	manifest >"$dir/store"
	# also compare the customizations as seen by the reference tool
	LANG=C LANGUAGE='' COLUMNS='' $PY export >"$dir/export" 2>&1
)

pass=0
fail=0
i=0
while IFS= read -r line || [ -n "$line" ]; do
	[[ -z "$line" || "$line" == \#* ]] && continue
	i=$((i + 1))
	if [ -n "$FILTER" ] && [[ "$line" != *$FILTER* ]]; then
		continue
	fi
	run_case "$PY" "$line" "$OUT/$i/py"
	run_case "$GO" "$line" "$OUT/$i/go"
	if diff -r "$OUT/$i/py" "$OUT/$i/go" >"$OUT/$i/diff" 2>&1 &&
		[ ! -e "$OUT/$i/py.sh-failed" ] && [ ! -e "$OUT/$i/go.sh-failed" ]; then
		pass=$((pass + 1))
		echo "ok   $i: $line"
	else
		fail=$((fail + 1))
		echo "FAIL $i: $line"
		cat "$OUT/$i"/*.sh-failed "$OUT/$i/diff" 2>/dev/null | sed 's/^/     /' | head -n 40
	fi
done <"$CASES"
restore
echo "passed: $pass, failed: $fail"
[ "$fail" -eq 0 ]
