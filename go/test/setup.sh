#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Prepare the test container (see Containerfile): build the SELinux
# userspace libraries, their Python bindings and the Python semanage
# from this repository, install them over the distribution packages,
# and build the Go semanage against the same libraries.
#
# Usage (inside the container, with the repository mounted on /src):
#   bash /src/go/test/setup.sh
set -euo pipefail

SRC=${SRC:-/src}
BUILD=/build
export PIP_BREAK_SYSTEM_PACKAGES=1
MAKEFLAGS_INSTALL=(PREFIX=/usr LIBDIR=/usr/lib64 SHLIBDIR=/usr/lib64 DESTDIR=/)

rm -rf "$BUILD"
mkdir -p "$BUILD"
# work on a copy, the repository may be mounted read-only
tar -C "$SRC" --exclude=./go --exclude=./.git -cf - . | tar -C "$BUILD" -xf -

# keep the distribution's store configuration (store-root=/etc/selinux)
cp /etc/selinux/semanage.conf /tmp/semanage.conf.dist

for d in libsepol libselinux libsemanage; do
	make -C "$BUILD/$d" -j"$(nproc)" "${MAKEFLAGS_INSTALL[@]}" all >/dev/null
	make -C "$BUILD/$d" "${MAKEFLAGS_INSTALL[@]}" install >/dev/null
done
for d in libselinux libsemanage; do
	make -C "$BUILD/$d" -j"$(nproc)" "${MAKEFLAGS_INSTALL[@]}" pywrap >/dev/null
	make -C "$BUILD/$d" "${MAKEFLAGS_INSTALL[@]}" install-pywrap >/dev/null
done
make -C "$BUILD/python/semanage" "${MAKEFLAGS_INSTALL[@]}" install >/dev/null
# noisy on success; show the output only when it fails
make -C "$BUILD/python/sepolicy" "${MAKEFLAGS_INSTALL[@]}" install >/tmp/sepolicy-install.log 2>&1 ||
	{ cat /tmp/sepolicy-install.log >&2; exit 1; }

cp /tmp/semanage.conf.dist /etc/selinux/semanage.conf
ldconfig

# the Go tool, built and installed with its Makefile (into a staging
# directory, the Python tool stays /usr/sbin/semanage)
cp -a "$SRC/go" "$BUILD/go"
# do not reuse a binary built outside the container
make -C "$BUILD/go" clean
rm -rf /var/tmp/go-install
make -C "$BUILD/go" DESTDIR=/var/tmp/go-install install
install -m 755 /var/tmp/go-install/usr/sbin/semanage /usr/local/sbin/semanage-go
echo "setup done: $(python3 -c 'import selinux; print(selinux.__file__)'), /usr/local/sbin/semanage-go"
