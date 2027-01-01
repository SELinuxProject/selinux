# Go semanage

A drop-in replacement for the Python `semanage` tool
(`python/semanage/semanage` and `seobject.py`), written in Go on top of
libsemanage, libsepol, libselinux and libaudit (through cgo). It lets
administrators manage local SELinux customizations on systems without
Python.

## Why

Nearly all the SELinux tools an administrator uses are written in C:
`restorecon`, `setfiles`, `load_policy`, `semodule`, `setsebool`,
`getsebool`, `sestatus` and the libselinux utilities. `semanage` is the
exception. It is also the only tool for some common tasks: labelling
files outside the paths the policy knows (`fcontext`), allowing a
service on another port (`port`), mapping Linux users to SELinux users
(`login`), and exporting and importing local customizations. Using it
brings in Python, the Python bindings of libselinux and libsemanage,
setools and the audit bindings.

That is a lot to install just for `semanage`, and sometimes it cannot
be installed at all: minimal and embedded installations, containers,
image-based and immutable hosts, and systems where an interpreter is
not wanted (to keep the attack surface small, or to keep Python upgrades
from breaking the bindings). Writing CIL modules for `semodule` covers
part of what `semanage` does, but not all of it:

* a `portcon` for a port the policy already labels conflicts, whereas
  `semanage port -m` overrides the label locally;
* a `filecon` in a module is sorted by how specific it is and can lose
  to a rule in the policy, whereas `file_contexts.local` takes
  precedence;
* seusers (`semanage login`) and equivalences (`semanage fcontext -e`)
  cannot be expressed in CIL at all.

libsemanage already has a C API for every object `semanage` manages, so
`semanage` itself can be written as a program without Python. Together
with this tool, a build without the optional `python`, `gui`, `dbus` and
`sandbox` directories and without the `pywrap` targets of libselinux and
libsemanage gives an SELinux userspace with no Python at all. The
developer tools (`sepolicy`, `sepolgen`, `audit2allow`, `audit2why`,
`chcat`, the GUI and the D-Bus service) are not covered; they stay in
Python.

## Compatibility

The tool keeps the name `semanage`, so it must behave like the Python
tool: scripts, provisioning tools and administrators should not notice
which of the two is installed, and both can be used on the same policy
store, in either order. It covers every subcommand (`import`, `export`,
`login`, `user`, `port`, `ibpkey`, `ibendport`, `interface`, `module`,
`node`, `fcontext`, `boolean`, `permissive`, `dontaudit`).

| Layer | Requirement | Notes |
|-------|-------------|-------|
| Stored data | identical | The same libsemanage calls in the same order. Where `seobject.py` writes to the store itself, the Go tool does the same: `fcontext -e` edits `file_contexts.subs`, and `permissive` installs the same `permissive_<type>` CIL modules at priority 400. |
| Command line | identical | The argument parser reimplements the rules and messages of Python's argparse: abbreviated long options, grouped short options, mutually exclusive groups, usage and help layout, exit status 2 on usage errors. It also keeps the quirks of the Python code, such as the option conflict checks of `handle_opts()`. |
| `export`, `-E`, `import` | byte for byte | The machine interface of `semanage`. Exports of either tool import into the other. |
| `-l`, `-C` output | byte for byte | Same columns and sort order. |
| Messages, help | byte for byte | Translated with the same `selinux-python` message catalogues, with the language chosen as Python's gettext does. |
| Errors, exit status | identical | Including the `OSError` and `OverflowError` exceptions the SWIG bindings raise when a library call fails or an argument does not fit its C type. |
| Audit records | identical | Sent through libaudit, or as syslog messages when audit is not available, as `seobject.py` does. |
| Python modules | not provided | `seobject` and the bindings are not replaced. Their users (for example the Ansible SELinux modules, `sepolicy` and the GUI) still need the Python packages. |

### Bugs of the Python tool

The compatibility does not extend to crashes. When the port uncovers a
bug in `seobject.py` that only ends in a traceback, the bug is fixed in
the Python tool as well, so that both tools keep behaving the same:

* `semanage ibendport -a` for an ibendport that is already defined
  crashed with `NameError: name 'port' is not defined`; both tools now
  print "already defined, modifying instead" and modify the entry, as
  `port -a` and `ibpkey -a` do.

### Known differences

* Exceptions the Python tool does not catch end with a traceback. The
  Go tool prints the `Traceback (most recent call last):` line and the
  last line of the traceback, without the stack frames; the exit status
  (1) is the same. This also applies to `export -f` with a file that
  cannot be written.
* Some commands make the Python tool pass `None` as the SELinux type to
  libsemanage, which crashes it (for example `semanage port -m -r s0:c1
  -p tcp 22` without `-t`). The Go tool leaves the type unchanged
  instead.
* When a library call fails without setting `errno`, both tools report
  whatever value `errno` has; the Python interpreter may have left a
  different value behind than the Go tool.
* Without `-S`, `ibpkey` and `ibendport` check types against the
  installed policy; setools uses the policy loaded in the kernel when
  there is one.
* Whether a closed output pipe is reported while running (status 1) or
  when flushing at exit (status 120) depends on timing in the Python
  tool; the Go tool reports it like a Python run that is slower than
  the reader, which is what happens in practice.
* Locale names containing `/` (or `.` and `..`) in `LANGUAGE`,
  `LC_ALL`, `LC_MESSAGES` and `LANG` are ignored when looking for
  message catalogues, as glibc does; Python's gettext would load a
  catalogue from outside `/usr/share/locale`. sudo keeps these
  variables, so this matters when semanage is allowed through sudo.

## Design

* **libsemanage through cgo.** The store format, locking, transactions
  and policy rebuild all live in libsemanage, so the tool calls it
  rather than reimplementing any of it in Go. (Pure Go libraries such
  as `github.com/opencontainers/selinux` only cover labels and
  contexts, not store management.)
* **Local records, not CIL.** Every object type is changed with the
  `semanage_*_modify_local` and `*_del_local` calls, as in
  `seobject.py`; only `permissive` generates a CIL module, again as the
  Python tool does. Generated CIL would run into the limits listed
  above, and the Python tool's `-l -C`, `-D` and `export` would not see
  the changes.
* **libsepol instead of setools.** What the Python tool learns from
  setools and sepolicy (types with an attribute, type aliases,
  permissive types, roles) is read from the binary policy with
  libsepol. Boolean descriptions come from
  `/usr/share/selinux/devel/policy.xml`, gzipped or not, as before.
* **Python behaviour where users see it.** Small packages reproduce
  the parts of the Python runtime that show in the output: `argparse`
  (with the parts of `textwrap` it uses), `pyfmt` (`repr()`, `int()`,
  the text of `OSError`), `pyio` (buffering of the standard streams,
  terminal width), `pyexc` (exceptions and how `do_parser()` reports
  them) and `gettext`.
* **Structure.** `internal/cli` is the `semanage` script and
  `internal/seobject` is `seobject.py`, class by class, so that the two
  implementations can be compared side by side and fixes can be carried
  over in either direction. `internal/audit`, `internal/selinux` and
  `internal/policy` are thin cgo wrappers.

The Python tool is about 4,000 lines (`semanage` 988, `seobject.py`
3,004); the Go tool is about 8,200, most of the difference going into
the argparse emulation, the cgo wrappers and the policy queries setools
answered before.

## Building

    make
    make install DESTDIR=...

`make install` installs the tool as `$(SBINDIR)/semanage`, in place of
the Python tool, which it can replace completely; distributions can
ship either implementation as the provider of `/usr/sbin/semanage`.

The build needs Go, a C compiler, pkg-config and the development files
of libsemanage, libsepol, libselinux and audit. libselinux has to be the
version from this repository: the tool reads policy configuration files
with `selinux_policy_open()`, like the Python tool does through
`selinux.policy_open()`. The man pages and the
bash completion are installed from `../python/semanage`. For translated
messages install the `selinux-python` catalogues from `../python/po`
(building them needs only gettext, not Python).

## Testing

`make test` runs the unit tests. The real test is the comparison with
the Python tool in `test/`: `test/Containerfile` describes a container
with a targeted policy store, `test/setup.sh` builds the libraries and
the Python tool from this repository into it together with the Go tool,
and `test/compare.sh` runs every case of `test/cases.txt` with both
tools on identical copies of the store and compares standard output,
standard error, exit status and every file of the resulting store:

    podman build -t semanage-go-test go/test
    podman run -d --name sgt --security-opt label=disable \
        -v "$PWD":/src:ro semanage-go-test sleep infinity
    podman exec sgt bash /src/go/test/setup.sh
    podman exec sgt bash /src/go/test/compare.sh

The `Go semanage` GitHub workflow runs the unit tests and the comparison
for every change to `go/`, to the libraries the tool links with, and to
the Python `semanage` and `sepolicy`.

## Licence

The code is a port of `python/semanage/semanage` and
`python/semanage/seobject.py` (Copyright (C) 2005-2013 Red Hat) and is
distributed under the same licence, the GNU General Public License,
version 2 or (at your option) any later version; see `LICENSE`.
