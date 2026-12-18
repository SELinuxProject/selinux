# Authors: Karl MacMillan <kmacmillan@mentalrootkit.com>
#
# Copyright (C) 2006 Red Hat 
# see file 'COPYING' for use and warranty information
#
# This program is free software; you can redistribute it and/or
# modify it under the terms of the GNU General Public License as
# published by the Free Software Foundation; version 2 only
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program; if not, write to the Free Software
# Foundation, Inc., 59 Temple Place, Suite 330, Boston, MA 02111-1307 USA
#

"""
Utilities for dealing with the compilation of modules and creation
of module tress.
"""

import contextlib
import errno
import re
import secrets
import shlex
import stat
import subprocess
import tempfile
import os
import os.path

import selinux

from . import defaults


def is_valid_name(modname):
    """Check that a module name is valid.
    """
    m = re.findall(r"[^a-zA-Z0-9_\-\.]", modname)
    if len(m) == 0 and modname[0].isalpha():
        return True
    else:
        return False

class ModuleTree:
    def __init__(self, modname):
        self.modname = modname
        self.dirname = None

    def dir_name(self):
        return self.dirname

    def te_name(self):
        return self.dirname + "/" + self.modname + ".te"

    def fc_name(self):
        return self.dirname + "/" + self.modname + ".fc"

    def if_name(self):
        return self.dirname + "/" + self.modname + ".if"

    def package_name(self):
        return self.dirname + "/" + self.modname + ".pp"

    def makefile_name(self):
        return self.dirname + "/Makefile"

    def create(self, parent_dirname, makefile_include=None):
        self.dirname = parent_dirname + "/" + self.modname
        os.mkdir(self.dirname)
        fd = open(self.makefile_name(), "w")
        if makefile_include:
            fd.write("include " + makefile_include)
        else:
            fd.write("include " + defaults.refpolicy_makefile())
        fd.close()

        # Create empty files for the standard refpolicy
        # module files
        open(self.te_name(), "w").close()
        open(self.fc_name(), "w").close()
        open(self.if_name(), "w").close()

# PyPy has no os.O_PATH.
_O_PATH = getattr(os, "O_PATH", None)
if _O_PATH is None:
    _O_PATH = selinux._O_PATH

def _has_acl(name):
    """Return whether the file name, or the file of the descriptor
    name, has an access control list, or may have one."""
    try:
        names = os.listxattr(name)
    except OSError as e:
        # No extended attributes, so no list either
        return e.errno != errno.ENOTSUP
    except AttributeError:
        return True
    # system.posix_acl_access, and what NFS and others have instead
    return any(attr.startswith("system.") and "acl" in attr for attr in names)

def _restore_access(fd, oldfd, old):
    """Give the new file of the descriptor fd the permissions that
    old, the file of the O_PATH descriptor oldfd, has for its group
    and for others, if they let in the same users as there. Leave the
    new file as it is otherwise."""
    try:
        if os.fstat(fd).st_gid != old.st_gid:
            return
        # A new file has the list of its directory, whose entries apply
        # as far as the mode bits of the group allow them to.
        if _has_acl(fd) or _has_acl("/proc/self/fd/%d" % oldfd):
            return
        os.fchmod(fd, stat.S_IMODE(old.st_mode) & 0o666)
    except OSError:
        pass

def replace_file(filename, data):
    """Write data, text or bytes, to filename by way of a new file.

    The data is written to a new file in the directory of filename,
    and that file is then renamed to filename. A file or a symbolic
    link that already has that name is replaced and never written to:
    where others can write to the directory, one of them may have
    chosen what it is. The directory is opened once, and the new file
    is created and renamed in it by that descriptor, so that it does
    not matter either what its name leads to later on. The directory
    need not be readable.

    A new file gets the permissions that the umask and the directory
    give it. If the name is that of a file of the caller, the file
    that replaces it is created for its owner alone, with no more
    than the owner had, so that what the caller has made private is
    so at any time. It gets the permissions that the old file has for
    its group and for others only where these let in the same users
    as before: where it has the same group, and neither file has an
    access control list. Elsewhere the same mode bits can let in
    others, such as those named in a list that the new file has from
    its directory, and the file stays with its owner.
    """
    dirname, basename = os.path.split(filename)
    dirfd = os.open(dirname or ".", _O_PATH | os.O_DIRECTORY)
    oldfd = None
    try:
        mode = 0o666
        try:
            # The file itself, also where it is a link, and without reading it
            oldfd = os.open(basename, _O_PATH | os.O_NOFOLLOW, dir_fd=dirfd)
        except FileNotFoundError:
            pass
        else:
            old = os.fstat(oldfd)
            if stat.S_ISREG(old.st_mode) and old.st_uid == os.geteuid():
                mode = stat.S_IMODE(old.st_mode) & 0o600
            else:
                os.close(oldfd)
                oldfd = None

        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
        while True:
            tmpname = ".%s.%s" % (basename, secrets.token_hex(8))
            try:
                fd = os.open(tmpname, flags, mode, dir_fd=dirfd)
                break
            except FileExistsError:
                pass
        try:
            with os.fdopen(fd, "wb" if isinstance(data, bytes) else "w") as new:
                if oldfd is not None and old.st_mode & 0o066:
                    _restore_access(fd, oldfd, old)
                new.write(data)
            os.replace(tmpname, basename, src_dir_fd=dirfd, dst_dir_fd=dirfd)
        except BaseException:
            try:
                os.unlink(tmpname, dir_fd=dirfd)
            except OSError:
                pass
            raise
    finally:
        if oldfd is not None:
            os.close(oldfd)
        os.close(dirfd)

def _trusted_stat(st):
    """Return whether st is that of a directory in which only root and
    the caller can rename or replace what the caller creates."""
    if not stat.S_ISDIR(st.st_mode) or st.st_uid not in (0, os.geteuid()):
        return False
    return not st.st_mode & (stat.S_IWGRP | stat.S_IWOTH) or bool(st.st_mode & stat.S_ISVTX)

def trusted_directory(path):
    """Return the canonical name of the directory path if only root and
    the caller can rename or replace what the caller creates in it, and
    the directories that lead to it. Return None otherwise.

    That takes a directory, and each directory above it, that root or
    the caller owns and that either nobody else can write to or that
    has the sticky bit, like /tmp.

    The canonical name has no symbolic link in it, and no other user
    can change where it leads. That is not so for path itself: use the
    name that is returned from then on.
    """
    canonical = path = os.path.realpath(path)
    while True:
        try:
            # no link, also if one has been put there meanwhile
            st = os.lstat(path)
        except OSError:
            return None
        if not _trusted_stat(st):
            return None
        parent = os.path.dirname(path)
        if parent == path:
            return canonical
        path = parent

def is_trusted_directory(path):
    """Return whether path leads to a directory in which only root and
    the caller can rename or replace what the caller creates, see
    trusted_directory()."""
    return trusted_directory(path) is not None

def _remove_tree(name, dirfd):
    """Remove the directory name in the directory of the descriptor
    dirfd with all that is in it, as far as that can be done. No
    symbolic link is followed, and no pathname is used."""
    try:
        fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=dirfd)
    except OSError:
        return
    try:
        with os.scandir(fd) as entries:
            entries = list(entries)
        for entry in entries:
            try:
                if entry.is_dir(follow_symlinks=False):
                    _remove_tree(entry.name, fd)
                else:
                    os.unlink(entry.name, dir_fd=fd)
            except OSError:
                pass
    except OSError:
        pass
    finally:
        os.close(fd)
    try:
        os.rmdir(name, dir_fd=dirfd)
    except OSError:
        pass

class BuildDirectory:
    """A private directory to build in, see build_directory().

     .fd           Descriptor of the directory.
     .cwd          Name of the directory by that descriptor, to run a
                   command in it or to name it to a command.
    """
    def __init__(self, fd):
        self.fd = fd
        self.cwd = "/proc/self/fd/%d" % fd

    def write(self, name, data):
        """Create the file name in the directory with data, text or bytes."""
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
        fd = os.open(name, flags, 0o600, dir_fd=self.fd)
        with os.fdopen(fd, "wb" if isinstance(data, bytes) else "w") as new:
            new.write(data)

    def read(self, name):
        """Return the content of the file name in the directory, as bytes."""
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=self.fd)
        with os.fdopen(fd, "rb") as built:
            return built.read()

@contextlib.contextmanager
def build_directory():
    """Create a private directory to build in, for a with statement,
    which gets a BuildDirectory and removes the directory in the end.

    The directory is created where other users can neither rename nor
    replace it, see trusted_directory(): the mode of a directory
    protects what is in it, but not its own name in a directory that
    others can write to, such as the current directory may be.

    The directory for temporary files may be given by a name that
    others can have lead elsewhere, although it leads to such a place
    now. So that place is opened once by its canonical name, and the
    build directory is created in it, opened and removed again by that
    descriptor. The build directory is used by its own descriptor, not
    by a name.

    Raises OSError if there is no such place.
    """
    for parent in (tempfile.gettempdir(), "/tmp", "/var/tmp"):
        parent = trusted_directory(parent)
        if parent is not None:
            break
    else:
        raise OSError(errno.EACCES, "no directory for temporary files that other users cannot change")

    dirflags = os.O_DIRECTORY | os.O_NOFOLLOW
    # The caller may be able to create a directory there, but not to list it.
    parentfd = os.open(parent, dirflags | _O_PATH)
    try:
        if not _trusted_stat(os.fstat(parentfd)):
            raise OSError(errno.EACCES, "not the directory that was checked", parent)
        while True:
            name = "sepolgen-" + secrets.token_hex(8)
            try:
                os.mkdir(name, 0o700, dir_fd=parentfd)
                break
            except FileExistsError:
                pass
        try:
            fd = os.open(name, dirflags | os.O_RDONLY, dir_fd=parentfd)
            try:
                st = os.fstat(fd)
                # It has S_ISGID if the parent has, which lets nobody in.
                if st.st_uid != os.geteuid() or stat.S_IMODE(st.st_mode) & ~stat.S_ISGID != 0o700:
                    raise OSError(errno.EACCES, "not the directory that was created",
                                  os.path.join(parent, name))
                yield BuildDirectory(fd)
            finally:
                os.close(fd)
        finally:
            _remove_tree(name, parentfd)
    finally:
        os.close(parentfd)

def modname_from_sourcename(sourcename):
    return os.path.splitext(os.path.split(sourcename)[1])[0]

class ModuleCompiler:
    """ModuleCompiler eases running of the module compiler.

    The ModuleCompiler class encapsulates running the commandline
    module compiler (checkmodule) and module packager (semodule_package).
    You are likely interested in the create_module_package method.
    
    Several options are controlled via parameters (only effects the
    non-refpol builds):
    
     .mls          [boolean] Generate an MLS module (by passed -M to
                   checkmodule). True to generate an MLS module, false
                   otherwise.
                   
     .module       [boolean] Generate a module instead of a base module.
                   True to generate a module, false to generate a base.
                   
     .checkmodule  [string] Fully qualified path to the module compiler.
                   Default is /usr/bin/checkmodule.
                   
     .semodule_package [string] Fully qualified path to the module
                   packager. Defaults to /usr/bin/semodule_package.
     .output       [file object] File object used to write verbose
                   output of the compilation and packaging process.
    """
    def __init__(self, output=None):
        """Create a ModuleCompiler instance, optionally with an
        output file object for verbose output of the compilation process.
        """
        self.mls = selinux.is_selinux_mls_enabled()
        self.module = True
        self.checkmodule = "/usr/bin/checkmodule"
        self.semodule_package = "/usr/bin/semodule_package"
        self.output = output
        self.last_output = ""
        self.refpol_makefile = defaults.refpolicy_makefile()
        self.make = "/usr/bin/make"

    def o(self, str):
        if self.output:
            self.output.write(str + "\n")
        self.last_output = str

    def run(self, command, cwd=None):
        """Run a command, given as the list of its arguments, in the
        directory cwd if that is given. No shell is involved: the name
        of a directory or a file is an argument whatever is in it.

        Returns the exit status, or 127 if the command cannot be run;
        its output is in .last_output.
        """
        self.o(" ".join(shlex.quote(arg) for arg in command))
        try:
            proc = subprocess.run(command, cwd=cwd, stdout=subprocess.PIPE,
                                  stderr=subprocess.STDOUT, universal_newlines=True)
            rc, output = proc.returncode, proc.stdout
        except OSError as e:
            rc, output = 127, str(e)
        if output.endswith("\n"):
            output = output[:-1]
        self.o(output)

        return rc
    
    def gen_filenames(self, sourcename):
        """Generate the module and policy package filenames from
        a source file name. The source file must be in the form
        of "foo.te". This will generate "foo.mod" and "foo.pp".
        
        Returns a tuple with (modname, policypackage).
        """
        splitname = sourcename.split(".")
        if len(splitname) < 2:
            raise RuntimeError("invalid sourcefile name %s (must end in .te)", sourcename)
        # Handle other periods in the filename correctly
        basename = ".".join(splitname[0:-1])
        modname = basename + ".mod"
        packagename = basename + ".pp"
        
        return (modname, packagename)

    def create_module_package(self, sourcename, refpolicy=True, source=None):
        """Create a module package saved in a packagename from a
        sourcename.

        The create_module_package creates a module package saved in a
        file named sourcename (.pp is the standard extension) from a
        source file (.te is the standard extension). The source file
        should contain SELinux policy statements appropriate for a
        base or non-base module (depending on the setting of .module).

        Only file names are accepted, not open file objects or
        descriptors because the command line SELinux tools are used.

        A refpolicy build runs in a temporary directory and uses
        nothing but the source file from the directory of sourcename.
        If source is given, it is the text of the source file, and the
        build uses it instead of reading the file again. The package
        replaces a file or a symbolic link that has its name, see
        replace_file(). Without refpolicy, the module compiler and the
        packager write into a temporary directory as well, and no .mod
        file is written next to the source file.

        On error a RuntimeError will be raised with a descriptive
        error message.
        """
        if refpolicy:
            self.refpol_build(sourcename, source)
        else:
            modname, packagename = self.gen_filenames(sourcename)
            self.build(sourcename, modname, packagename, source)

    def build(self, sourcename, modname, packagename, source=None):
        # checkmodule and semodule_package write to the file that has the
        # name they are given, also through a symbolic link. Have them
        # write to new files in a directory of their own, where no other
        # user can put anything in their way, see build_directory(), and
        # replace the package by what they have written there.
        try:
            with build_directory() as builddir:
                if source is None:
                    te_name = os.path.abspath(sourcename)
                else:
                    te_name = "./" + os.path.basename(sourcename)
                    builddir.write(te_name, source)
                # checkmodule wants the name of the module in these
                mod_name = "./" + os.path.basename(modname)
                pp_name = "./" + os.path.basename(packagename)
                self.compile(te_name, mod_name, builddir.cwd)
                self.package(mod_name, pp_name, builddir.cwd)
                package = builddir.read(pp_name)
            replace_file(packagename, package)
        except OSError as e:
            raise RuntimeError("could not build %s: %s" % (packagename, e))

    def refpol_build(self, sourcename, source=None):
        # The reference policy makefile expands the interface file of
        # every module in the directory it runs in with m4, which can run
        # commands, and puts the names of the files there into shell
        # commands. Build this module alone, in a directory of its own.
        modname = modname_from_sourcename(sourcename)
        packagename = modname + ".pp"
        try:
            if source is None:
                with open(sourcename) as fd:
                    source = fd.read()
            with build_directory() as builddir:
                builddir.write(modname + ".te", source)

                # Compile
                rc = self.run([self.make, "-f", self.refpol_makefile, packagename],
                              builddir.cwd)

                # Raise an error if the process failed
                if rc != 0:
                    raise RuntimeError("compilation failed:\n%s" % self.last_output)

                package = builddir.read(packagename)
            replace_file(os.path.join(os.path.dirname(sourcename), packagename), package)
        except OSError as e:
            raise RuntimeError("could not build %s: %s" % (packagename, e))

    def compile(self, sourcename, modname, cwd=None):
        s = [self.checkmodule]
        if self.mls:
            s.append("-M")
        if self.module:
            s.append("-m")
        s.append("-o")
        s.append(modname)
        s.append(sourcename)

        rc = self.run(s, cwd)
        if rc != 0:
            raise RuntimeError("compilation failed:\n%s" % self.last_output)

    def package(self, modname, packagename, cwd=None):
        s = [self.semodule_package]
        s.append("-o")
        s.append(packagename)
        s.append("-m")
        s.append(modname)
        
        rc = self.run(s, cwd)
        if rc != 0:
            raise RuntimeError("packaging failed [%s]" % self.last_output)
        
    
