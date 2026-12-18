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

import unittest
import sepolgen.module as module
import os
import shutil
import stat
import struct
import tempfile

def set_acl(name, attr, entries):
    """Set the access control list attr, "access" or "default", of the
    file name to entries, each a tuple of tag, permissions and id.
    Return whether the file system has such lists."""
    value = struct.pack("<I", 2)
    for entry in entries:
        value += struct.pack("<HHI", *entry)
    try:
        os.setxattr(name, "system.posix_acl_" + attr, value)
    except (AttributeError, OSError):
        return False
    return True

def restored(mode):
    """Return the mode that replace_file() gives the file which
    replaces a file of the caller with this mode. The group and others
    get their access back only where it can tell that no access control
    list is in the way. That takes os.listxattr: where Python has none,
    the new file is left to its owner."""
    if hasattr(os, "listxattr"):
        return mode
    return mode & 0o600

# Tags of the entries of an access control list
ACL_USER_OBJ, ACL_USER, ACL_GROUP_OBJ, ACL_MASK, ACL_OTHER = 0x01, 0x02, 0x04, 0x10, 0x20
ACL_NO_ID = 0xffffffff

class TestModuleCompiler(unittest.TestCase):
    def test(self):
        package = "module_compile_test.pp"
        mc = module.ModuleCompiler()
        mc.create_module_package("module_compile_test.te", refpolicy=True)
        os.stat(package)
        os.unlink(package)

        mc.refpolicy = True
        mc.create_module_package("module_compile_test.te", refpolicy=False)
        os.stat(package)
        os.unlink(package)

    def test_refpol_build_dir(self):
        "Verify that a refpolicy build uses no other file of the directory"
        source = os.path.abspath("module_compile_test.te")
        cwd = os.getcwd()
        with tempfile.TemporaryDirectory() as tmpdir:
            os.chdir(tmpdir)
            try:
                shutil.copyfile(source, "module_compile_test.te")
                # The makefile would build this module and expand its
                # interface file with m4.
                with open("other.te", "w") as fd:
                    fd.write("policy_module(other, 1.0)\n")
                with open("other.if", "w") as fd:
                    fd.write("syscmd(`touch %s/ran')\n" % tmpdir)

                mc = module.ModuleCompiler()
                mc.create_module_package("module_compile_test.te", refpolicy=True)
                self.assertEqual(sorted(os.listdir(".")),
                                 ["module_compile_test.pp", "module_compile_test.te",
                                  "other.if", "other.te"])
                os.unlink("module_compile_test.pp")

                # The package replaces what has its name.
                with open("kept", "w") as fd:
                    fd.write("kept\n")
                os.symlink("kept", "module_compile_test.pp")

                # The text passed in is built, not what the file has now.
                with open(source) as fd:
                    text = fd.read()
                with open("module_compile_test.te", "w") as fd:
                    fd.write("syscmd(`touch %s/ran')\n" % tmpdir)
                mc.create_module_package("module_compile_test.te", refpolicy=True, source=text)
                self.assertEqual(sorted(os.listdir(".")),
                                 ["kept", "module_compile_test.pp", "module_compile_test.te",
                                  "other.if", "other.te"])
                self.assertFalse(os.path.islink("module_compile_test.pp"))
                with open("kept") as fd:
                    self.assertEqual(fd.read(), "kept\n")
            finally:
                os.chdir(cwd)

    def test_build_outputs(self):
        "Verify that a build without refpolicy writes to no file that was there"
        source = os.path.abspath("module_compile_test.te")
        with open(source) as fd:
            text = fd.read()
        cwd = os.getcwd()
        with tempfile.TemporaryDirectory() as tmpdir:
            os.chdir(tmpdir)
            try:
                shutil.copyfile(source, "module_compile_test.te")
                for name in ("mod", "pp"):
                    with open("kept." + name, "w") as fd:
                        fd.write("kept\n")
                    os.symlink("kept." + name, "module_compile_test." + name)

                mc = module.ModuleCompiler()
                mc.create_module_package("module_compile_test.te", refpolicy=False)
                self.assertFalse(os.path.islink("module_compile_test.pp"))
                self.assertGreater(os.stat("module_compile_test.pp").st_size, 0)
                os.unlink("module_compile_test.pp")
                os.symlink("kept.pp", "module_compile_test.pp")

                # The text passed in is built, not what the file has now.
                with open("module_compile_test.te", "w") as fd:
                    fd.write("not a module\n")
                mc.create_module_package("module_compile_test.te", refpolicy=False, source=text)
                self.assertFalse(os.path.islink("module_compile_test.pp"))
                self.assertGreater(os.stat("module_compile_test.pp").st_size, 0)

                # Nothing is left behind after a failure either.
                os.unlink("module_compile_test.pp")
                with self.assertRaises(RuntimeError):
                    mc.create_module_package("module_compile_test.te", refpolicy=False)
                self.assertEqual(sorted(os.listdir(".")),
                                 ["kept.mod", "kept.pp", "module_compile_test.mod",
                                  "module_compile_test.te"])
                self.assertTrue(os.path.islink("module_compile_test.mod"))
                for name in ("mod", "pp"):
                    with open("kept." + name) as fd:
                        self.assertEqual(fd.read(), "kept\n")
            finally:
                os.chdir(cwd)

    def test_replace_file(self):
        "Verify that a file is replaced, and that what was there is not written to"
        def content(name):
            with open(name, "rb") as fd:
                return fd.read()

        with tempfile.TemporaryDirectory() as tmpdir:
            kept = os.path.join(tmpdir, "kept")
            with open(kept, "w") as fd:
                fd.write("kept\n")
            os.chmod(kept, 0o644)
            names = [os.path.join(tmpdir, name) for name in ("new", "link", "hardlink", "dangling")]
            os.symlink("kept", names[1])
            os.link(kept, names[2])
            os.symlink("created", names[3])

            old_umask = os.umask(0o027)
            try:
                for name in names:
                    module.replace_file(name, "text\n")
                    self.assertFalse(os.path.islink(name))
                    self.assertEqual(content(name), b"text\n")
                    # The file of the caller that had the name keeps its mode.
                    self.assertEqual(os.stat(name).st_mode & 0o7777,
                                     restored(0o644) if name == names[2] else 0o640)
                module.replace_file(names[0], b"\x8f\xff")
                self.assertEqual(content(names[0]), b"\x8f\xff")
            finally:
                os.umask(old_umask)
            self.assertEqual(content(kept), b"kept\n")
            self.assertEqual(os.stat(kept).st_nlink, 1)

            # Nothing is left behind, also if the name cannot be replaced.
            os.mkdir(os.path.join(tmpdir, "dir"))
            with self.assertRaises(OSError):
                module.replace_file(os.path.join(tmpdir, "dir"), "text\n")
            self.assertEqual(sorted(os.listdir(tmpdir)),
                             ["dangling", "dir", "hardlink", "kept", "link", "new"])

    def test_replace_file_mode(self):
        "Verify that replacing a file of the caller does not widen access to it"
        self.check_replace_file_mode()

    def test_replace_file_mode_owner_only(self):
        "Verify that the new file is left to its owner if access control lists cannot be looked up"
        def mode(name):
            return stat.S_IMODE(os.lstat(name).st_mode)

        # As where Python has no such function
        listxattr = getattr(os, "listxattr", None)
        if listxattr:
            del os.listxattr
        try:
            with tempfile.TemporaryDirectory() as tmpdir:
                name = os.path.join(tmpdir, "output")
                old_umask = os.umask(0o022)
                try:
                    # A new name is not a file to replace.
                    module.replace_file(name, "text\n")
                    self.assertEqual(mode(name), 0o644)
                    self.assertTrue(module._has_acl(name))
                    for old_mode, new_mode in ((0o644, 0o600), (0o666, 0o600), (0o640, 0o600),
                                               (0o4755, 0o600), (0o400, 0o400), (0o066, 0)):
                        os.chmod(name, old_mode)
                        module.replace_file(name, "more text\n")
                        self.assertEqual(mode(name), new_mode)
                        self.assertEqual(restored(old_mode & 0o666), new_mode)
                finally:
                    os.umask(old_umask)
            # The other checks hold with these modes.
            self.check_replace_file_mode()
        finally:
            if listxattr:
                os.listxattr = listxattr

    def check_replace_file_mode(self):
        def mode(name):
            return stat.S_IMODE(os.lstat(name).st_mode)

        with tempfile.TemporaryDirectory() as tmpdir:
            name = os.path.join(tmpdir, "output")
            private = os.path.join(tmpdir, "private")
            old_umask = os.umask(0o022)
            try:
                module.replace_file(name, "text\n")
                self.assertEqual(mode(name), 0o644)

                # What the caller has made private stays private,
                os.chmod(name, 0o600)
                module.replace_file(name, "more text\n")
                self.assertEqual(mode(name), 0o600)
                os.chmod(name, 0o640)
                module.replace_file(name, b"bytes")
                self.assertEqual(mode(name), restored(0o640))

                # and what was not stays as it was, as if written to,
                # where access control lists can be looked up.
                os.chmod(name, 0o666)
                module.replace_file(name, "text\n")
                self.assertEqual(mode(name), restored(0o666))
                os.umask(0o077)
                module.replace_file(name, "text\n")
                self.assertEqual(mode(name), restored(0o666))
                os.chmod(name, 0o4755)
                module.replace_file(name, "text\n")
                self.assertEqual(mode(name), restored(0o644))
                os.unlink(name)
                module.replace_file(name, "text\n")
                self.assertEqual(mode(name), 0o600)

                # The file that a link leads to is not what is replaced.
                os.umask(0o022)
                with open(private, "w") as fd:
                    fd.write("kept\n")
                os.chmod(private, 0o600)
                os.unlink(name)
                os.symlink("private", name)
                module.replace_file(name, "text\n")
                self.assertEqual(mode(name), 0o644)
                self.assertEqual(mode(private), 0o600)
            finally:
                os.umask(old_umask)
            self.assertEqual(sorted(os.listdir(tmpdir)), ["output", "private"])

    def test_replace_file_created_mode(self):
        "Verify that the file which replaces one of the caller is private from the start"
        created = []
        real_open = os.open

        def recording_open(path, flags, mode=0o777, *, dir_fd=None):
            fd = real_open(path, flags, mode, dir_fd=dir_fd)
            if flags & os.O_CREAT:
                # What others could open before anything else is done
                created.append(stat.S_IMODE(os.fstat(fd).st_mode))
            return fd

        with tempfile.TemporaryDirectory() as tmpdir:
            name = os.path.join(tmpdir, "output")
            old_umask = os.umask(0o022)
            os.open = recording_open
            try:
                # Whatever the old file allows its group and others, what
                # is in the directory then may make more of the same bits.
                for old_mode, created_mode, new_mode in (
                        (None, 0o644, 0o644), (0o600, 0o600, 0o600), (0o640, 0o600, 0o640),
                        (0o400, 0o400, 0o400), (0o666, 0o600, 0o666), (0o4755, 0o600, 0o644),
                        (0o066, 0, 0o066), (0, 0, 0)):
                    del created[:]
                    if old_mode is not None:
                        os.chmod(name, old_mode)
                    module.replace_file(name, "text\n")
                    self.assertEqual(created, [created_mode])
                    if old_mode is not None:
                        new_mode = restored(new_mode)
                    self.assertEqual(stat.S_IMODE(os.lstat(name).st_mode), new_mode)
            finally:
                os.open = real_open
                os.umask(old_umask)

    def test_replace_file_acl(self):
        "Verify that an access control list does not make more of the mode of the old file"
        def mode(name):
            return stat.S_IMODE(os.lstat(name).st_mode)

        # Some other user
        reader = os.geteuid() + 1
        with tempfile.TemporaryDirectory() as tmpdir:
            name = os.path.join(tmpdir, "output")
            listed = os.path.join(tmpdir, "listed")
            for old in (name, listed):
                with open(old, "w") as fd:
                    fd.write("old\n")
                os.chmod(old, 0o640)

            # The old file has a list, which names the reader. The new
            # one would have none, and its group could read it.
            if not set_acl(listed, "access", ((ACL_USER_OBJ, 6, ACL_NO_ID), (ACL_USER, 4, reader),
                                             (ACL_GROUP_OBJ, 0, ACL_NO_ID), (ACL_MASK, 4, ACL_NO_ID),
                                             (ACL_OTHER, 0, ACL_NO_ID))):
                self.skipTest("no access control lists in the directory for temporary files")
            self.assertEqual(mode(listed), 0o640)
            module.replace_file(listed, "text\n")
            self.assertEqual(mode(listed), 0o600)
            if hasattr(os, "listxattr"):
                self.assertEqual(os.listxattr(listed), os.listxattr(tmpdir))

            # The old file has none, so the reader may not read it. The
            # new one has that of the directory, which names the reader,
            # as far as the mode bits of the group allow.
            self.assertTrue(set_acl(tmpdir, "default",
                                    ((ACL_USER_OBJ, 7, ACL_NO_ID), (ACL_USER, 5, reader),
                                     (ACL_GROUP_OBJ, 0, ACL_NO_ID), (ACL_MASK, 5, ACL_NO_ID),
                                     (ACL_OTHER, 0, ACL_NO_ID))))
            module.replace_file(name, "text\n")
            self.assertEqual(mode(name), 0o600)
            if hasattr(os, "listxattr"):
                self.assertIn("system.posix_acl_access", os.listxattr(name))
            # Now the old file has one as well.
            os.chmod(name, 0o640)
            module.replace_file(name, "text\n")
            self.assertEqual(mode(name), 0o600)
            self.assertEqual(sorted(os.listdir(tmpdir)), ["listed", "output"])

    def test_replace_file_group(self):
        "Verify that the mode of the old file is not kept for another group"
        if os.geteuid() == 0:
            groups = [os.getegid() + 1]
        else:
            groups = [gid for gid in os.getgroups() if gid != os.getegid()]
        if not groups:
            self.skipTest("the caller has no other group")
        with tempfile.TemporaryDirectory() as tmpdir:
            name = os.path.join(tmpdir, "output")
            with open(name, "w") as fd:
                fd.write("old\n")
            if os.stat(name).st_gid == groups[0]:
                self.skipTest("the directory for temporary files gives its group to a file")
            os.chown(name, -1, groups[0])
            os.chmod(name, 0o604)
            module.replace_file(name, "text\n")
            self.assertNotEqual(os.stat(name).st_gid, groups[0])
            self.assertEqual(stat.S_IMODE(os.stat(name).st_mode), 0o600)
            # In its own group it is.
            os.chmod(name, 0o604)
            module.replace_file(name, "text\n")
            self.assertEqual(stat.S_IMODE(os.stat(name).st_mode), restored(0o604))

    def test_replace_file_unreadable_directory(self):
        "Verify that a file is replaced in a directory that the caller cannot list"
        with tempfile.TemporaryDirectory() as tmpdir:
            name = os.path.join(tmpdir, "output")
            os.chmod(tmpdir, 0o300)
            try:
                module.replace_file(name, "text\n")
                os.chmod(name, 0o640)
                module.replace_file(name, "more text\n")
                with open(name) as fd:
                    self.assertEqual(fd.read(), "more text\n")
                self.assertEqual(stat.S_IMODE(os.stat(name).st_mode), restored(0o640))
            finally:
                os.chmod(tmpdir, 0o700)
            self.assertEqual(os.listdir(tmpdir), ["output"])

    def test_replace_file_directory(self):
        "Verify that the file is created in the directory that was there at first"
        with tempfile.TemporaryDirectory() as tmpdir:
            target = os.path.join(tmpdir, "target")
            other = os.path.join(tmpdir, "other")
            os.mkdir(target)
            os.mkdir(other)
            real_open = os.open

            def swap_then_open(path, flags, mode=0o777, *, dir_fd=None):
                # Somebody renames the directory once it has been opened.
                if dir_fd is not None and os.path.isdir(target) and not os.path.islink(target):
                    os.rename(target, os.path.join(tmpdir, "moved"))
                    os.symlink("other", target)
                return real_open(path, flags, mode, dir_fd=dir_fd)

            os.open = swap_then_open
            try:
                module.replace_file(os.path.join(target, "output"), "text\n")
            finally:
                os.open = real_open
            self.assertEqual(os.listdir(other), [])
            self.assertEqual(os.listdir(os.path.join(tmpdir, "moved")), ["output"])

    def test_trusted_directory(self):
        "Verify which directories count as safe from other users"
        with tempfile.TemporaryDirectory() as tmpdir:
            tmpdir = os.path.realpath(tmpdir)
            if not module.is_trusted_directory(os.path.dirname(tmpdir)):
                self.skipTest("the directory for temporary files is not trusted itself")
            inner = os.path.join(tmpdir, "inner")
            os.mkdir(inner, 0o700)
            os.symlink("inner", os.path.join(tmpdir, "link"))
            with open(os.path.join(tmpdir, "file"), "w"):
                pass
            self.assertTrue(module.is_trusted_directory(tmpdir))
            self.assertTrue(module.is_trusted_directory(inner))
            self.assertTrue(module.is_trusted_directory(os.path.join(tmpdir, "link")))
            # The name to use is the one without the link.
            self.assertEqual(module.trusted_directory(os.path.join(tmpdir, "link", ".")), inner)
            self.assertIsNone(module.trusted_directory(os.path.join(tmpdir, "file")))
            self.assertFalse(module.is_trusted_directory(os.path.join(tmpdir, "file")))
            self.assertFalse(module.is_trusted_directory(os.path.join(tmpdir, "missing")))
            try:
                # Others could rename what is in it,
                for mode in (0o777, 0o770, 0o702):
                    os.chmod(inner, mode)
                    self.assertFalse(module.is_trusted_directory(inner))
                # unless it has the sticky bit, like /tmp,
                os.chmod(inner, 0o1777)
                self.assertTrue(module.is_trusted_directory(inner))
                # and they could rename a directory in such a directory.
                os.chmod(inner, 0o700)
                os.chmod(tmpdir, 0o777)
                self.assertFalse(module.is_trusted_directory(inner))
                os.chmod(tmpdir, 0o1777)
                self.assertTrue(module.is_trusted_directory(inner))
            finally:
                os.chmod(tmpdir, 0o700)
                os.chmod(inner, 0o700)

    def test_build_directory_alias(self):
        "Verify that a build directory is created, used and removed where the check was made"
        old_tempdir = tempfile.tempdir
        with tempfile.TemporaryDirectory() as tmpdir:
            tmpdir = os.path.realpath(tmpdir)
            if not module.is_trusted_directory(tmpdir):
                self.skipTest("the directory for temporary files is not trusted itself")
            real = os.path.join(tmpdir, "real")
            other = os.path.join(tmpdir, "other")
            shared = os.path.join(tmpdir, "shared")
            alias = os.path.join(shared, "alias")
            for name in (real, other, shared):
                os.mkdir(name, 0o700)
            # The directory for temporary files is named by a link that
            # others can replace, and leads to a directory that is safe.
            os.chmod(shared, 0o777)
            os.symlink("../real", alias)
            self.assertTrue(module.is_trusted_directory(alias))
            tempfile.tempdir = alias
            try:
                with module.build_directory() as builddir:
                    names = os.listdir(real)
                    self.assertEqual(len(names), 1)
                    builddir.write("file", "text\n")
                    os.mkdir(os.path.join(real, names[0], "subdir"))
                    os.symlink(other, os.path.join(real, names[0], "subdir", "link"))
                    # Now the link leads to a directory of the same name.
                    os.mkdir(os.path.join(other, names[0]))
                    with open(os.path.join(other, names[0], "kept"), "w"):
                        pass
                    os.unlink(alias)
                    os.symlink("../other", alias)
                    self.assertEqual(builddir.read("file"), b"text\n")
            finally:
                tempfile.tempdir = old_tempdir
            self.assertEqual(os.listdir(real), [])
            self.assertEqual(os.listdir(os.path.join(other, names[0])), ["kept"])

            # A link that is put in place of the directory later on
            os.rmdir(real)
            os.symlink("other", real)
            self.assertTrue(module.is_trusted_directory(real))
            self.assertEqual(module.trusted_directory(real), other)

    def test_build_directory_parent(self):
        "Verify that a build directory only needs what it takes to create a directory"
        old_tempdir = tempfile.tempdir
        with tempfile.TemporaryDirectory() as tmpdir:
            tmpdir = os.path.realpath(tmpdir)
            if not module.is_trusted_directory(tmpdir):
                self.skipTest("the directory for temporary files is not trusted itself")
            tempfile.tempdir = tmpdir
            try:
                # The caller may not list the directory; a directory
                # created in it has S_ISGID as well.
                for mode in (0o300, 0o2700, 0o2300):
                    os.chmod(tmpdir, mode)
                    with module.build_directory() as builddir:
                        builddir.write("file", "text\n")
                        self.assertEqual(builddir.read("file"), b"text\n")
                        st = os.fstat(builddir.fd)
                        self.assertEqual(stat.S_IMODE(st.st_mode) & ~stat.S_ISGID, 0o700)
                    os.chmod(tmpdir, 0o700)
                    self.assertEqual(os.listdir(tmpdir), [])
            finally:
                tempfile.tempdir = old_tempdir
                os.chmod(tmpdir, 0o700)

    def test_build_directory(self):
        "Verify that a build neither uses a shell nor creates anything else where its output goes"
        source = os.path.abspath("module_compile_test.te")
        with open(source) as fd:
            text = fd.read()
        cwd = os.getcwd()
        old_tempdir = tempfile.tempdir
        with tempfile.TemporaryDirectory() as tmpdir:
            # A shell would take this name apart, and run a command.
            workdir = os.path.join(tmpdir, "a b $(touch ran) `touch ran` ; touch ran")
            os.mkdir(workdir, 0o777)
            os.chmod(workdir, 0o777)
            record = os.path.join(tmpdir, "record")
            checkmodule = os.path.join(tmpdir, "checkmodule")
            with open(checkmodule, "w") as fd:
                # What is there while the module compiler runs, and where;
                # then the compiler that a build uses otherwise
                fd.write("#!/bin/sh\npwd -P >> '%s'\nls -A '%s' >> '%s'\nexec '%s' \"$@\"\n"
                         % (record, workdir, record, module.ModuleCompiler().checkmodule))
            os.chmod(checkmodule, 0o755)
            os.chdir(workdir)
            try:
                # Others can write to the current directory, and it is
                # where temporary files are to go as well.
                tempfile.tempdir = workdir
                shutil.copyfile(source, "module_compile_test.te")
                expected = ["module_compile_test.pp", "module_compile_test.te"]

                mc = module.ModuleCompiler()
                mc.checkmodule = checkmodule
                mc.create_module_package("module_compile_test.te", refpolicy=False)
                self.assertEqual(sorted(os.listdir(".")), expected)
                os.unlink("module_compile_test.pp")
                mc.create_module_package("module_compile_test.te", refpolicy=False, source=text)
                self.assertEqual(sorted(os.listdir(".")), expected)
                self.assertGreater(os.stat("module_compile_test.pp").st_size, 0)
                os.unlink("module_compile_test.pp")
                mc.create_module_package("module_compile_test.te", refpolicy=True)
                self.assertEqual(sorted(os.listdir(".")), expected)
                self.assertGreater(os.stat("module_compile_test.pp").st_size, 0)
            finally:
                tempfile.tempdir = old_tempdir
                os.chdir(cwd)

            self.assertEqual(sorted(os.listdir(tmpdir)),
                             sorted(["checkmodule", "record", os.path.basename(workdir)]))
            with open(record) as fd:
                lines = fd.read().splitlines()
            # Two builds, each in a directory of its own that is not in
            # the current directory, with nothing new there meanwhile
            self.assertEqual(len(lines), 4)
            self.assertEqual(lines[1::2], ["module_compile_test.te"] * 2)
            self.assertNotEqual(lines[0], lines[2])
            for builddir in lines[0::2]:
                self.assertFalse(os.path.exists(builddir))
                self.assertNotEqual(os.path.dirname(builddir), os.path.realpath(workdir))
                self.assertTrue(module.is_trusted_directory(os.path.dirname(builddir)))
