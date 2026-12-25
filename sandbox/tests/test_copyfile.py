"""Check the modes of what copyfile() creates in a sandbox directory.

A file that is copied into a directory kept with -H or -T gets the
directories of its path there as well. The directory of the original may be
what keeps other users away from the file, so those of the copy must not be
open to them either. Nor may the copy itself be: the directory that it is
made in can give it another group and the entries of a default ACL, which
its mode then stands for.
"""
import errno
import importlib.machinery
import importlib.util
import os
import shutil
import stat
import struct
import sys
import tempfile
import types
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))


def load_sandbox():
    try:
        import sepolicy  # noqa: F401
    except ImportError:
        # sandbox imports it for the names of the sandbox types, which
        # nothing here asks for, and it needs setools, which may be missing
        sys.modules["sepolicy"] = types.ModuleType("sepolicy")
    path = os.path.join(HERE, "..", "sandbox")
    loader = importlib.machinery.SourceFileLoader("sandbox_script", path)
    spec = importlib.util.spec_from_loader("sandbox_script", loader)
    module = importlib.util.module_from_spec(spec)
    sys.dont_write_bytecode = True
    loader.exec_module(module)
    return module


def mode(path):
    return stat.S_IMODE(os.lstat(path).st_mode)


USER_OBJ, USER, GROUP_OBJ, GROUP, MASK, OTHER = 0x01, 0x02, 0x04, 0x08, 0x10, 0x20
NOBODY = 65534


def acl(*entries):
    "The value of a POSIX ACL attribute with these (tag, permissions, id) entries"
    return struct.pack("<I", 2) + b"".join(
        struct.pack("<HHI", tag, perm, 0xffffffff if qualifier is None else qualifier)
        for tag, perm, qualifier in entries)


def nfs4_acl(*entries):
    "The value of an NFSv4 ACL attribute with these (type, who) entries"
    value = struct.pack(">I", len(entries))
    for kind, who in entries:
        value += struct.pack(">IIII", kind, 0, 0x1f01ff, len(who)) + who + bytes(-len(who) % 4)
    return value


class CopyfileTests(unittest.TestCase):
    def setUp(self):
        self.sandbox = load_sandbox()
        self.dir = tempfile.mkdtemp()
        self.src = os.path.join(self.dir, "src")
        self.dest = os.path.join(self.dir, "dest")
        os.makedirs(os.path.join(self.src, "Private", "2026"), 0o700)
        os.mkdir(self.dest, 0o755)
        self.file = os.path.join(self.src, "Private", "2026", "taxes.txt")
        with open(self.file, "w") as f:
            f.write("taxes\n")
        os.chmod(self.file, 0o644)
        self.umask = os.umask(0o022)

    def tearDown(self):
        os.umask(self.umask)
        shutil.rmtree(self.dir)

    def copy(self, name):
        # as sandbox does: copy the file of the resolved name, from the
        # descriptor that the walk to it has returned
        path = os.path.realpath(name)
        fd = os.open(path, self.sandbox.O_PATH | os.O_NOFOLLOW)
        try:
            self.sandbox.copyfile(path, fd, os.path.realpath(self.src),
                                  self.dest)
        finally:
            os.close(fd)

    def test_parent_directories(self):
        "Verify that the directories made for a copied file are for the user only"
        self.copy(self.file)
        copy = os.path.join(self.dest, "Private", "2026", "taxes.txt")
        with open(copy) as f:
            self.assertEqual(f.read(), "taxes\n")
        self.assertEqual(mode(copy), 0o644)
        self.assertEqual(mode(os.path.join(self.dest, "Private")), 0o700)
        self.assertEqual(mode(os.path.join(self.dest, "Private", "2026")),
                         0o700)

    def test_copied_directory(self):
        "Verify that a directory which is copied itself keeps its mode"
        os.chmod(os.path.join(self.src, "Private", "2026"), 0o750)
        self.copy(os.path.join(self.src, "Private", "2026"))
        self.assertEqual(mode(os.path.join(self.dest, "Private")), 0o700)
        self.assertEqual(mode(os.path.join(self.dest, "Private", "2026")),
                         0o750)

    def test_existing_parent_more_open(self):
        "Verify that no file is copied below a directory that is more open than its own"
        private = os.path.join(self.src, "Private")
        copy = os.path.join(self.dest, "Private")
        for original, existing in ((0o700, 0o755), (0o700, 0o711),
                                   (0o700, 0o770), (0o750, 0o755),
                                   (0o750, 0o770), (0o755, 0o775)):
            case = "%o %o" % (original, existing)
            os.chmod(private, original)
            os.mkdir(copy)
            os.chmod(copy, existing)
            with self.assertRaises(ValueError, msg=case) as e:
                self.copy(self.file)
            self.assertIn(copy + " is open to other users", str(e.exception))
            self.assertEqual(os.listdir(copy), [], case)
            self.assertEqual(mode(copy), existing, case)
            os.rmdir(copy)

    def test_existing_parent_below_private_one(self):
        "Verify that every directory of the path is looked at"
        copy = os.path.join(self.dest, "Private", "2026")
        os.makedirs(copy, 0o700)
        os.chmod(copy, 0o755)
        with self.assertRaises(ValueError) as e:
            self.copy(self.file)
        self.assertIn(copy + " is open to other users", str(e.exception))
        self.assertEqual(os.listdir(copy), [])

    def test_existing_parent_not_more_open(self):
        "Verify that a directory which is as open as that of the original is used"
        private = os.path.join(self.src, "Private")
        copy = os.path.join(self.dest, "Private")
        for original, existing in ((0o700, 0o700), (0o755, 0o755),
                                   (0o755, 0o700), (0o750, 0o710),
                                   (0o711, 0o711), (0o775, 0o755)):
            case = "%o %o" % (original, existing)
            os.chmod(private, original)
            os.mkdir(copy)
            os.chmod(copy, existing)
            self.copy(self.file)
            with open(os.path.join(copy, "2026", "taxes.txt")) as f:
                self.assertEqual(f.read(), "taxes\n", case)
            self.assertEqual(mode(copy), existing, case)
            self.assertEqual(mode(os.path.join(copy, "2026")), 0o700, case)
            shutil.rmtree(copy)

    def other_group(self):
        "A group other than that of the files made here which they can be given"
        gid = os.stat(self.dir).st_gid
        probe = os.path.join(self.dir, "probe")
        os.mkdir(probe)
        try:
            for group in [gid + 1] + os.getgroups():
                if group == gid:
                    continue
                try:
                    os.chown(probe, -1, group)
                except OSError:
                    # not a group of the user, or not one that the user
                    # namespace has
                    continue
                return group
        finally:
            os.rmdir(probe)
        self.skipTest("the files cannot be given another group here")

    def set_acl(self, path, value, name="system.posix_acl_access"):
        try:
            os.setxattr(path, name, value)
        except OSError as e:
            if e.errno in (errno.ENOTSUP, errno.EINVAL, errno.EPERM):
                self.skipTest("no ACL with an entry for another user here: %s" % e)
            raise

    def test_existing_parent_of_another_group(self):
        "Verify that the same mode for another group is not taken for the same access"
        private = os.path.join(self.src, "Private")
        copy = os.path.join(self.dest, "Private")
        gid = self.other_group()
        # The group of the copy has what the original gives to its group
        # and to everyone else, or nothing.
        for original, existing, used in ((0o750, 0o750, False), (0o750, 0o710, False),
                                         (0o770, 0o750, False), (0o705, 0o755, False),
                                         (0o755, 0o750, True), (0o750, 0o700, True),
                                         (0o755, 0o755, True)):
            case = "%o %o" % (original, existing)
            os.chmod(private, original)
            os.mkdir(copy)
            os.chown(copy, -1, gid)
            os.chmod(copy, existing)
            if used:
                self.copy(self.file)
                with open(os.path.join(copy, "2026", "taxes.txt")) as f:
                    self.assertEqual(f.read(), "taxes\n", case)
            else:
                with self.assertRaises(ValueError, msg=case) as e:
                    self.copy(self.file)
                self.assertIn(copy + " is open to other users", str(e.exception))
                self.assertEqual(os.listdir(copy), [], case)
            shutil.rmtree(copy)

    def test_existing_parent_with_acl(self):
        "Verify that an ACL of the directory counts, not the mode that it shows"
        private = os.path.join(self.src, "Private")
        copy = os.path.join(self.dest, "Private")
        named = acl((USER_OBJ, 7, None), (USER, 5, NOBODY), (GROUP_OBJ, 0, None),
                    (MASK, 5, None), (OTHER, 0, None))
        masked = acl((USER_OBJ, 7, None), (USER, 5, NOBODY), (GROUP_OBJ, 5, None),
                     (MASK, 0, None), (OTHER, 0, None))
        inherited = acl((USER_OBJ, 7, None), (USER, 5, NOBODY), (GROUP_OBJ, 0, None),
                        (MASK, 5, None), (OTHER, 0, None))
        denied = acl((USER_OBJ, 7, None), (USER, 0, NOBODY), (GROUP_OBJ, 5, None),
                     (MASK, 5, None), (OTHER, 0, None))
        access, default = "system.posix_acl_access", "system.posix_acl_default"
        # the mode and the attributes of the original, those of the
        # directory that is there, and whether the file is copied
        for original, attrs, existing, values, used in (
                # the same ACL: the user who is denied has his entry in
                # both, whatever the group has
                (0o750, {access: denied}, 0o750, {access: denied}, True),
                (0o750, {access: denied}, 0o750, {}, False),
                # both show mode 0750: a user, not the group, is let in
                (0o750, {}, 0o750, {access: named}, False),
                (0o750, {access: named}, 0o750, {}, False),
                (0o750, {access: named}, 0o750, {access: named}, True),
                # an entry that the mask takes away lets nobody in
                (0o700, {}, 0o700, {access: masked}, True),
                # everyone has what the user is given
                (0o755, {}, 0o750, {access: named}, True),
                # the copy inherits the entries
                (0o700, {}, 0o700, {default: inherited}, False),
                (0o700, {default: inherited}, 0o700, {default: inherited}, True)):
            case = "%o %r %o %r" % (original, attrs, existing, values)
            os.mkdir(copy)
            for path, bits, acls in ((private, original, attrs), (copy, existing, values)):
                for name in (access, default):
                    try:
                        os.removexattr(path, name)
                    except OSError:
                        pass
                os.chmod(path, bits)
                for name, value in acls.items():
                    self.set_acl(path, value, name)
                self.assertEqual(mode(path), bits, case)
            if used:
                self.copy(self.file)
                with open(os.path.join(copy, "2026", "taxes.txt")) as f:
                    self.assertEqual(f.read(), "taxes\n", case)
            else:
                with self.assertRaises(ValueError, msg=case) as e:
                    self.copy(self.file)
                self.assertIn(copy + " is open to other users", str(e.exception))
                self.assertEqual(os.listdir(copy), [], case)
            shutil.rmtree(copy)

    def acls(self, path):
        "The ACLs that a file or directory has"
        found = {}
        for name in ("system.posix_acl_access", "system.posix_acl_default"):
            try:
                found[name] = os.getxattr(path, name)
            except OSError as e:
                if e.errno not in (errno.ENODATA, errno.ENOTSUP, errno.EACCES):
                    raise
        return found

    def open_directories(self, bits=0o755):
        "Have the directories of the file open to all, with those of the copy there"
        copy = os.path.join(self.dest, "Private", "2026")
        os.makedirs(copy)
        for path in (os.path.join(self.src, "Private"), os.path.dirname(self.file),
                     os.path.dirname(copy), copy):
            os.chmod(path, bits)
        os.chmod(self.file, 0o640)
        return copy

    def test_copy_in_directory_of_another_group(self):
        "Verify that the group of the directory does not get what the group of the original has"
        gid = self.other_group()
        copy = self.open_directories()
        for path in (os.path.dirname(copy), copy):
            os.chown(path, -1, gid)
            os.chmod(path, 0o2755)
        name = os.path.join(copy, "taxes.txt")

        # The copy is made with the group of the directory. It is given
        # the group of the original...
        self.copy(self.file)
        self.assertEqual(os.stat(name).st_gid, os.stat(self.file).st_gid)
        self.assertEqual(mode(name), 0o640)
        os.unlink(name)

        # ... or nothing for its group, where it cannot be.
        with mock.patch.object(os, "chown", side_effect=PermissionError(errno.EPERM, "chown")):
            self.copy(self.file)
        self.assertEqual(os.stat(name).st_gid, gid)
        self.assertEqual(mode(name), 0o600)
        with open(name) as f:
            self.assertEqual(f.read(), "taxes\n")
        os.unlink(name)

        # What everyone has, any group has.
        os.chmod(self.file, 0o644)
        with mock.patch.object(os, "chown", side_effect=PermissionError(errno.EPERM, "chown")):
            self.copy(self.file)
        self.assertEqual(mode(name), 0o644)

    def test_copy_in_directory_with_default_acl(self):
        "Verify that the copy has no ACL entries that the original has not"
        inherited = acl((USER_OBJ, 7, None), (USER, 5, NOBODY), (GROUP_OBJ, 5, None),
                        (MASK, 5, None), (OTHER, 0, None))
        copy = self.open_directories()
        # Both directories have the same default ACL, which the original
        # is older than.
        for path in (os.path.dirname(self.file), copy):
            self.set_acl(path, inherited, "system.posix_acl_default")
        name = os.path.join(copy, "taxes.txt")
        self.assertEqual(self.acls(self.file), {})

        self.copy(self.file)
        self.assertEqual(self.acls(name), {})
        self.assertEqual(mode(name), 0o640)

        # The same for a directory that is copied, and what is in it.
        shutil.rmtree(copy)
        self.set_acl(os.path.join(self.src, "Private"), inherited, "system.posix_acl_default")
        self.set_acl(os.path.dirname(copy), inherited, "system.posix_acl_default")
        self.copy(os.path.dirname(self.file))
        self.assertEqual(self.acls(name), {})
        self.assertEqual(mode(name), 0o640)
        self.assertEqual(self.acls(copy), {"system.posix_acl_default": inherited})
        self.assertEqual(mode(copy), 0o755)

    def test_copy_of_file_with_acl(self):
        "Verify that the copy has the mode of the original only with its ACL"
        # the mode shows what the user has as that of the group, which
        # has nothing
        named = acl((USER_OBJ, 6, None), (USER, 4, NOBODY), (GROUP_OBJ, 0, None),
                    (MASK, 4, None), (OTHER, 0, None))
        copy = self.open_directories()
        self.set_acl(self.file, named)
        self.assertEqual(mode(self.file), 0o640)
        name = os.path.join(copy, "taxes.txt")

        self.copy(self.file)
        self.assertEqual(self.acls(name), {"system.posix_acl_access": named})
        self.assertEqual(mode(name), 0o640)
        os.unlink(name)

        setxattr = os.setxattr

        def no_acl(path, attribute, value, *args, **kwargs):
            if attribute.startswith("system.posix_acl"):
                raise OSError(errno.ENOTSUP, os.strerror(errno.ENOTSUP))
            return setxattr(path, attribute, value, *args, **kwargs)

        with mock.patch.object(os, "setxattr", no_acl):
            self.copy(self.file)
        self.assertEqual(self.acls(name), {})
        self.assertEqual(mode(name), 0o600)

    def test_made_directory_has_no_default_acl(self):
        "Verify that a directory made for the path does not pass on a default ACL"
        inherited = acl((USER_OBJ, 7, None), (USER, 5, NOBODY), (GROUP_OBJ, 5, None),
                        (MASK, 5, None), (OTHER, 0, None))
        self.set_acl(self.dest, inherited, "system.posix_acl_default")
        self.copy(self.file)
        for path in (os.path.join(self.dest, "Private"),
                     os.path.join(self.dest, "Private", "2026"),
                     os.path.join(self.dest, "Private", "2026", "taxes.txt")):
            self.assertEqual(self.acls(path), {}, path)
        self.assertEqual(mode(os.path.join(self.dest, "Private")), 0o700)

    def access(self, **values):
        "What sandbox reads of a directory, for one that cannot be made here"
        fd = os.open(self.dest, os.O_RDONLY)
        try:
            access = self.sandbox.Access(fd)
        finally:
            os.close(fd)
        for name, value in values.items():
            setattr(access, name, value)
        return access

    def test_owner(self):
        "Verify that a directory of another user is not used"
        mine = self.access()
        self.assertFalse(mine.wider_than(self.access()))
        self.assertTrue(self.access(uid=mine.uid + 1).wider_than(mine))
        # ... unless the original is that user's as well
        theirs = self.access(uid=mine.uid + 1)
        self.assertFalse(self.access(uid=mine.uid + 1).wider_than(theirs))
        self.assertFalse(mine.wider_than(theirs))

    def test_nfs4_acl(self):
        "Verify that an NFSv4 ACL which names somebody has to be that of the original"
        plain = nfs4_acl((0, b"OWNER@"), (0, b"GROUP@"), (0, b"EVERYONE@"),
                         (1, b"alice@example.org"))
        named = nfs4_acl((0, b"OWNER@"), (0, b"alice@example.org"))
        self.assertFalse(self.sandbox.nfs4_acl_names(plain))
        self.assertTrue(self.sandbox.nfs4_acl_names(named))
        self.assertTrue(self.sandbox.nfs4_acl_names(named[:-3]))
        self.assertTrue(self.sandbox.nfs4_acl_names(b""))

        mine = self.access(nfs4=plain)
        self.assertFalse(self.access(nfs4=plain).wider_than(mine))
        self.assertFalse(self.access(nfs4=plain).wider_than(self.access()))
        self.assertTrue(self.access(nfs4=named).wider_than(mine))
        self.assertFalse(self.access(nfs4=named).wider_than(self.access(nfs4=named)))
        self.assertTrue(self.access(nfs4=named, gid=mine.gid + 1,
                                    groups={mine.gid + 1: 0})
                        .wider_than(self.access(nfs4=named)))


if __name__ == "__main__":
    unittest.main()
