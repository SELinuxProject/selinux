import ast
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock


if os.environ.get("SELINUX_TEST_BINDING"):
    import selinux
    chcon = selinux.chcon
else:
    # Exercise the exact helper without requiring a built Python extension.
    source = (Path(__file__).resolve().parents[1] / "src" /
              "selinuxswig_python.i").read_text()
    code = source.split("%pythoncode %{", 1)[1].split("%}", 1)[0]
    function = next(node for node in ast.parse(code).body
                    if isinstance(node, ast.FunctionDef) and
                    node.name == "chcon")
    # The binding has the value from fcntl.h. Where os lacks it, as with PyPy,
    # take the one that most architectures have.
    namespace = {"os": os, "_O_PATH": getattr(os, "O_PATH", 0o10000000)}
    exec(compile(ast.Module(body=[function], type_ignores=[]),
                 "selinuxswig_python.i", "exec"), namespace)
    chcon = namespace["chcon"]

CONTEXT = "system_u:object_r:test_t:s0"


class ChconRecursiveTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.base = os.path.realpath(directory.name)
        self.tree = os.path.join(self.base, "tree")
        self.outside = os.path.join(self.base, "outside")
        for name in ["tree/a/sub", "tree/b", "outside/dir"]:
            os.makedirs(os.path.join(self.base, name))
        for name in ["tree/file", "tree/a/file", "tree/a/sub/file",
                     "tree/b/file", "outside/file", "outside/dir/file"]:
            Path(self.base, name).touch()

        # Stand in for lsetfilecon(): record the file each call would label.
        # Like lsetfilecon(), resolve every component except the last one.
        self.labelled = []
        self.inodes = []
        self.requested = []
        self.on_label = None
        patcher = mock.patch.dict(chcon.__globals__,
                                  {"lsetfilecon": self.lsetfilecon,
                                   "fsetfilecon": self.fsetfilecon})
        patcher.start()
        self.addCleanup(patcher.stop)

    def lsetfilecon(self, path, context):
        self.assertEqual(context, CONTEXT)
        parent, name = os.path.split(path)
        target = os.path.join(os.path.realpath(parent), name)
        self.inodes.append(os.lstat(target).st_ino)
        self.requested.append(path)
        self.record(target)

    def fsetfilecon(self, fd, context):
        self.assertEqual(context, CONTEXT)
        target = os.readlink("/proc/self/fd/%d" % fd)
        self.inodes.append(os.fstat(fd).st_ino)
        self.requested.append(target)
        self.record(target)

    def record(self, target):
        self.labelled.append(os.fsdecode(target))
        if self.on_label:
            self.on_label(target)

    def assert_inside(self, *trees):
        escaped = [path for path in self.labelled
                   if not any((path + os.sep).startswith(tree + os.sep)
                              for tree in trees)]
        self.assertEqual(escaped, [])

    def paths(self, *names):
        return sorted(os.path.join(self.base, name) for name in names)

    def test_not_recursive(self):
        chcon(self.tree, CONTEXT)
        self.assertEqual(self.labelled, [self.tree])

    def test_recursive(self):
        os.symlink(self.outside, os.path.join(self.tree, "dirlink"))
        os.symlink("missing", os.path.join(self.tree, "a", "dangling"))
        chcon(self.tree, CONTEXT, recursive=True)
        self.assertEqual(self.labelled[0], self.tree)
        self.assertEqual(sorted(self.labelled),
                         self.paths("tree", "tree/a", "tree/a/dangling",
                                    "tree/a/file", "tree/a/sub",
                                    "tree/a/sub/file", "tree/b",
                                    "tree/b/file", "tree/dirlink",
                                    "tree/file"))

    def test_recursive_without_proc(self):
        isdir = os.path.isdir

        def isdir_without_proc(path):
            return not path.startswith("/proc/") and isdir(path)

        with mock.patch("os.path.isdir", isdir_without_proc):
            chcon(self.tree, CONTEXT, recursive=True)
            self.assertEqual(sorted(self.requested),
                             self.paths("tree", "tree/a", "tree/a/file",
                                        "tree/a/sub", "tree/a/sub/file",
                                        "tree/b", "tree/b/file", "tree/file"))

            # The link and a file can only be labeled by name then.
            link = os.path.join(self.base, "link")
            os.symlink("tree", link)
            for path in [link, os.path.join(self.tree, "file")]:
                self.requested.clear()
                chcon(path, CONTEXT, recursive=True)
                self.assertEqual(self.requested[0], path)

    def test_o_path(self):
        if not hasattr(os, "O_PATH"):
            self.skipTest("os.O_PATH is not defined")
        self.assertEqual(chcon.__globals__["_O_PATH"], os.O_PATH)

    def test_recursive_without_o_path(self):
        # As with PyPy, which does not define it.
        if hasattr(os, "O_PATH"):
            self.addCleanup(setattr, os, "O_PATH", os.O_PATH)
            del os.O_PATH
        link = os.path.join(self.base, "link")
        os.symlink("tree", link)
        chcon(link, CONTEXT, recursive=True)
        self.assertEqual(self.labelled[0], link)
        self.assertEqual(len(self.labelled), 8)

    def test_recursive_symlink_argument(self):
        link = os.path.join(self.base, "link")
        os.symlink("tree", link)
        chcon(link, CONTEXT, recursive=True)
        self.assertEqual(self.labelled[0], link)
        self.assertEqual(sorted(self.labelled),
                         self.paths("link", "tree/a", "tree/a/file",
                                    "tree/a/sub", "tree/a/sub/file",
                                    "tree/b", "tree/b/file", "tree/file"))

    def test_recursive_not_a_directory(self):
        for name in ["file", "dangling"]:
            with self.subTest(name=name):
                path = os.path.join(self.tree, name)
                if name == "dangling":
                    os.symlink("missing", path)
                self.labelled.clear()
                chcon(path, CONTEXT, recursive=True)
                self.assertEqual(self.labelled, [path])

    def test_recursive_directory_replaced_by_symlink(self):
        subdirs = self.paths("tree/a", "tree/b")
        replaced = []

        def replace_unvisited_directory(target):
            # The walk has entered the first subdirectory and has already
            # seen that the other one is a directory: swap that one now.
            parent = os.path.dirname(target)
            if replaced or parent not in subdirs:
                return
            victim = subdirs[1 - subdirs.index(parent)]
            os.rename(victim, os.path.join(self.base, "moved"))
            os.symlink(self.outside, victim)
            replaced.append(victim)

        self.on_label = replace_unvisited_directory
        chcon(self.tree, CONTEXT, recursive=True)
        self.assertEqual(len(replaced), 1)
        self.assert_inside(self.tree)

    def replace_once(self, victim, moved):
        """ Replace victim by a link to outside after the first label """
        def replace(target):
            self.on_label = None
            os.rename(victim, moved)
            os.symlink(self.outside, victim)
        self.on_label = replace

    def test_recursive_root_replaced_by_symlink(self):
        moved = os.path.join(self.base, "moved")
        self.replace_once(self.tree, moved)
        chcon(self.tree, CONTEXT, recursive=True)
        self.assertEqual(self.labelled[0], self.tree)
        self.assert_inside(self.tree, moved)
        self.assertIn(os.path.join(moved, "a/sub/file"), self.labelled)

    def chcon_and_replace(self, path, after, replace):
        """ Call chcon() and replace() once, after so many calls of open(): the
        parent of path, path itself and the directory to walk """
        real_open = os.open
        calls = []

        def open_and_replace(*args, **kwargs):
            fd = real_open(*args, **kwargs)
            calls.append(args[0])
            if len(calls) == after:
                replace()
            return fd

        with mock.patch("os.open", open_and_replace):
            try:
                chcon(path, CONTEXT, recursive=True)
            finally:
                self.assertGreaterEqual(len(calls), after)

    def test_recursive_root_replaced(self):
        moved = os.path.join(self.base, "moved")
        os.mkdir(os.path.join(self.outside, "a"))

        def replace():
            os.rename(self.tree, moved)
            os.symlink(self.outside, self.tree)

        names = [self.tree + end for end in ["", "/", "//", "/.", "/./",
                                             "/a/.."]]
        for name in names + [os.fsencode(name) for name in names]:
            for after in [2, 3]:
                with self.subTest(name=name, after=after):
                    self.labelled.clear()
                    if after == 2 and not name[len(self.tree):]:
                        with self.assertRaises(OSError):
                            self.chcon_and_replace(name, after, replace)
                        self.assertEqual(self.labelled, [])
                    else:
                        # The directory has been opened already.
                        self.chcon_and_replace(name, after, replace)
                        self.assertEqual(self.labelled[0], moved)
                        self.assert_inside(moved)
                        self.assertEqual(len(self.labelled), 8)
                os.unlink(self.tree)
                os.rename(moved, self.tree)

    def linked_tree(self):
        """ A link to tree, and a file of the same name in outside """
        parent = os.path.join(self.base, "parent")
        os.mkdir(parent)
        link = os.path.join(parent, "link")
        os.symlink("../tree", link)
        Path(self.outside, "link").touch()
        return parent, link

    def check_link_replaced(self, replace, restore, fails):
        """ Replace a link given as path after it has been looked at, and after
        the directory has been opened """
        _, link = self.linked_tree()
        inode = os.lstat(link).st_ino
        for name in [link, os.fsencode(link)]:
            for after in [2, 3]:
                with self.subTest(name=name, after=after):
                    self.labelled.clear()
                    self.inodes.clear()
                    if after == 2 and fails:
                        with self.assertRaises(OSError):
                            self.chcon_and_replace(name, after, replace)
                        self.assertEqual(self.labelled, [])
                    else:
                        self.chcon_and_replace(name, after, replace)
                        self.assertEqual(self.inodes[0], inode)
                        self.assertEqual(sorted(self.labelled[1:]),
                                         self.paths("tree/a", "tree/a/file",
                                                    "tree/a/sub",
                                                    "tree/a/sub/file",
                                                    "tree/b", "tree/b/file",
                                                    "tree/file"))
                restore()

    def test_recursive_symlink_argument_replaced(self):
        link = os.path.join(self.base, "parent", "link")
        moved = os.path.join(self.base, "moved")

        def replace():
            os.rename(link, moved)
            os.symlink("../outside", link)

        self.check_link_replaced(replace, lambda: os.rename(moved, link), True)

    def test_recursive_symlink_argument_replaced_by_file(self):
        link = os.path.join(self.base, "parent", "link")
        moved = os.path.join(self.base, "moved")

        def replace():
            os.rename(link, moved)
            os.link(os.path.join(self.outside, "link"), link)

        self.check_link_replaced(replace, lambda: os.rename(moved, link), True)

    def test_recursive_symlink_parent_replaced(self):
        parent = os.path.join(self.base, "parent")
        moved = os.path.join(self.base, "moved")

        def replace():
            os.rename(parent, moved)
            os.symlink("outside", parent)

        def restore():
            os.unlink(parent)
            os.rename(moved, parent)

        self.check_link_replaced(replace, restore, False)

    def test_recursive_file_replaced(self):
        path = os.path.join(self.tree, "file")
        moved = os.path.join(self.base, "moved")

        def replace():
            os.rename(path, moved)
            os.link(os.path.join(self.outside, "file"), path)

        self.chcon_and_replace(path, 2, replace)
        self.assertEqual(self.labelled, [moved])

    def test_recursive_missing(self):
        for name in ["", b"", os.path.join(self.base, "missing"),
                     os.path.join(self.tree, "file", "")]:
            with self.subTest(name=name):
                with self.assertRaises(OSError):
                    chcon(name, CONTEXT, recursive=True)
                self.assertEqual(self.labelled, [])

    def test_recursive_spellings(self):
        expected = self.paths("tree", "tree/a", "tree/a/file", "tree/a/sub",
                              "tree/a/sub/file", "tree/b", "tree/b/file",
                              "tree/file")
        # ".." is the parent of the directory that a link leads to.
        os.symlink("../tree/a", os.path.join(self.outside, "link"))
        link = os.path.join(self.base, "link")
        os.symlink("tree", link)
        for name in [self.tree + "/", self.tree + "/.", self.tree + "/a/..",
                     link + "/", self.outside + "/link/.."]:
            with self.subTest(name=name):
                self.labelled.clear()
                chcon(name, CONTEXT, recursive=True)
                self.assertEqual(self.labelled[0], self.tree)
                self.assertEqual(sorted(self.labelled), expected)

    def test_recursive_symlink_target_replaced(self):
        link = os.path.join(self.base, "link")
        os.symlink("tree", link)
        moved = os.path.join(self.base, "moved")
        self.replace_once(self.tree, moved)
        chcon(link, CONTEXT, recursive=True)
        self.assertEqual(self.labelled[0], link)
        self.assert_inside(link, moved)
        self.assertIn(os.path.join(moved, "a/sub/file"), self.labelled)

    def test_recursive_symlink_replaced(self):
        link = os.path.join(self.base, "link")
        os.symlink("tree", link)
        self.replace_once(link, os.path.join(self.base, "moved"))
        chcon(link, CONTEXT, recursive=True)
        self.assert_inside(link, self.tree)
        self.assertIn(os.path.join(self.tree, "a/sub/file"), self.labelled)

    def test_recursive_bytes(self):
        isdir = os.path.isdir
        for proc in [True, False]:
            with self.subTest(proc=proc):
                self.labelled.clear()
                with mock.patch("os.path.isdir", lambda path:
                                (proc or path != "/proc/self/fd") and
                                isdir(path)):
                    chcon(os.fsencode(self.tree), CONTEXT, recursive=True)
                self.assertEqual(sorted(map(os.fsdecode, self.labelled)),
                                 self.paths("tree", "tree/a", "tree/a/file",
                                            "tree/a/sub", "tree/a/sub/file",
                                            "tree/b", "tree/b/file",
                                            "tree/file"))

    def test_recursive_descriptors(self):
        before = len(os.listdir("/proc/self/fd"))
        chcon(self.tree, CONTEXT, recursive=True)
        self.assertEqual(len(os.listdir("/proc/self/fd")), before)


if __name__ == "__main__":
    unittest.main()
