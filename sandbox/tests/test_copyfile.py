"""Check the modes of what copyfile() creates in a sandbox directory.

A file that is copied into a directory kept with -H or -T gets the
directories of its path there as well. The directory of the original may be
what keeps other users away from the file, so those of the copy must not be
open to them either.
"""
import importlib.machinery
import importlib.util
import os
import shutil
import stat
import sys
import tempfile
import types
import unittest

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
        # as sandbox does: copy the file of the resolved name
        self.sandbox.copyfile(os.path.realpath(name),
                              os.path.realpath(self.src), self.dest)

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


if __name__ == "__main__":
    unittest.main()
