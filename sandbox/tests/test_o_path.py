"""Check that sandbox works with a Python that has no os.O_PATH.

PyPy has none. sandbox opens the files that it saves through O_PATH
descriptors of their directories, resolves the name of a file that is to be
copied into the sandbox the same way, and takes the value of the flag from
the selinux module where os does not have it.
"""
import importlib.machinery
import importlib.util
import os
import shutil
import sys
import tempfile
import types
import unittest

import selinux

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


class OPathTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.file = os.path.join(self.dir, "file")
        with open(self.file, "w") as f:
            f.write("text\n")

    def tearDown(self):
        shutil.rmtree(self.dir)

    def read(self, sandbox):
        with open(sandbox.open_nofollow(self.file, os.O_RDONLY)) as f:
            return f.read()

    def resolve(self, sandbox):
        path, fd = sandbox.open_resolved(self.file, {})
        try:
            with open("/proc/self/fd/%d" % fd) as f:
                return path, f.read()
        finally:
            os.close(fd)

    def test_with_o_path(self):
        "Verify that a file is opened through its directories"
        sandbox = load_sandbox()
        self.assertEqual(self.read(sandbox), "text\n")
        self.assertEqual(self.resolve(sandbox),
                         (os.path.realpath(self.file), "text\n"))

    def test_without_o_path(self):
        "Verify that the same works when os has no O_PATH"
        if not hasattr(selinux, "_O_PATH"):
            self.skipTest("the selinux module here does not have the flag")
        if hasattr(os, "O_PATH"):
            self.assertEqual(selinux._O_PATH, os.O_PATH)
            self.addCleanup(setattr, os, "O_PATH", os.O_PATH)
            del os.O_PATH
        sandbox = load_sandbox()
        self.assertEqual(self.read(sandbox), "text\n")
        self.assertEqual(self.resolve(sandbox),
                         (os.path.realpath(self.file), "text\n"))


if __name__ == "__main__":
    unittest.main()
