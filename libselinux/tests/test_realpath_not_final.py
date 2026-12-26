"""Build the Python binding from the tree and call realpath_not_final()."""
import errno
import importlib
import os
from pathlib import Path
import shlex
import subprocess
import sys
import sysconfig
import tempfile
import unittest


class RealpathNotFinalTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        component = Path(__file__).resolve().parents[1]
        library = component / "src" / "libselinux.so.1"
        build = tempfile.TemporaryDirectory()
        cls.addClassCleanup(build.cleanup)
        wrapper = os.path.join(build.name, "wrapper.c")
        subprocess.run(shlex.split(os.environ.get("SWIG", "swig")) + [
            "-python", "-w302,451", "-outdir", build.name, "-o", wrapper,
            str(component / "src" / "selinuxswig_python.i")], check=True)
        subprocess.run(shlex.split(os.environ.get("CC", "cc")) + [
            "-shared", "-fPIC", "-Wno-deprecated-declarations",
            "-I" + sysconfig.get_path("include"),
            "-I" + str(component / "include"), wrapper, str(library),
            "-Wl,-rpath," + str(library.parent), "-o",
            os.path.join(build.name, "_selinux" +
                         sysconfig.get_config_var("EXT_SUFFIX"))], check=True)
        sys.path.insert(0, build.name)
        cls.selinux = importlib.import_module("selinux")

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = os.path.realpath(directory.name)
        self.path_max = os.pathconf(self.root, "PC_PATH_MAX")

    def test_returns_path(self):
        os.mkdir(os.path.join(self.root, "dir"))
        os.symlink("dir", os.path.join(self.root, "dirlink"))
        os.symlink("target", os.path.join(self.root, "dir", "final"))
        self.assertEqual(
            self.selinux.realpath_not_final(self.root + "/dirlink/final"),
            [0, self.root + "/dir/final"])

    def test_caller_string_is_not_the_buffer(self):
        buf = " " * self.path_max
        with self.assertRaises(TypeError):
            self.selinux.realpath_not_final(self.root + "/final", buf)
        self.assertTrue(buf.isspace())

    def test_path_max_boundary(self):
        longest = (self.root + "/").ljust(self.path_max - 1, "a")
        self.assertEqual(self.selinux.realpath_not_final(longest),
                         [0, longest])
        with self.assertRaises(OSError) as error:
            self.selinux.realpath_not_final(longest + "a")
        self.assertEqual(error.exception.errno, errno.ENAMETOOLONG)

    def test_missing_directory(self):
        with self.assertRaises(FileNotFoundError):
            self.selinux.realpath_not_final(self.root + "/missing/final")


if __name__ == "__main__":
    unittest.main()
