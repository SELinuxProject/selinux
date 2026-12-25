import ast
import os
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest import mock


if os.environ.get("SELINUX_TEST_BINDING"):
    import selinux
    install = selinux.install
else:
    # Exercise the exact helper without requiring a built Python extension.
    source = (Path(__file__).resolve().parents[1] / "src" /
              "selinuxswig_python.i").read_text()
    code = source.split("%pythoncode %{", 1)[1].split("%}", 1)[0]
    function = next(node for node in ast.parse(code).body
                    if isinstance(node, ast.FunctionDef) and
                    node.name == "install")
    namespace = {"os": os, "shutil": shutil}
    exec(compile(ast.Module(body=[function], type_ignores=[]),
                 "selinuxswig_python.i", "exec"), namespace)
    install = namespace["install"]


class InstallTests(unittest.TestCase):
    """ Which object install() asks restorecon() to relabel """
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(scratch.name)
        for name in ("conf.d", "run", "tree"):
            os.mkdir(name)
        for name in ("new.conf", "conf.d/site.key", "run/app.conf",
                     "tree/leaf"):
            open(name, "w").close()
        os.symlink("conf.d", "conf.link")
        os.symlink("../run/app.conf", "conf.d/app.conf")
        os.symlink(os.path.abspath("tree"), "tree.link")

        self.restorecon = mock.Mock()
        patcher = mock.patch.dict(install.__globals__,
                                  restorecon=self.restorecon)
        patcher.start()
        self.addCleanup(patcher.stop)

    def check(self, src, dest, labeled):
        install(src, dest)
        self.assertFalse(os.path.lexists(src) and
                         not os.path.samefile(src, labeled))
        self.restorecon.assert_called_once_with(mock.ANY, recursive=True)
        path = self.restorecon.call_args[0][0]
        # A link in the last component is not followed by restorecon()
        self.assertTrue(os.path.samestat(os.lstat(path), os.lstat(labeled)),
                        path)

    def test_file_to_new_name(self):
        self.check("new.conf", "conf.d/other.conf", "conf.d/other.conf")

    def test_file_over_file(self):
        self.check("new.conf", "conf.d/site.key", "conf.d/site.key")

    def test_file_over_link(self):
        self.check("new.conf", "conf.d/app.conf", "conf.d/app.conf")

    def test_file_into_directory(self):
        self.check("new.conf", "conf.d", "conf.d/new.conf")

    def test_file_into_directory_by_absolute_name(self):
        self.check("new.conf", os.path.abspath("conf.d") + "/",
                   "conf.d/new.conf")

    def test_file_into_linked_directory(self):
        self.check("new.conf", "conf.link", "conf.d/new.conf")

    def test_link_into_directory(self):
        self.check("tree.link", "conf.d", "conf.d/tree.link")

    def test_directory_to_new_name(self):
        self.check("tree", "conf.d/other", "conf.d/other")

    def test_directory_into_directory(self):
        self.check("tree", "conf.d", "conf.d/tree")

    def test_directory_onto_itself(self):
        self.check("tree", "tree", "tree")

    def test_pathlike(self):
        self.check(Path("new.conf"), Path("conf.d"), "conf.d/new.conf")

    def test_failed_move_relabels_nothing(self):
        with self.assertRaises(shutil.Error):
            install("conf.d/site.key", "tree/../conf.d")
        with self.assertRaises(OSError):
            install("missing", "conf.d")
        self.restorecon.assert_not_called()


if __name__ == "__main__":
    unittest.main()
