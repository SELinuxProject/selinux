"""Check that an empty name does not select the current directory.

sandbox copies the files that are named with -i, in the list given with -I
and as arguments of the command into the sandbox. Resolving an empty name
ends at the current directory, which the user has not named: neither an
empty line nor a last line without a newline in the list, nor an empty
argument or an empty command may copy it.

The tests stop after the options are parsed and the names are resolved, or
copy the files into a directory of their own, so they need neither root nor
SELinux.
"""
import importlib.machinery
import importlib.util
import io
import os
import shutil
import sys
import tempfile
import types
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
COMMAND = os.path.realpath(sys.executable)


def load_sandbox():
    try:
        import sepolicy  # noqa: F401
    except ImportError:
        # it needs setools, which may be missing
        sys.modules["sepolicy"] = types.ModuleType("sepolicy")
    path = os.path.join(HERE, "..", "sandbox")
    loader = importlib.machinery.SourceFileLoader("sandbox_script", path)
    spec = importlib.util.spec_from_loader("sandbox_script", loader)
    module = importlib.util.module_from_spec(spec)
    sys.dont_write_bytecode = True
    loader.exec_module(module)
    # The options are parsed without a policy: sandbox only asks it for the
    # sandbox types. -M wants seunshare to be there.
    module.sepolicy = types.SimpleNamespace(
        TYPE=None, ATTRIBUTE=None,
        info=lambda setype, name: iter([{"types": ["sandbox_t"]}]))
    module.SEUNSHARE = COMMAND
    return module


class EmptyNameTests(unittest.TestCase):
    def setUp(self):
        self.sandbox = load_sandbox()
        # sandbox copies what is below the home directory, /tmp or /var/tmp
        self.cwd = os.path.realpath(tempfile.mkdtemp(dir="/tmp"))
        self.addCleanup(shutil.rmtree, self.cwd)
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(self.cwd)
        self.file = os.path.join(self.cwd, "f")
        with open(self.file, "w") as f:
            f.write("text\n")
        with open(os.path.join(self.cwd, "private"), "w") as f:
            f.write("private text\n")

    def parse(self, *args, copy=False):
        """Return the files that sandbox would look at for copying, the
        command with its arguments, and what was written to stderr. With
        copy, the first are the names of the files that it has copied."""
        s = self.sandbox.Sandbox()
        err = io.StringIO()
        with mock.patch.object(sys, "argv", ["sandbox"] + list(args)), \
             mock.patch.object(sys, "stderr", err):
            s._Sandbox__parse_options()
        files = [rp for name, rp in s._Sandbox__copies if rp is not None]
        if copy:
            dest = tempfile.mkdtemp()
            self.addCleanup(shutil.rmtree, dest)
            s._Sandbox__homedir = os.path.join(dest, "home")
            s._Sandbox__tmpdir = os.path.join(dest, "tmp")
            os.mkdir(s._Sandbox__homedir)
            os.mkdir(s._Sandbox__tmpdir)
            s._Sandbox__copyfiles()
            files = sorted(name for found in os.walk(dest) for name in found[2])
        return files, s._Sandbox__paths, err.getvalue()

    def listed(self, content):
        with open("list", "w", newline="") as f:
            f.write(content)
        files, paths, err = self.parse("-M", "-I", "list", COMMAND)
        self.assertEqual(err, "", repr(content))
        return files

    def test_list(self):
        "a list names its files, and . is the current directory"
        self.assertEqual(self.listed("f\n.\n"),
                         [self.file, self.cwd, COMMAND])

    def test_list_empty_line(self):
        "an empty line in a list names nothing"
        for content in ("f\n\n", "\nf\n", "\n\nf\n\n\n", "f\r\n\r\n", "\n", ""):
            files = [self.file] if "f" in content else []
            self.assertEqual(self.listed(content), files + [COMMAND],
                             repr(content))

    def test_list_unterminated_last_line(self):
        "a last line without a newline is read whole"
        for content in ("f", "./f", self.file, "private\nf"):
            files = self.listed(content)
            self.assertEqual(files[-2:], [self.file, COMMAND], repr(content))
            self.assertNotIn(self.cwd, files, repr(content))

    def test_include_empty_name(self):
        "-i with an empty name is refused"
        for mount in ([], ["-M"]):
            self.assertRaises(IOError, self.parse, *(mount + ["-i", "", COMMAND]))

    def test_include_current_directory(self):
        "-i . still names the current directory"
        files, paths, err = self.parse("-M", "-i", ".", COMMAND)
        self.assertEqual(files, [self.cwd, COMMAND])

    def test_empty_argument(self):
        "an empty argument is passed on and names nothing"
        for mount in ([], ["-M"]):
            files, paths, err = self.parse(*(mount + [COMMAND, "", "f"]))
            self.assertEqual(paths, [COMMAND, "", self.file], mount)
            self.assertNotIn(self.cwd, files, mount)

    def test_current_directory_argument(self):
        "the argument . still names the current directory"
        files, paths, err = self.parse("-M", COMMAND, ".")
        self.assertEqual(paths, [COMMAND, self.cwd])
        self.assertEqual(files, [COMMAND, self.cwd])

    def test_copied_files(self):
        "only the named file is copied, not the others beside it"
        with open("list", "w") as f:
            f.write("./f")
        for args in (["-I", "list", COMMAND], [COMMAND, "", "f"], [COMMAND, "f"]):
            files, paths, err = self.parse("-M", *args, copy=True)
            self.assertEqual(files, ["f"], args)
        files, paths, err = self.parse("-M", COMMAND, ".", copy=True)
        self.assertEqual(files, ["f", "list", "private"])

    def test_empty_command(self):
        "an empty command is none, not the first directory of PATH"
        for mount in ([], ["-M"]):
            with mock.patch.dict(os.environ, PATH=self.cwd):
                with self.assertRaises(SystemExit) as e:
                    self.parse(*(mount + [""]))
            self.assertNotEqual(e.exception.code, 0, mount)


if __name__ == "__main__":
    unittest.main()
