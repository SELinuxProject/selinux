"""Check what saving a changed file does to the file of the user.

With -M or -X, a file named on the command line is copied into the sandbox,
and sandbox offers to save the changes when the program has ended.
"""
import importlib.machinery
import importlib.util
import os
import shutil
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


class SavefileTests(unittest.TestCase):
    def setUp(self):
        self.sandbox = load_sandbox()
        self.dir = tempfile.mkdtemp()
        self.orig = os.path.join(self.dir, "report.txt")
        self.copy = os.path.join(self.dir, "copy")
        self.umask = os.umask(0o022)
        self.questions = []

    def tearDown(self):
        os.umask(self.umask)
        shutil.rmtree(self.dir)

    def save(self, orig_mode, copy_mode, answer="y"):
        """Save a changed copy with the permissions copy_mode to a file with
        orig_mode, or to no file if that is None, with the answer of the
        user to the question, or with the end of the input if that is None."""
        if os.path.lexists(self.orig):
            os.unlink(self.orig)
        if orig_mode is not None:
            with open(self.orig, "w") as f:
                f.write("report\n")
            os.chmod(self.orig, orig_mode)
        with open(self.copy, "w") as f:
            f.write("report\nedited\n")
        os.utime(self.copy, ns=(10**18, 10**18))
        # as sandbox does: the copy is open before it is saved
        fd = os.open(self.copy, os.O_RDONLY)
        try:
            os.chmod(self.copy, copy_mode)

            def ask(question):
                self.questions.append(question)
                if answer is None:
                    raise EOFError
                return answer
            self.sandbox.input = ask
            self.sandbox.savefile(fd, self.orig, False)
        finally:
            os.close(fd)
            os.chmod(self.copy, 0o600)

    def content(self):
        with open(self.orig) as f:
            return f.read()

    def test_no_answer(self):
        "Verify that the end of the input is reported as a failure to save"
        with self.assertRaises(OSError):
            self.save(0o600, 0o644, answer=None)
        self.assertEqual(self.content(), "report\n")
        self.assertEqual(len(self.questions), 1)


if __name__ == "__main__":
    unittest.main()
