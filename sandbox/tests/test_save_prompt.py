"""Check that the answer to the save question comes from the user.

The sandboxed program has the terminal of the user. Here a child process
stands for the program and then for sandbox: it changes the settings of a
pseudoterminal, has an answer left in its input, as the reply of a terminal
emulator to a query would be, and calls savefile(). The test types the
answer of the user.
"""
import importlib.machinery
import importlib.util
import os
import pty
import select
import shutil
import sys
import tempfile
import termios
import types
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
QUESTION = b"(y/N): "
# With "$" to kill the line and ";" for end of file, this is a line "y"
# without a newline, followed by the end of the input.
REPLY = b"\x1b[?1$y;;"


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


def program():
    """What a sandboxed program can do to the terminal: have the line kill
    and end of file characters end a line of its choice without a newline"""
    settings = termios.tcgetattr(0)
    settings[6][termios.VKILL] = b"$"
    settings[6][termios.VEOF] = b";"
    termios.tcsetattr(0, termios.TCSANOW, settings)


class SavePromptTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.orig = os.path.join(self.dir, "orig")
        self.copy = os.path.join(self.dir, "copy")
        with open(self.orig, "w") as f:
            f.write("original\n")
        with open(self.copy, "w") as f:
            f.write("changed\n")

    def tearDown(self):
        shutil.rmtree(self.dir)

    def ask(self, prepared, typed, hostile=True):
        """Return the original after the save question was asked on a terminal
        whose input held "prepared" and where the user then typed "typed"."""
        go_r, go_w = os.pipe()
        pid, master = pty.fork()
        if pid == 0:
            status = 1
            try:
                os.close(go_w)
                sandbox = load_sandbox()
                settings = sandbox.terminal_settings()
                if hostile:
                    program()
                # tell the test that the settings are in place, and wait
                # until the terminal has the prepared input
                os.write(1, b"ready\n")
                os.read(go_r, 1)
                fd = os.open(self.copy, os.O_RDONLY)
                sandbox.savefile(fd, self.orig, False, settings)
                status = 0
            except BaseException as e:
                sys.stderr.write("%r\n" % e)
            finally:
                os._exit(status)
        os.close(go_r)
        try:
            self.read_until(master, b"ready")
            os.write(master, prepared)
            os.close(go_w)
            self.read_until(master, QUESTION)
            os.write(master, typed)
            while True:
                try:
                    if not os.read(master, 4096):
                        break
                except OSError:
                    break
        finally:
            os.close(master)
            os.waitpid(pid, 0)
            try:
                os.close(go_w)
            except OSError:
                pass
        with open(self.orig) as f:
            return f.read()

    def read_until(self, master, text):
        seen = b""
        while text not in seen:
            ready = select.select([master], [], [], 10)[0]
            self.assertTrue(ready, "no %r in %r" % (text, seen))
            seen += os.read(master, 4096)

    def test_user_declines(self):
        self.assertEqual(self.ask(b"", b"n\n", hostile=False), "original\n")

    def test_user_accepts(self):
        self.assertEqual(self.ask(b"", b"y\n", hostile=False), "changed\n")

    def test_prepared_answer(self):
        """input that the settings of the program cut down to "y" and end"""
        self.assertEqual(self.ask(REPLY, b"n\n"), "original\n")

    def test_prepared_line(self):
        """a "y" that the user typed for the program, which did not read it"""
        self.assertEqual(self.ask(b"y\n", b"n\n", hostile=False), "original\n")

    def test_user_accepts_after_program(self):
        self.assertEqual(self.ask(REPLY, b"y\n"), "changed\n")


if __name__ == "__main__":
    unittest.main()
