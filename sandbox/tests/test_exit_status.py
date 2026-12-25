"""Check the exit status of sandbox in its default mode.

Without -M, -X or -Y, sandbox starts the command itself. Its exit status is
that of the command, and a command that a signal has ended must not look like
one that succeeded: the status is 128 plus the number of the signal, as from
the shell and from seunshare.
"""
import importlib.machinery
import importlib.util
import os
import signal
import sys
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


class ExitStatusTests(unittest.TestCase):
    def setUp(self):
        self.sandbox = load_sandbox()
        # the command is started as it is: no context is set for it here
        self.setexeccon = self.sandbox.selinux.setexeccon
        self.sandbox.selinux.setexeccon = lambda context: 0

    def tearDown(self):
        self.sandbox.selinux.setexeccon = self.setexeccon

    def status(self, script):
        """The exit status of sandbox for a shell that runs the script."""
        box = self.sandbox.Sandbox()
        box._Sandbox__cmds = ["/bin/sh", "-c", script]
        box._Sandbox__execcon = None
        box._Sandbox__options = types.SimpleNamespace(
            homedir=None, tmpdir=None, runuserdir=None, shred=False,
            usecaps=False, X_ind=False, Y_ind=False)
        sys.stdout.flush()
        sys.stderr.flush()
        return box._Sandbox__execute()

    def test_exit_status(self):
        self.assertEqual(self.status("exit 0"), 0)
        self.assertEqual(self.status("exit 7"), 7)

    def test_killed_by_signal(self):
        self.assertEqual(self.status("kill -TERM $$"), 128 + signal.SIGTERM)
        self.assertEqual(self.status("kill -KILL $$"), 128 + signal.SIGKILL)


if __name__ == "__main__":
    unittest.main()
