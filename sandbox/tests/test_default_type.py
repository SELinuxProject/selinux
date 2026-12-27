"""Check that -Y implies -X, and the SELinux type when -t is not given.

The programs of -X and -Y need the type for graphical programs: in
sandbox_t not even the D-Bus daemon that is started for them can run.

The tests stop after the options are parsed, so they need neither root nor
SELinux.
"""
import importlib.machinery
import importlib.util
import os
import sys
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
    # sandbox types. The options that mount want seunshare to be there, and
    # -X and -Y also sandboxX.sh.
    module.sepolicy = types.SimpleNamespace(
        TYPE=None, ATTRIBUTE=None,
        info=lambda setype, name: iter([{"types": ["sandbox_t"]}]))
    module.SEUNSHARE = COMMAND
    module.SANDBOXSH = COMMAND
    return module


class DefaultTypeTests(unittest.TestCase):
    def setUp(self):
        self.sandbox = load_sandbox()

    def assertType(self, setype, *args):
        s = self.sandbox.Sandbox()
        with mock.patch.object(sys, "argv", ["sandbox"] + list(args) + [COMMAND]):
            s._Sandbox__parse_options()
        self.assertEqual(s.setype, setype, args)
        return s._Sandbox__options

    def test_graphical(self):
        "-X and -Y select the type for graphical programs"
        self.assertType("sandbox_x_t", "-X")
        for args in (["-Y"], ["-X", "-Y"], ["-Y", "-X"]):
            options = self.assertType("sandbox_x_t", *args)
            self.assertTrue(options.X_ind, args)
            self.assertTrue(options.Y_ind, args)

    def test_not_graphical(self):
        "without -X and -Y the type is sandbox_t"
        self.assertType("sandbox_t")
        self.assertType("sandbox_t", "-M")

    def test_given_type(self):
        "the type given with -t is used"
        for option in ("-M", "-X", "-Y"):
            self.assertType("sandbox_web_t", option, "-t", "sandbox_web_t")


if __name__ == "__main__":
    unittest.main()
