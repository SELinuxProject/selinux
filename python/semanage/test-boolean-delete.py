#!/usr/bin/python3
#
# Check that "semanage boolean -d BOOLEAN" is accepted and removes the local
# customization of that boolean only. The command line handling of the
# semanage script is run against a placeholder for seobject, so this needs
# neither root, nor an SELinux enabled system, nor the SELinux bindings.

import contextlib
import importlib.machinery
import io
import os
import sys
import types
import unittest
from unittest import mock

sys.modules["seobject"] = mock.MagicMock()

# The semanage script has no .py suffix and cannot be imported by name.
path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "semanage")
semanage_cli = types.ModuleType("semanage_cli")
importlib.machinery.SourceFileLoader("semanage_cli", path).exec_module(semanage_cli)


class BooleanDeleteTests(unittest.TestCase):

    def setUp(self):
        self.records = mock.MagicMock()
        patcher = mock.patch.dict(semanage_cli.object_dict, {"boolean": lambda args: self.records})
        patcher.start()
        self.addCleanup(patcher.stop)

    def semanage(self, *argv):
        output = io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
            args = semanage_cli.createCommandParser().parse_args(list(argv))
            args.func(args)

    def test_delete(self):
        for option in ("-d", "--delete"):
            self.records.reset_mock()
            self.semanage("boolean", option, "httpd_can_sendmail")
            self.records.delete.assert_called_once_with("httpd_can_sendmail")
            self.records.deleteall.assert_not_called()
            self.records.modify.assert_not_called()

    def test_delete_needs_boolean(self):
        with self.assertRaises(SystemExit) as refused:
            self.semanage("boolean", "-d")
        self.assertNotEqual(refused.exception.code, 0)
        self.records.delete.assert_not_called()
        self.records.deleteall.assert_not_called()

    def test_delete_refuses_state(self):
        with self.assertRaises(SystemExit) as refused:
            self.semanage("boolean", "-d", "--on", "httpd_can_sendmail")
        self.assertNotEqual(refused.exception.code, 0)
        self.records.delete.assert_not_called()
        self.records.modify.assert_not_called()


if __name__ == "__main__":
    unittest.main()
