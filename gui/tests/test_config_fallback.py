#!/usr/bin/python3
#
# Regression test for saving the default mode and policy type from the
# Status page when the config file lives only in a fallback configuration
# root. Runs without root, GTK or the selinux bindings.

import os
import sys
import tempfile
import unittest
from unittest import mock

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
for name in ("gi", "gi.repository", "selinux"):
    sys.modules[name] = mock.MagicMock()

import statusPage

VENDOR = "# vendor\nSELINUX=permissive\nSELINUXTYPE=targeted\n"
LOCAL = "# local\nSELINUX=permissive\nSELINUXTYPE=targeted\n"


class ConfigFallbackTests(unittest.TestCase):

    def setUp(self):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.etc = root.name + "/etc/"
        self.usr = root.name + "/usr/"
        os.mkdir(self.usr)

        self.selinux = mock.Mock()
        self.selinux.selinux_path.return_value = self.etc
        self.selinux.is_selinux_enabled.return_value = 1
        patcher = mock.patch.multiple(statusPage, selinux=self.selinux,
                                      SELINUX_CONFDIRS=(self.etc, self.usr))
        patcher.start()
        self.addCleanup(patcher.stop)

        # __init__() wants real widgets; the method under test does not.
        self.page = object.__new__(statusPage.statusPage)

    def write(self, confdir, content):
        with open(confdir + "config", "w") as f:
            f.write(content)

    def read(self, confdir):
        with open(confdir + "config") as f:
            return f.read()

    def test_fallback_only(self):
        os.mkdir(self.etc)
        self.write(self.usr, VENDOR)
        self.page.write_selinux_config("enforcing", "mls")
        self.assertEqual(self.read(self.etc),
                         "# vendor\nSELINUX=enforcing\nSELINUXTYPE=mls\n")
        self.assertEqual(self.read(self.usr), VENDOR)
        self.selinux.restorecon.assert_not_called()

    def test_missing_primary_root(self):
        self.write(self.usr, VENDOR)
        self.page.write_selinux_config("enforcing", "targeted")
        self.assertEqual(self.read(self.etc),
                         "# vendor\nSELINUX=enforcing\nSELINUXTYPE=targeted\n")
        self.selinux.restorecon.assert_called_once_with(self.etc)

    def test_missing_primary_root_selinux_disabled(self):
        self.selinux.is_selinux_enabled.return_value = 0
        self.write(self.usr, VENDOR)
        self.page.write_selinux_config("enforcing", "targeted")
        self.assertEqual(os.listdir(self.etc), ["config"])
        self.selinux.restorecon.assert_not_called()

    def test_primary_overrides_fallback(self):
        os.mkdir(self.etc)
        self.write(self.etc, LOCAL)
        self.write(self.usr, VENDOR)
        self.page.write_selinux_config("enforcing", "targeted")
        self.assertEqual(self.read(self.etc),
                         "# local\nSELINUX=enforcing\nSELINUXTYPE=targeted\n")
        self.assertEqual(self.read(self.usr), VENDOR)

    def test_no_config(self):
        with self.assertRaises(FileNotFoundError):
            self.page.write_selinux_config("enforcing", "targeted")
        self.assertFalse(os.path.exists(self.etc))


if __name__ == "__main__":
    unittest.main()
