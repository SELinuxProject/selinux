#!/usr/bin/python3
#
# Regression test for changing the default mode and policy type over
# D-Bus when the config file or the policy lives only in a fallback
# configuration root. Runs without root, D-Bus or the selinux bindings.

import os
import sys
import tempfile
import unittest
from unittest import mock

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
dbus = mock.MagicMock()
dbus.service.Object = object
dbus.service.method = lambda *p, **k: lambda method: method
sys.modules["dbus"] = dbus
sys.modules["dbus.service"] = dbus.service
for name in ("dbus.mainloop", "dbus.mainloop.glib", "gi", "gi.repository", "selinux"):
    sys.modules[name] = mock.MagicMock()

import selinux_server

VENDOR = "# vendor\nSELINUX=permissive\nSELINUXTYPE=targeted\n"
LOCAL = "# local\nSELINUX=permissive\nSELINUXTYPE=minimum\n"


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
        patcher = mock.patch.multiple(selinux_server, create=True, selinux=self.selinux,
                                      SELINUX_CONFDIRS=(self.etc, self.usr))
        patcher.start()
        self.addCleanup(patcher.stop)

        self.server = selinux_server.selinux_server()
        self.server.is_authorized = lambda sender, action_id: True

    def write(self, confdir, content):
        with open(confdir + "config", "w") as f:
            f.write(content)

    def read(self, confdir):
        with open(confdir + "config") as f:
            return f.read()

    def test_mode_fallback_only(self):
        os.mkdir(self.etc)
        self.write(self.usr, VENDOR)
        self.server.change_default_mode("enforcing", None)
        self.assertEqual(self.read(self.etc),
                         "# vendor\nSELINUX=enforcing\nSELINUXTYPE=targeted\n")
        self.assertEqual(self.read(self.usr), VENDOR)
        self.selinux.restorecon.assert_not_called()

    def test_policy_missing_primary_root(self):
        os.mkdir(self.usr + "mls")
        self.write(self.usr, VENDOR)
        self.server.change_default_policy("mls", None)
        self.assertEqual(self.read(self.etc),
                         "# vendor\nSELINUX=permissive\nSELINUXTYPE=mls\n")
        self.selinux.restorecon.assert_called_once_with(self.etc)

    def test_primary_overrides_fallback(self):
        os.mkdir(self.etc)
        self.write(self.etc, LOCAL)
        self.write(self.usr, VENDOR)
        self.server.change_default_mode("enforcing", None)
        self.assertEqual(self.read(self.etc),
                         "# local\nSELINUX=enforcing\nSELINUXTYPE=minimum\n")
        self.assertEqual(self.read(self.usr), VENDOR)

    def test_policy_in_primary_root(self):
        os.makedirs(self.etc + "mls")
        self.write(self.etc, LOCAL)
        self.server.change_default_policy("mls", None)
        self.assertEqual(self.read(self.etc),
                         "# local\nSELINUX=permissive\nSELINUXTYPE=mls\n")

    def test_unknown_policy(self):
        self.write(self.usr, VENDOR)
        with self.assertRaises(ValueError):
            self.server.change_default_policy("mls", None)
        self.assertFalse(os.path.exists(self.etc))


if __name__ == "__main__":
    unittest.main()
