#!/usr/bin/python3
#
# change_default_mode and change_default_policy have to leave the value they
# were given in the config file, spelled the way libselinux reads it, no
# matter how the file looked beforehand. The dbus, gi and selinux modules are
# stand-ins, so neither root nor an SELinux enabled system is required.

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

# (config file before, config file once change_default_mode("enforcing") returned)
MODE_CASES = (
    ("SELINUX=permissive\nSELINUXTYPE=targeted\n", "SELINUX=enforcing\nSELINUXTYPE=targeted\n"),
    ("SELINUXTYPE=targeted\nSELINUX=permissive", "SELINUXTYPE=targeted\nSELINUX=enforcing\n"),
    ("SELINUX = permissive\nSELINUXTYPE = targeted\n", "SELINUX=enforcing\nSELINUXTYPE = targeted\n"),
    ("  SELINUX=permissive\n", "SELINUX=enforcing\n"),
    ("selinux=permissive\n", "SELINUX=enforcing\n"),
    ("#SELINUX=permissive\n", "#SELINUX=permissive\nSELINUX=enforcing\n"),
    ("SELINUXTYPE=targeted\n", "SELINUXTYPE=targeted\nSELINUX=enforcing\n"),
    ("SELINUXTYPE=targeted", "SELINUXTYPE=targeted\nSELINUX=enforcing\n"),
    ("", "SELINUX=enforcing\n"),
)

# (config file before, config file once change_default_policy("mls") returned)
POLICY_CASES = (
    ("SELINUX=permissive\nSELINUXTYPE=targeted\n", "SELINUX=permissive\nSELINUXTYPE=mls\n"),
    ("SELINUX = permissive\nSELINUXTYPE = targeted\n", "SELINUX = permissive\nSELINUXTYPE=mls\n"),
    ("  SELINUXTYPE=targeted\n", "SELINUXTYPE=mls\n"),
    ("selinuxtype=targeted\n", "SELINUXTYPE=mls\n"),
    ("SELINUXTYPE=targeted\n\tselinuxtype=minimum\n", "SELINUXTYPE=mls\nSELINUXTYPE=mls\n"),
    ("#SELINUXTYPE=targeted\n", "#SELINUXTYPE=targeted\nSELINUXTYPE=mls\n"),
    ("SELINUX=permissive\n", "SELINUX=permissive\nSELINUXTYPE=mls\n"),
    ("SELINUX=permissive", "SELINUX=permissive\nSELINUXTYPE=mls\n"),
    ("", "SELINUXTYPE=mls\n"),
)


class WriteConfigTests(unittest.TestCase):

    def setUp(self):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.root = root.name
        os.mkdir(os.path.join(self.root, "mls"))

        # Nothing is read from or written to the configuration of this system
        selinux = mock.Mock()
        selinux.selinux_path.return_value = self.root + "/"
        selinux.is_selinux_enabled.return_value = 0
        patcher = mock.patch.multiple(selinux_server, selinux=selinux,
                                      SELINUX_CONFDIRS=(self.root + "/",))
        patcher.start()
        self.addCleanup(patcher.stop)

        self.server = selinux_server.selinux_server()
        self.server.is_authorized = lambda sender, action_id: True

    def check(self, method, value, cases):
        config = os.path.join(self.root, "config")
        for before, after in cases:
            with self.subTest(config=before):
                with open(config, "w") as f:
                    f.write(before)
                method(value, sender=":1.1")
                with open(config) as f:
                    self.assertEqual(f.read(), after)

    def test_change_default_mode(self):
        self.check(self.server.change_default_mode, "enforcing", MODE_CASES)

    def test_change_default_policy(self):
        self.check(self.server.change_default_policy, "mls", POLICY_CASES)


if __name__ == "__main__":
    unittest.main()
