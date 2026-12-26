import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

# Load the service with stand-ins, so no bus, polkit or real policy is needed.
dbus = mock.MagicMock()
dbus.service.Object = object
dbus.service.method = lambda *args, **kwargs: lambda function: function
selinux = mock.MagicMock()
modules = {
    "dbus": dbus,
    "dbus.service": dbus.service,
    "dbus.mainloop": dbus.mainloop,
    "dbus.mainloop.glib": dbus.mainloop.glib,
    "gi": mock.MagicMock(),
    "gi.repository": mock.MagicMock(),
    "selinux": selinux,
}

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
with mock.patch.dict(sys.modules, modules):
    import selinux_server as server_module
    from selinux_server import selinux_server

CONFIG = "SELINUX=enforcing\nSELINUXTYPE=%s\n"


class ChangeDefaultPolicyTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = directory.name + "/"
        selinux.selinux_path.return_value = self.root
        patcher = mock.patch.object(server_module, "SELINUX_CONFDIRS",
                                    (self.root,))
        patcher.start()
        self.addCleanup(patcher.stop)
        self.config = Path(self.root, "config")
        self.server = selinux_server()
        self.server.is_authorized = lambda sender, action_id: True

    def change(self, name):
        self.config.write_text(CONFIG % "targeted")
        self.server.change_default_policy(name, sender=":1.42")

    def test_installed_policy(self):
        for name in ["mls", "refpolicy_arch", "refpolicy.2", "refpolicy-arch"]:
            with self.subTest(name=name):
                os.mkdir(self.root + name)
                self.change(name)
                self.assertEqual(self.config.read_text(), CONFIG % name)

    def test_missing_policy(self):
        with self.assertRaisesRegex(ValueError, "does not exist"):
            self.change("refpolicy-arch")
        self.assertEqual(self.config.read_text(), CONFIG % "targeted")

    def test_name_with_a_dot_first(self):
        "Verify that a directory is not taken for a policy by its name alone"
        os.mkdir(self.root + ".hidden")
        os.mkdir(self.root + "...")
        for name in [".", "..", "...", ".hidden"]:
            with self.subTest(name=name):
                self.assertTrue(os.path.isdir(self.root + name))
                with self.assertRaisesRegex(ValueError, "Invalid policy name"):
                    self.change(name)
                self.assertEqual(self.config.read_text(), CONFIG % "targeted")

    def test_invalid_name(self):
        for name in ["", "a/b", "a\n", "a\nSELINUX=disabled", "a b", "a;b",
                     "$(a)"]:
            with self.subTest(name=name):
                os.makedirs(self.root + name, exist_ok=True)
                with self.assertRaisesRegex(ValueError, "Invalid policy name"):
                    self.change(name)
                self.assertEqual(self.config.read_text(), CONFIG % "targeted")


if __name__ == "__main__":
    unittest.main()
