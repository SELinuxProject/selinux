#!/usr/bin/python3
#
# A ValueError caught by selinux-polgengui or system-config-selinux has to
# end up in an error dialog that shows its text. GTK and the SELinux modules
# are replaced by mocks, so no display and no policy are required.

from pathlib import Path
import sys
import unittest
from unittest.mock import MagicMock, patch

GUI = Path(__file__).resolve().parents[1]
MESSAGE = "text of the caught error"


class ErrorDialogTests(unittest.TestCase):

    def setUp(self):
        self.gi = MagicMock()
        self.sepolicy = MagicMock()
        self.gtk = self.gi.repository.Gtk
        widget = self.gtk.Builder.return_value.get_object.return_value
        widget.get_active.return_value = False

    def load(self, script, modules):
        modules.update({"gi": self.gi, "gi.repository": self.gi.repository})
        path = GUI / script
        namespace = {"__name__": path.stem}
        with patch.dict(sys.modules, modules), patch.object(sys, "path", sys.path[:]):
            exec(compile(path.read_bytes(), str(path), "exec"), namespace)
        return namespace

    def polgengui(self):
        namespace = self.load("polgengui.py", {
            "sepolicy": self.sepolicy,
            "sepolicy.generate": self.sepolicy.generate,
            "sepolicy.interface": self.sepolicy.interface,
        })
        # Keep semodule from being run on the host.
        namespace["get_all_modules"] = list
        window = namespace["childWindow"]()
        window.setupScreen()
        return window

    def assertErrorShown(self):
        self.gtk.MessageDialog.assert_called_once_with(
            None, 0, self.gtk.MessageType.ERROR, self.gtk.ButtonsType.CLOSE,
            MESSAGE)
        self.gtk.MessageDialog.return_value.run.assert_called_once_with()

    def test_polgengui_start(self):
        self.sepolicy.interface.get_user.side_effect = ValueError(MESSAGE)
        self.polgengui()
        self.assertErrorShown()

    def test_polgengui_in_net_page(self):
        self.sepolicy.generate.verify_ports.side_effect = ValueError(MESSAGE)
        self.assertTrue(self.polgengui().on_in_net_page_next())
        self.assertErrorShown()

    def test_polgengui_out_net_page(self):
        self.sepolicy.generate.verify_ports.side_effect = ValueError(MESSAGE)
        self.assertTrue(self.polgengui().on_out_net_page_next())
        self.assertErrorShown()

    def test_polgengui_generate_policy(self):
        self.sepolicy.generate.policy.side_effect = ValueError(MESSAGE)
        window = self.polgengui()
        # No button of the type page is active in the stand-in for GTK.
        window.get_type = lambda: self.sepolicy.generate.RUSER
        window.generate_policy()
        self.assertErrorShown()

    def test_system_config_selinux_start(self):
        modules = {name: MagicMock() for name in (
            "statusPage", "booleansPage", "loginsPage", "usersPage",
            "portsPage", "modulesPage", "domainsPage", "fcontextPage",
            "selinux")}
        modules["selinux"].is_selinux_enabled.return_value = 1
        modules["booleansPage"].booleansPage.side_effect = ValueError(MESSAGE)
        namespace = self.load("system-config-selinux.py", modules)
        namespace["childWindow"]().setupScreen()
        self.assertErrorShown()


if __name__ == "__main__":
    unittest.main()
