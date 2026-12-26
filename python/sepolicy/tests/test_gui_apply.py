# Apply in "sepolicy gui" is followed by a refresh from the D-Bus service.
# Whatever becomes of that refresh, a later click on a Lockdown switch must
# still be sent to the service. All modules imported by gui.py are stand-ins,
# so no GTK, D-Bus, setools or SELinux enabled system is required.

import importlib.util
import os
import sys
import unittest
from unittest.mock import MagicMock


class DBusException(Exception):
    pass


for name in ["gi", "gi.repository", "dbus", "selinux", "sepolicy",
             "sepolicy.sedbus", "sepolicy.network", "sepolicy.manpage"]:
    sys.modules[name] = MagicMock()
sys.modules["dbus"].exceptions.DBusException = DBusException

sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location(
    "gui", os.path.join(os.path.dirname(os.path.abspath(__file__)),
                        "..", "sepolicy", "gui.py"))
gui = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gui)


class ApplyTests(unittest.TestCase):

    def setUp(self):
        # __init__() creates the window and enters Gtk.main(); go around it.
        self.gui = object.__new__(gui.SELinuxGui)
        for name in ["dbus", "window", "busy_cursor", "ready_cursor",
                     "current_popup", "update_treestore", "update_button",
                     "revert_button", "enable_unconfined_button",
                     "disable_unconfined_button", "disable_permissive_button",
                     "idle_func", "error", "clear_filters",
                     "application_selected"]:
            setattr(self.gui, name, MagicMock())
        self.gui.init_cur()
        self.gui.update = True
        self.gui.finish_init = True

    def assertLockdownWorks(self):
        self.gui.dbus.semanage.reset_mock()
        self.gui.enable_unconfined_button.get_active.return_value = False
        self.gui.unconfined_toggle()
        self.gui.dbus.semanage.assert_called_once_with("module -d unconfined")

    def refresh_refused(self):
        self.gui.dbus.customized.side_effect = DBusException("Not authorized")
        self.gui.apply_changes_button_press()
        self.gui.error.assert_called_once()
        # it would only request the refused data a second time
        self.gui.application_selected.assert_not_called()
        self.gui.update_button.set_sensitive.assert_called_once_with(False)
        self.gui.update_treestore.clear.assert_called_once()
        self.assertLockdownWorks()

    def test_update_refresh_refused(self):
        self.refresh_refused()

    def test_revert_refresh_refused(self):
        self.gui.update = False
        self.refresh_refused()

    def test_refresh_not_understood(self):
        self.gui.dbus.customized.return_value = "login"
        with self.assertRaises(IndexError):
            self.gui.apply_changes_button_press()
        self.assertLockdownWorks()

    def test_refresh_sends_nothing(self):
        self.gui.update = False
        self.gui.dbus.customized.return_value = "module -d unconfined"
        self.gui.disable_unconfined_button.set_active.side_effect = self.gui.unconfined_toggle
        self.gui.apply_changes_button_press()
        self.gui.disable_unconfined_button.set_active.assert_called_once()
        self.gui.dbus.semanage.assert_not_called()
        self.gui.error.assert_not_called()
        self.gui.application_selected.assert_called_once()
        self.assertLockdownWorks()


if __name__ == "__main__":
    unittest.main()
