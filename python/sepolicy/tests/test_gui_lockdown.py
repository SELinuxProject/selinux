# SPDX-License-Identifier: GPL-2.0-or-later
#
# Regression test for the Lockdown page of "sepolicy gui": when the request to
# enable or disable the unconfined or permissivedomains module fails, the
# error has to be shown and the page has to go back to the previous answer.
#
# Only the two "toggled" handlers of sepolicy/gui.py are run. GTK, D-Bus,
# setools and libselinux are replaced by stand-ins, so the test needs neither
# a display nor a SELinux system.

import importlib.util
import os
import sys
import unittest
from unittest import mock


class DBusException(Exception):
    pass


def load_gui():
    # gui.py is read from the source tree; do not leave a __pycache__ there
    sys.dont_write_bytecode = True
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "sepolicy", "gui.py")
    spec = importlib.util.spec_from_file_location("sepolicy_gui_under_test", path)
    module = importlib.util.module_from_spec(spec)

    dbus = mock.MagicMock()
    dbus.exceptions.DBusException = DBusException
    standins = {"dbus": dbus}
    for name in ["gi", "gi.repository", "selinux", "sepolicy", "sepolicy.sedbus", "sepolicy.network",
                 "sepolicy.manpage"]:
        standins[name] = mock.MagicMock()
    with mock.patch.dict(sys.modules, standins):
        spec.loader.exec_module(module)
    return module


gui = load_gui()


class RadioButton:
    """One of the two radio buttons (Yes/No) of a question on the page."""

    def __init__(self, active):
        self.active = active
        self.other = None
        self.toggled = None

    def get_active(self):
        return self.active

    def set_active(self, active):
        # As in GTK: a radio button is only released by pressing the other one
        # of its group, and both then emit "toggled".
        if not active or self.active:
            return
        self.active = True
        self.other.active = False
        for button in (self.other, self):
            if button.toggled:
                button.toggled(button)


class LockdownToggleTests(unittest.TestCase):
    # handler of the "toggled" signal of enable_<name>, and the module it manages
    questions = [("unconfined", "unconfined_toggle", "unconfined"),
                 ("permissive", "permissive_toggle", "permissivedomains")]

    def lockdown_page(self, name, handler, module_enabled):
        window = gui.SELinuxGui.__new__(gui.SELinuxGui)
        window.finish_init = True
        window.dbus = mock.Mock()
        window.error = mock.Mock()
        window.wait_mouse = mock.Mock()
        window.ready_mouse = mock.Mock()
        enable = RadioButton(module_enabled)
        disable = RadioButton(not module_enabled)
        enable.other, disable.other = disable, enable
        # sepolicy.glade connects the handler to the enable_<name> button only
        enable.toggled = getattr(window, handler)
        setattr(window, "enable_%s_button" % name, enable)
        setattr(window, "disable_%s_button" % name, disable)
        return window, enable, disable

    def test_failed_disable_is_reported_and_not_shown(self):
        for name, handler, module in self.questions:
            with self.subTest(module=module):
                window, enable, disable = self.lockdown_page(name, handler, module_enabled=True)
                window.dbus.semanage.side_effect = DBusException("Not authorized")

                disable.set_active(True)

                window.dbus.semanage.assert_called_once_with("module -d %s" % module)
                window.error.assert_called_once_with("Not authorized")
                self.assertTrue(enable.get_active())
                self.assertFalse(disable.get_active())
                self.assertTrue(window.finish_init)
                window.ready_mouse.assert_called_once_with()

    def test_failed_enable_is_reported_and_not_shown(self):
        for name, handler, module in self.questions:
            with self.subTest(module=module):
                window, enable, disable = self.lockdown_page(name, handler, module_enabled=False)
                window.dbus.semanage.side_effect = DBusException("Not authorized")

                enable.set_active(True)

                window.dbus.semanage.assert_called_once_with("module -e %s" % module)
                window.error.assert_called_once_with("Not authorized")
                self.assertFalse(enable.get_active())
                self.assertTrue(disable.get_active())
                self.assertTrue(window.finish_init)
                window.ready_mouse.assert_called_once_with()

    def test_successful_change_is_kept(self):
        for name, handler, module in self.questions:
            with self.subTest(module=module):
                window, enable, disable = self.lockdown_page(name, handler, module_enabled=True)

                disable.set_active(True)

                window.dbus.semanage.assert_called_once_with("module -d %s" % module)
                window.error.assert_not_called()
                self.assertFalse(enable.get_active())
                self.assertTrue(disable.get_active())
                window.ready_mouse.assert_called_once_with()


if __name__ == "__main__":
    unittest.main()
