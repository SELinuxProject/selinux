#!/usr/bin/python3
#
# Exercise the handler behind the policy type combo box of "sepolicy gui":
# the policy type must never be changed unless a relabel has been scheduled,
# and when either of the two D-Bus calls is refused the combo box must go
# back to the configured type. GTK, D-Bus and the policy are all replaced by
# stand-ins, so this needs neither a display, root nor an SELinux enabled
# system.

import importlib.util
import os
import sys
import unittest
from unittest import mock

GUI = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "sepolicy", "gui.py")
TYPES = ["mls", "targeted"]


class DBusException(Exception):
    pass


def load_gui():
    modules = {name: mock.MagicMock() for name in (
        "dbus", "gi", "gi.repository", "selinux", "sepolicy",
        "sepolicy.manpage", "sepolicy.network", "sepolicy.sedbus")}
    modules["dbus"].exceptions.DBusException = DBusException
    spec = importlib.util.spec_from_file_location("gui", GUI)
    gui = importlib.util.module_from_spec(spec)
    sys.dont_write_bytecode = True
    with mock.patch.dict(sys.modules, modules):
        spec.loader.exec_module(gui)
    return gui


class Service:
    """Stand-in for the org.selinux service; methods named in self.refused are denied by polkit."""

    def __init__(self):
        self.policy = "targeted"
        self.relabel = False
        self.refused = set()

    def authorize(self, method):
        if method in self.refused:
            raise DBusException("Not authorized")

    def change_default_policy(self, value):
        self.authorize("change_default_policy")
        self.policy = value

    def relabel_on_boot(self, value):
        self.authorize("relabel_on_boot")
        self.relabel = value


class ComboBox:

    def __init__(self, active, changed):
        self.active = active
        self.changed = changed

    def get_active(self):
        return self.active

    def set_active(self, index):
        if index != self.active:
            self.active = index
            self.changed(self)


class PolicyTypeTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.module = load_gui()
        cls.gui_class = cls.module.SELinuxGui

    def setUp(self):
        # SELinuxGui.__init__() would build the whole window, so skip it and
        # provide only what the handler uses.
        self.gui = object.__new__(self.gui_class)
        self.gui.dbus = self.service = Service()
        self.gui.typeHistory = TYPES.index(self.service.policy)
        self.gui.system_policy_type_combobox = self.combobox = ComboBox(
            self.gui.typeHistory, self.gui.change_default_policy)
        self.gui.combo_get_active_text = lambda combobox: TYPES[combobox.get_active()]
        # the question about the relabel is answered with Yes
        self.gui.verify = mock.Mock(return_value=self.module.Gtk.ResponseType.YES)
        self.gui.error = mock.Mock()

    def choose(self, policy):
        self.combobox.set_active(TYPES.index(policy))

    def shown(self):
        return TYPES[self.combobox.get_active()]

    def test_change(self):
        "Verify the policy type is changed and a relabel is scheduled"
        self.choose("mls")
        self.assertEqual(self.service.policy, "mls")
        self.assertTrue(self.service.relabel)
        self.assertEqual(self.shown(), "mls")
        self.gui.error.assert_not_called()

        self.choose("targeted")
        self.assertEqual(self.service.policy, "targeted")
        self.assertEqual(self.shown(), "targeted")

    def assertRefused(self, method):
        self.service.refused.add(method)
        self.choose("mls")
        self.assertEqual(self.service.policy, "targeted")
        self.assertEqual(self.shown(), "targeted")
        self.gui.error.assert_called_once()

        self.service.refused.clear()
        self.choose("mls")
        self.assertEqual(self.service.policy, "mls")
        self.assertTrue(self.service.relabel)
        self.assertEqual(self.shown(), "mls")

    def test_relabel_refused(self):
        "Verify the policy type is left alone when scheduling the relabel is refused"
        self.assertRefused("relabel_on_boot")

    def test_change_refused(self):
        "Verify the configured policy type is shown again when changing it is refused"
        self.assertRefused("change_default_policy")


if __name__ == "__main__":
    unittest.main()
