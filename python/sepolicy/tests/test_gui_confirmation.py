# The Yes/No boxes of sepolicy gui must only let a change through on Yes. GTK,
# D-Bus, selinux and the other sepolicy modules are replaced by mocks: no
# display, no root and no SELinux enabled system are required.

import importlib.util
import os
import sys
import unittest
from unittest import mock

# Leave no __pycache__ directory behind in the sepolicy package
sys.dont_write_bytecode = True

for name in ("gi", "gi.repository", "dbus", "selinux", "sepolicy",
             "sepolicy.manpage", "sepolicy.network", "sepolicy.sedbus"):
    sys.modules[name] = mock.MagicMock()

from gi.repository import Gtk
import selinux

selinux.DISABLED, selinux.PERMISSIVE, selinux.ENFORCING = -1, 0, 1
selinux.security_getenforce.side_effect = OSError

spec = importlib.util.spec_from_file_location("gui", os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "sepolicy", "gui.py"))
gui = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gui)

YES = Gtk.ResponseType.YES = -8
NO = Gtk.ResponseType.NO = -9
# A box closed through the window manager or with Escape makes
# gtk_dialog_run() return DELETE_EVENT; a destroyed one makes it return NONE.
DELETE_EVENT = Gtk.ResponseType.DELETE_EVENT = -4
NONE = Gtk.ResponseType.NONE = -1
REFUSALS = (NO, DELETE_EVENT, NONE)

MODES = ("disabled", "permissive", "enforcing")


def answer(*responses):
    "Set the responses of the boxes to come; a box beyond them is an error"
    Gtk.MessageDialog.reset_mock()
    Gtk.MessageDialog.return_value.run.side_effect = responses


class RadioButton:
    "Like GTK, emits toggled first on the previous button, then on the new one"

    def __init__(self, label, group, toggled):
        self.label = label
        self.group = group
        self.toggled = toggled

    def get_label(self):
        return self.label

    def get_active(self):
        return self.group["active"] is self

    def set_active(self, active):
        old = self.group["active"]
        if old is not self:
            self.group["active"] = self
            if old:
                self.toggled(old)
            self.toggled(self)


class DefaultModeTests(unittest.TestCase):

    def save(self, mode):
        selinux.selinux_getenforcemode.return_value = [0, MODES.index(mode) - 1]

    def open_window(self, mode):
        self.save(mode)
        self.window = window = object.__new__(gui.SELinuxGui)
        for i in ("current_status_label", "current_status_enforcing",
                  "current_status_permissive", "status_bar", "context_id",
                  "info_text", "relabel_button", "relabel_button_no", "dbus"):
            setattr(window, i, mock.Mock())
        window.dbus.change_default_mode.side_effect = self.save
        group = {"active": None}
        for i in MODES:
            button = RadioButton(i.title(), group, window.change_default_mode)
            button.set_sensitive = mock.Mock()
            setattr(window, i + "_button_default", button)
        window.finish_init = False
        window.initialize_system_default_mode()
        window.selinux_status()
        window.finish_init = True

    def button(self, mode):
        return getattr(self.window, mode + "_button_default")

    def pick(self, mode, *responses):
        answer(*responses)
        self.window.dbus.reset_mock()
        self.button(mode).set_active(True)
        self.assertEqual(Gtk.MessageDialog.call_count, len(responses))

    def assertKept(self, mode):
        self.assertTrue(self.button(mode).get_active())
        self.window.dbus.change_default_mode.assert_not_called()

    def assertChanged(self, mode):
        self.assertTrue(self.button(mode).get_active())
        self.window.dbus.change_default_mode.assert_called_once_with(mode)

    def test_enable(self):
        for response in REFUSALS:
            with self.subTest(response=response):
                self.open_window("disabled")
                for mode in ("permissive", "permissive", "enforcing"):
                    self.pick(mode, response)
                    self.assertKept("disabled")
                self.pick("permissive", YES)
                self.assertChanged("permissive")
                self.pick("enforcing", response)
                self.assertKept("permissive")
                self.pick("disabled")
                self.assertChanged("disabled")

    def test_disable(self):
        for response in REFUSALS:
            with self.subTest(response=response):
                self.open_window("enforcing")
                for i in range(2):
                    self.pick("disabled", response)
                    self.assertKept("enforcing")
                self.pick("permissive")
                self.assertChanged("permissive")
                self.pick("disabled", response)
                self.assertKept("permissive")
                self.pick("disabled", YES)
                self.assertChanged("disabled")

    def test_refresh_while_asking(self):
        def refresh_and_answer(response):
            self.window.selinux_status()
            yield response

        for response in REFUSALS:
            with self.subTest(response=response):
                self.open_window("enforcing")
                Gtk.MessageDialog.return_value.run.side_effect = refresh_and_answer(response)
                self.button("disabled").set_active(True)
                self.assertKept("enforcing")
                self.pick("disabled", response)
                self.assertKept("enforcing")

    def test_refresh_does_not_ask(self):
        self.open_window("enforcing")
        self.save("disabled")
        answer()
        self.window.selinux_status()
        self.assertKept("disabled")


class ConfirmationTests(unittest.TestCase):

    def test_change_policy_type(self):
        for response in REFUSALS + (YES,):
            with self.subTest(response=response):
                answer(response)
                window = object.__new__(gui.SELinuxGui)
                window.typeHistory = 0
                window.system_policy_type_combobox = combo = mock.MagicMock()
                combo.get_active.return_value = 1
                window.dbus = mock.Mock()
                window.change_default_policy()
                self.assertEqual(window.dbus.change_default_policy.called, response == YES)
                self.assertEqual(window.dbus.relabel_on_boot.called, response == YES)
                self.assertEqual(combo.set_active.called, response != YES)

    def test_close_with_pending_changes(self):
        for response in REFUSALS + (YES,):
            with self.subTest(response=response):
                answer(response)
                window = object.__new__(gui.SELinuxGui)
                window.update_treestore = ["change"]
                window.quit = mock.Mock()
                window.confirmation_close(None)
                self.assertEqual(window.quit.called, response == YES)


if __name__ == "__main__":
    unittest.main()
