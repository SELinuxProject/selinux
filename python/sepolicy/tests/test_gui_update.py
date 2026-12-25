#!/usr/bin/python3
#
# Regression test for the Update and Revert buttons of "sepolicy gui": each
# must do its own job in every session language. Neither GTK, D-Bus nor an
# SELinux enabled system is required, because gui.py is read straight from
# the source tree while stand-ins replace the modules it imports.

import importlib.util
import os
import sys
import unittest
from unittest import mock

GUI_PY = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                      "..", "sepolicy", "gui.py")
PLACEHOLDERS = ["gi", "gi.repository", "dbus", "selinux", "sepolicy",
                "sepolicy.manpage", "sepolicy.network", "sepolicy.sedbus"]
GERMAN = {"Update": "Aktualisierung", "Revert": "Zurücksetzen"}


def load_gui():
    sys.dont_write_bytecode = True
    spec = importlib.util.spec_from_file_location("sepolicy_gui", GUI_PY)
    module = importlib.util.module_from_spec(spec)
    modules = {name: mock.MagicMock() for name in PLACEHOLDERS}
    with mock.patch.dict(sys.modules, modules):
        spec.loader.exec_module(module)
    return module


gui = load_gui()


class UpdateOrRevertTests(unittest.TestCase):

    def click_and_apply(self, clicked, catalog, labels):
        """Add a pending login mapping, press the named button, press Apply.

        catalog translates what gui.py passes to _(), labels what the glade
        file shows on the buttons. Gives back the service's semanage()."""
        window = gui.SELinuxGui.__new__(gui.SELinuxGui)
        for name in ["dbus", "update_window", "update_treestore",
                     "update_button", "revert_button", "close_popup",
                     "wait_mouse", "ready_mouse", "clear_filters",
                     "application_selected", "previously_modified_initialize"]:
            setattr(window, name, mock.MagicMock())
        window.update_button.get_label.return_value = labels.get("Update", "Update")
        window.revert_button.get_label.return_value = labels.get("Revert", "Revert")
        window.init_cur()
        window.cur_dict["login"]["bob"] = {"action": "-a", "range": "s0", "seuser": "staff_u"}

        with mock.patch.object(gui, "_", lambda msg: catalog.get(msg, msg)):
            window.update_or_revert_changes(getattr(window, clicked))
            window.apply_changes_button_press()
        return window.dbus.semanage

    def check_session(self, catalog, labels):
        semanage = self.click_and_apply("update_button", catalog, labels)
        semanage.assert_called_once_with("login -a -s staff_u -r s0 bob\n")
        semanage = self.click_and_apply("revert_button", catalog, labels)
        semanage.assert_not_called()

    def test_untranslated(self):
        "Verify Update applies and Revert does not when nothing is translated"
        self.check_session({}, {})

    def test_translated_messages(self):
        "Verify Update applies and Revert does not with translated messages only"
        self.check_session(GERMAN, {})

    def test_translated_messages_and_labels(self):
        "Verify Update applies and Revert does not with translated messages and labels"
        self.check_session(GERMAN, GERMAN)


if __name__ == "__main__":
    unittest.main()
