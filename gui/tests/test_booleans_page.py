#!/usr/bin/python3
#
# Check which commands the Revert button of the Boolean page of
# system-config-selinux runs. This needs neither GTK nor an SELinux enabled
# system: PyGObject and seobject are replaced by placeholders, and the
# commands are recorded instead of being run.

import os
import sys
import unittest
import xml.etree.ElementTree as ElementTree
from unittest import mock

GUIDIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

gi = mock.MagicMock()
gi.repository.Gtk.events_pending.return_value = False
sys.modules["gi"] = gi
sys.modules["gi.repository"] = gi.repository
sys.modules["seobject"] = mock.MagicMock()
# Do not leave a __pycache__ directory behind in gui/
sys.dont_write_bytecode = True
sys.path.insert(0, GUIDIR)

import booleansPage


def ui_handlers(widget, signal):
    """Names of the handlers system-config-selinux.ui connects to a signal."""
    ui = ElementTree.parse(os.path.join(GUIDIR, "system-config-selinux.ui"))
    for obj in ui.iter("object"):
        if obj.get("id") == widget:
            return [s.get("handler") for s in obj.findall("signal") if s.get("name") == signal]
    return []


class RevertButtonTests(unittest.TestCase):

    def setUp(self):
        self.widgets = {}
        xml = mock.MagicMock()
        xml.get_object.side_effect = lambda name: self.widgets.setdefault(name, mock.MagicMock())
        self.page = booleansPage.booleansPage(xml)

        patcher = mock.patch.object(booleansPage, "getstatusoutput", return_value=(0, ""))
        self.getstatusoutput = patcher.start()
        self.addCleanup(patcher.stop)

    def select(self, boolean):
        store = mock.MagicMock()
        store.get_value.return_value = boolean
        selection = self.widgets["booleansView"].get_selection.return_value
        selection.get_selected.return_value = (store, None if boolean is None else mock.MagicMock())

    def click_revert(self):
        # As GTK does, run every handler connected to "clicked": first the
        # one named in the .ui file, which system-config-selinux.py maps to
        # deleteDialog() of the current page, then those the page connected.
        self.assertEqual(ui_handlers("booleanRevertButton", "clicked"), ["on_delete_clicked"])
        self.page.deleteDialog()
        button = self.widgets["booleanRevertButton"]
        for args, kwargs in button.connect.call_args_list:
            if args[0] == "clicked":
                args[1](button)
        return [args[0] for args, kwargs in self.getstatusoutput.call_args_list]

    def test_revert_selected_boolean(self):
        self.select("httpd_can_sendmail")
        self.assertEqual(self.click_revert(), ["semanage boolean -d httpd_can_sendmail"])

    def test_revert_without_selection(self):
        self.select(None)
        self.assertEqual(self.click_revert(), [])


if __name__ == "__main__":
    unittest.main()
