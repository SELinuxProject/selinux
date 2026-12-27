# Make sure the one file chooser "sepolicy gui" uses for Import, Export and
# Browse is only hidden when dismissed. Each signal is looked up in
# sepolicy.glade and passed to the handler gui.py registers under that name.
# The modules gui.py imports are mocks: no GTK, D-Bus or SELinux is required.

import collections
import os
import runpy
import sys
import unittest
import xml.etree.ElementTree as ElementTree
from unittest import mock

TESTS = os.path.dirname(os.path.abspath(__file__))
SEPOLICY = os.path.join(TESTS, "..", "sepolicy")


class FileChooserTests(unittest.TestCase):

    def setUp(self):
        self.widgets = collections.defaultdict(mock.MagicMock)

        gi = mock.MagicMock()
        gi.repository.Gtk.events_pending.return_value = False
        builder = gi.repository.Gtk.Builder.return_value
        builder.get_object.side_effect = self.widgets.__getitem__
        selinux = mock.MagicMock()
        selinux.selinux_path.return_value = TESTS
        selinux.DISABLED, selinux.PERMISSIVE, selinux.ENFORCING = -1, 0, 1
        selinux.selinux_getenforcemode.return_value = [0, selinux.ENFORCING]
        sepolicy = mock.MagicMock()
        sepolicy.sedbus.SELinuxDBus.return_value.customized.return_value = ""

        with mock.patch.dict(sys.modules, {
            "dbus": mock.MagicMock(),
            "gi": gi,
            "gi.repository": gi.repository,
            "selinux": selinux,
            "sepolicy": sepolicy,
            "sepolicy.manpage": sepolicy.manpage,
            "sepolicy.network": sepolicy.network,
            "sepolicy.sedbus": sepolicy.sedbus,
        }):
            module = runpy.run_path(os.path.join(SEPOLICY, "gui.py"))

        self.gui = module["SELinuxGui"]()
        self.handlers = builder.connect_signals.call_args[0][0]
        self.glade = ElementTree.parse(os.path.join(SEPOLICY, "sepolicy.glade"))
        self.chooser = self.widgets["add_path_dialog"]

    def emit(self, widget, signal):
        element = self.glade.find(".//object[@id='%s']/signal[@name='%s']" % (widget, signal))
        self.assertIsNotNone(element, "%s is not connected for %s" % (widget, signal))
        return self.handlers[element.get("handler")](self.widgets[widget])

    def test_cancel(self):
        "Verify the Cancel button hides the file chooser"
        for button in ("Import_button", "Export_button", "Browse_button_files"):
            with self.subTest(button=button):
                self.chooser.reset_mock()
                self.emit(button, "clicked")
                self.chooser.show.assert_called_once_with()
                self.emit("cancel_button_filechooser", "clicked")
                self.chooser.hide.assert_called_once_with()

    def test_delete_event(self):
        "Verify closing the file chooser hides it and stops GTK destroying it"
        self.emit("Import_button", "clicked")
        self.assertIs(self.emit("add_path_dialog", "delete-event"), True)
        self.chooser.hide.assert_called_once_with()

    def test_popup_stays(self):
        "Verify the popup under the file chooser survives its dismissal"
        popup = self.widgets["files_popup_window"]
        self.gui.show_popup(popup)
        for widget, signal in (("cancel_button_filechooser", "clicked"),
                               ("add_path_dialog", "delete-event")):
            with self.subTest(widget=widget):
                self.chooser.reset_mock()
                self.emit("Browse_button_files", "clicked")
                self.emit(widget, signal)
                self.chooser.hide.assert_called_once_with()
                popup.hide.assert_not_called()


if __name__ == "__main__":
    unittest.main()
