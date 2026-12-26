# Check that the "Add File Equivalency" dialog of sepolicy gui queues the
# equivalence that was entered: "Path" is the new path and "Equivalence
# Path" the existing one whose labeling it is given, which semanage spells
# "fcontext -a -e EQUIVALENCE_PATH PATH".
#
# Only the handlers behind the dialog are run, on a SELinuxGui object whose
# __init__() was bypassed, so this needs neither a display, D-Bus, setools
# nor an SELinux enabled system.

import importlib.util
import os
import sys
import unittest
from unittest import mock

# Leave no __pycache__ directory behind in the sepolicy package
sys.dont_write_bytecode = True

GUI_PY = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "sepolicy", "gui.py")


def load_gui():
    # gui.py imports GTK, D-Bus, the selinux bindings and sepolicy (which
    # requires setools) at module level. The handlers exercised here use
    # none of them, so provide placeholders while the module is loaded.
    names = ["gi", "gi.repository", "dbus", "selinux",
             "sepolicy", "sepolicy.sedbus", "sepolicy.network", "sepolicy.manpage"]
    with mock.patch.dict(sys.modules, {name: mock.MagicMock() for name in names}):
        spec = importlib.util.spec_from_file_location("sepolicy_gui_under_test", GUI_PY)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
    return module


gui = load_gui()


class ListStore(list):
    """The little of Gtk.ListStore that the handlers use."""

    def append(self, row=None):
        list.append(self, [None, None, None])
        return len(self) - 1

    def set_value(self, iter, column, value):
        self[iter][column] = value


class FileEquivDialogTests(unittest.TestCase):

    def setUp(self):
        # Bypass SELinuxGui.__init__(), which builds the whole window and
        # connects to the org.selinux D-Bus service.
        self.gui = object.__new__(gui.SELinuxGui)
        self.gui.window = mock.Mock()
        self.gui.current_popup = mock.Mock()
        self.gui.update_treestore = []
        self.gui.liststore = ListStore()
        self.gui.cur_dict = {"fcontext-equiv": {}}
        self.gui.modify = False
        # The entry beside the label "Path" ...
        self.gui.file_equiv_source_entry = mock.Mock()
        # ... and the one beside the label "Equivalence Path".
        self.gui.file_equiv_dest_entry = mock.Mock()

    def add_equivalence(self, path, equivalence_path):
        self.gui.file_equiv_source_entry.get_text.return_value = path
        self.gui.file_equiv_dest_entry.get_text.return_value = equivalence_path
        self.gui.update_to_file_equiv()

    def test_add_queues_equivalence_for_path(self):
        "Path is the target and Equivalence Path the substitute"
        self.add_equivalence("/srv/www", "/var/www")
        self.assertEqual(self.gui.cur_dict["fcontext-equiv"],
                         {"/srv/www": {"action": "-a", "src": "/var/www"}})

    def test_add_semanage_command(self):
        "The command sent to semanage is the one of help/file_equiv.txt"
        self.add_equivalence("/srv/www", "/var/www")
        self.assertEqual(self.gui.format_update(), "fcontext -a -e /var/www /srv/www\n")

    def test_delete_semanage_command(self):
        "A deletion names the equivalence, not a file context for the path"
        self.gui.cur_dict["fcontext-equiv"]["/srv/www"] = {"action": "-d", "src": "/var/www"}
        self.assertEqual(self.gui.format_update(), "fcontext -d -e /var/www /srv/www\n")

    def test_add_list_columns(self):
        "The new row has the column order of file_equiv_initialize()"
        self.add_equivalence("/srv/www", "/var/www")
        self.assertEqual(self.gui.liststore,
                         [[self.gui.markup("/srv/www"), self.gui.markup("/var/www"), None]])


if __name__ == "__main__":
    unittest.main()
