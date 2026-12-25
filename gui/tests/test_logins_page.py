# Open the Add and Properties dialogs of the User Mapping page one after the
# other and look at the SELinux user that ends up in the semanage command.
# Nothing here touches a real GTK, a display, seobject or the policy store.

import os
import sys
import types
import unittest
from unittest.mock import MagicMock, patch

OK, CANCEL = -5, -6


class ListStore:
    """Each row is a dict, and that same dict is handed out as its iterator."""

    def __init__(self, *column_types):
        self.rows = []

    def set_sort_column_id(self, column, order):
        pass

    def clear(self):
        self.rows = []

    def append(self):
        self.rows.append({})
        return self.rows[-1]

    def set_value(self, row, column, value):
        row[column] = value

    def get_value(self, row, column):
        return row[column]

    def get_iter_first(self):
        return self.rows[0] if self.rows else None

    def iter_next(self, row):
        index = [id(r) for r in self.rows].index(id(row)) + 1
        return self.rows[index] if index < len(self.rows) else None


class Widget:

    def __getattr__(self, name):
        return MagicMock()


class Entry(Widget):
    text = ""

    def set_text(self, text):
        self.text = text

    def get_text(self):
        return self.text


class ComboBoxText(Widget):
    model = None
    active = None

    def set_model(self, model):
        self.model = model
        self.active = None

    def get_model(self):
        return self.model

    def append_text(self, text):
        self.model.set_value(self.model.append(), 0, text)

    def set_active_iter(self, row):
        self.active = row

    def get_active_iter(self):
        return self.active


class TreeView(Widget):
    """Plays the part of its GtkTreeSelection as well."""
    model = None
    selected = None

    def set_model(self, model):
        self.model = model

    def get_selection(self):
        return self

    def get_selected(self):
        return self.model, self.selected


Gtk = MagicMock()
Gtk.ListStore = ListStore
Gtk.ResponseType = types.SimpleNamespace(OK=OK, CANCEL=CANCEL)
Gtk.events_pending = lambda: False
sys.modules["gi"] = MagicMock()
sys.modules["gi.repository"] = MagicMock(Gtk=Gtk)
seobject = sys.modules["seobject"] = MagicMock()
seobject.translate = lambda raw: raw

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import loginsPage


class LoginsDialogTests(unittest.TestCase):

    def setUp(self):
        self.users = dict.fromkeys(["staff_u", "sysadm_u", "system_u", "user_u"])
        seobject.seluserRecords().get_all = lambda locallist: self.users
        seobject.loginRecords().get_all = lambda locallist: {
            "__default__": ("user_u", "s0"),
            "daemon": ("system_u", "s0"),
            "newcomer": ("new_u", "s0"),
            "root": ("sysadm_u", "s0"),
        }

        self.view = TreeView()
        self.dialog = MagicMock()
        self.name = Entry()
        self.combo = ComboBoxText()
        widgets = {
            "mainWindow": Widget(),
            "loginsFilterEntry": Entry(),
            "loginsView": self.view,
            "loginsDialog": self.dialog,
            "loginsNameEntry": self.name,
            "loginsSelinuxUserCombo": self.combo,
            "loginsMLSEntry": Entry(),
        }
        self.page = loginsPage.loginsPage(MagicMock(get_object=widgets.__getitem__))

        patcher = patch.object(loginsPage, "getstatusoutput", return_value=(0, ""))
        self.semanage = patcher.start()
        self.addCleanup(patcher.stop)

    def properties(self, login, response):
        """Show the Properties of login and close them with every field as found."""
        self.view.selected = next(r for r in self.view.model.rows if r[0] == login)
        self.dialog.run = lambda: response
        self.page.propertiesDialog()

    def add(self, login):
        """Show Add, fill in nothing but the login name, and confirm."""
        def run():
            self.name.set_text(login)
            return OK
        self.dialog.run = run
        self.page.addDialog()

    def offered(self):
        return [r[0] for r in self.combo.model.rows]

    def test_add_defaults_to_user_u(self):
        self.add("alice")
        self.semanage.assert_called_once_with("semanage login -a -s user_u -r s0 alice")

    def test_add_after_properties_defaults_to_user_u(self):
        self.properties("root", CANCEL)
        self.add("bob")
        self.semanage.assert_called_once_with("semanage login -a -s user_u -r s0 bob")

    def test_properties_keeps_system_u(self):
        self.properties("root", CANCEL)
        self.properties("daemon", OK)
        self.semanage.assert_called_once_with("semanage login -m -s system_u -r s0 daemon")

    def test_system_u_is_not_offered_for_other_logins(self):
        self.properties("daemon", CANCEL)
        self.add("bob")
        self.assertEqual(self.offered(), ["staff_u", "sysadm_u", "user_u"])
        self.semanage.assert_called_once_with("semanage login -a -s user_u -r s0 bob")

    def test_properties_keeps_user_created_later(self):
        self.properties("root", CANCEL)
        self.users["new_u"] = None
        self.properties("newcomer", OK)
        self.assertEqual(self.offered(), ["new_u", "staff_u", "sysadm_u", "user_u"])
        self.semanage.assert_called_once_with("semanage login -m -s new_u -r s0 newcomer")

    def test_add_selects_nothing_without_user_u(self):
        del self.users["user_u"]
        self.properties("root", CANCEL)
        self.dialog.run = lambda: CANCEL
        self.page.addDialog()
        self.assertIsNone(self.combo.get_active_iter())


if __name__ == "__main__":
    unittest.main()
