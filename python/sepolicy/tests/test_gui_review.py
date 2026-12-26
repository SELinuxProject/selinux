"""Tests for the window of sepolicy gui that reviews the pending changes.

The window lists the changes queued in SELinuxGui.cur_dict, one top level row
each, and "To reset an item, uncheck the checkbox": revert_data() has to drop
exactly the changes whose row was unchecked.

No display, system bus or policy is needed: PyGObject, dbus-python and setools
are replaced by mocks and the tree store by the model below.
"""
import os
import sys
import unittest
from unittest import mock

# test the sepolicy package of the source tree, and leave no __pycache__ in it
sys.dont_write_bytecode = True
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

STAND_INS = ["gi", "gi.repository", "dbus", "dbus.service", "dbus.mainloop", "dbus.mainloop.glib", "setools"]
STAND_INS += ["setools." + name for name in (
    "boolquery", "objclassquery", "policyrep", "portconquery", "rbacrulequery",
    "rolequery", "terulequery", "typeattrquery", "typequery", "userquery")]

try:
    with mock.patch.dict(sys.modules, dict((name, mock.MagicMock()) for name in STAND_INS)):
        import sepolicy.gui as gui
    unavailable = None
except ImportError as e:
    unavailable = "sepolicy.gui cannot be imported: %s" % e

# One pending change of each kind that update_gui() lists and two ports, with
# the keys and values that on_save_delete_clicked() stores in cur_dict.
PENDING = [
    ("fcontext", ("/srv/www(/.*)?", "a"), {"action": "-d", "type": "httpd_sys_content_t"}),
    ("fcontext-equiv", "/srv/mirror", {"action": "-d", "src": "/var/www"}),
    ("port", ("8443", "tcp"), {"action": "-d", "type": "http_port_t"}),
    ("port", ("8444", "tcp"), {"action": "-d", "type": "http_port_t"}),
    ("login", "alice", {"action": "-d", "login": "alice", "seuser": "user_u", "range": "s0"}),
    ("user", "webadm_u", {"action": "-d", "role": "webadm_r", "range": "s0"}),
]
CHANGES = [(kind, key) for kind, key, values in PENDING]


class Row(object):
    """A row of a tree store: the values of its columns and its child rows"""

    def __init__(self):
        self.values = {}
        self.children = []

    def __getitem__(self, column):
        return self.values.get(column)

    def __setitem__(self, column, value):
        self.values[column] = value


class TreeStore(object):
    """What gui.py uses of Gtk.TreeStore. As there, iterating over the store
    and indexing it give the top level rows in the order they were appended."""

    def __init__(self):
        self.rows = []

    def clear(self):
        del self.rows[:]

    def append(self, parent=None):
        row = Row()
        (self.rows if parent is None else parent.children).append(row)
        return row

    def set_value(self, row, column, value):
        row[column] = value

    def __iter__(self):
        return iter(self.rows)

    def __getitem__(self, path):
        return self.rows[int(path)]

    def __len__(self):
        return len(self.rows)


@unittest.skipIf(unavailable, unavailable)
class ReviewWindowTests(unittest.TestCase):

    def review(self):
        """Queue PENDING and open the review window, as the Update button does"""
        window = gui.SELinuxGui.__new__(gui.SELinuxGui)
        window.application = "httpd_t"
        window.update_window = mock.Mock()
        window.update_treestore = TreeStore()
        window.init_cur()
        for kind, key, values in PENDING:
            window.cur_dict[kind][key] = dict(values)
        window.update_gui()
        return window

    def uncheck(self, window, change):
        """Uncheck the row that shows change: its first child row names the
        path, port, login or user the change is about"""
        kind, key = change
        name = key if isinstance(key, str) else key[0]
        rows = [number for number, row in enumerate(window.update_treestore)
                if row.children[0][1].endswith(": " + name)]
        self.assertEqual(len(rows), 1, "rows of the review window that show %s %s" % change)
        self.assertTrue(window.update_treestore[rows[0]][0], "every row starts checked")
        window.on_toggle_update(None, str(rows[0]), window.update_treestore)

    def pending(self, window):
        return sorted(((kind, key) for kind in window.cur_dict for key in window.cur_dict[kind]), key=repr)

    def expected(self, *dropped):
        return sorted((change for change in CHANGES if change not in dropped), key=repr)

    def test_file_class_of_addition(self):
        """update_to_files() queues a rule with the name of the file class,
        on_save_delete_clicked() with its letter: both are shown by name"""
        window = gui.SELinuxGui.__new__(gui.SELinuxGui)
        window.application = "httpd_t"
        window.update_window = mock.Mock()
        window.update_treestore = TreeStore()
        window.init_cur()
        directory = gui.sepolicy.file_type_str["d"]
        window.cur_dict["fcontext"][("/srv/app(/.*)?", directory)] = {"action": "-a", "type": "httpd_sys_content_t"}
        window.cur_dict["fcontext"][("/srv/old(/.*)?", "d")] = {"action": "-d", "type": "httpd_sys_content_t"}
        window.update_gui()
        shown = sorted(row.children[1][1] for row in window.update_treestore)
        self.assertEqual(shown, ["File class: %s" % directory] * 2)

    def test_one_row_per_change(self):
        window = self.review()
        self.assertEqual(len(window.update_treestore), len(PENDING))

    def test_all_checked(self):
        window = self.review()
        window.revert_data()
        self.assertEqual(self.pending(window), self.expected())

    def test_one_unchecked(self):
        for change in CHANGES:
            with self.subTest(unchecked=change):
                window = self.review()
                self.uncheck(window, change)
                window.revert_data()
                self.assertEqual(self.pending(window), self.expected(change))

    def test_several_unchecked(self):
        window = self.review()
        unchecked = [("port", ("8443", "tcp")), ("login", "alice"), ("fcontext-equiv", "/srv/mirror")]
        for change in unchecked:
            self.uncheck(window, change)
        window.revert_data()
        self.assertEqual(self.pending(window), self.expected(*unchecked))

    def test_all_unchecked(self):
        window = self.review()
        for change in CHANGES:
            self.uncheck(window, change)
        window.revert_data()
        self.assertEqual(self.pending(window), [])


if __name__ == "__main__":
    unittest.main()
