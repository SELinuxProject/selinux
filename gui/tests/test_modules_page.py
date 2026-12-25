#!/usr/bin/python3
#
# Exercise the parsing of "semodule -lfull" done by the Policy Module page.
# Stand-ins take the place of GTK, of the selinux bindings and of semodule,
# so no display, no root and no policy store are required.

import io
import os
import sys
import unittest
from unittest import mock


class ListStore(mock.MagicMock):
    """Keep the rows that the page puts into its store."""

    def clear(self):
        self.rows = []

    def append(self):
        self.rows.append({})
        return self.rows[-1]

    def set_value(self, row, column, value):
        row[column] = value


gi = mock.MagicMock()
gi.repository.Gtk.ListStore.side_effect = lambda *columns: ListStore()
sys.modules["gi"] = gi
sys.modules["gi.repository"] = gi.repository
sys.modules["selinux"] = mock.MagicMock()
sys.modules["selinux"].selinux_getpolicytype.return_value = (0, "test")

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

import modulesPage

MODULES = [
    ("apache_local", "400", "pp"),
    ("backup_agent", "400", "cil"),
    ("site_permissive", "400", "cil"),
    ("base", "100", "pp"),
]


def load(listing, filter=""):
    def popen(*args, **kwargs):
        return mock.Mock(stdout=io.BytesIO(listing.encode()))

    with mock.patch.object(modulesPage, "Popen", popen):
        page = modulesPage.modulesPage(mock.MagicMock())
        page.load(filter)
    return [(row[0], row[1], row[2]) for row in page.store.rows]


def lfull(*disabled):
    return "".join(
        "%s %-15s %-3s %-8s\n"
        % (priority, name, kind, "disabled" if name in disabled else "")
        for name, priority, kind in MODULES)


class ModulesPageTests(unittest.TestCase):

    def test_all_enabled(self):
        self.assertEqual(load(lfull()), MODULES)

    def test_one_disabled(self):
        for name, priority, kind in MODULES:
            with self.subTest(disabled=name):
                self.assertEqual(load(lfull(name)), MODULES)

    def test_all_disabled(self):
        names = [name for name, priority, kind in MODULES]
        self.assertEqual(load(lfull(*names)), MODULES)

    def test_filter_past_disabled(self):
        self.assertEqual(load(lfull("backup_agent"), "base"), MODULES[3:])

    def test_no_modules(self):
        self.assertEqual(load("No modules.\n"), [])


if __name__ == "__main__":
    unittest.main()
