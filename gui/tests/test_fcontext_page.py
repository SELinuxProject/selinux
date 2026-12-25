"""Check that the File Labeling page gives file specifications to semanage
as they are.

The page also lists the rules that genhomedircon writes for home directories,
so a file specification can hold what the home directory of an account holds.
The commands were put together as text for a shell, between single quotes.

Gtk, seobject and semanage itself are replaced, so the test needs none of
them: semanage is a script that records its arguments.
"""
import json
import os
import shutil
import sys
import tempfile
import types
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))

SEMANAGE = """#!%s
import json, sys
with open(%r, "w") as f:
    json.dump(sys.argv[1:], f)
"""


def load_page():
    "Import fcontextPage.py of this tree with stand-ins for what it imports"
    sys.dont_write_bytecode = True
    gi = types.ModuleType("gi")
    gi.repository = types.ModuleType("gi.repository")
    gi.repository.GObject = gi.repository.Gtk = mock.MagicMock()
    seobject = types.ModuleType("seobject")
    seobject.file_type_str_to_option = {"all files": "a", "regular file": "f"}
    base = types.ModuleType("semanagePage")
    base.semanagePage = object
    base.__all__ = ["semanagePage"]
    sys.modules.update({"gi": gi, "gi.repository": gi.repository,
                        "seobject": seobject, "semanagePage": base})
    sys.path.insert(0, os.path.join(HERE, ".."))
    import fcontextPage
    return fcontextPage


class FcontextPageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.module = load_page()

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.log = os.path.join(self.dir, "log")
        self.marker = os.path.join(self.dir, "marker")
        # as genhomedircon writes it for a home directory with quotes in it
        self.fspec = "/home/m';touch '%s';'/mallory/.+" % self.marker
        semanage = os.path.join(self.dir, "semanage")
        with open(semanage, "w") as f:
            f.write(SEMANAGE % (sys.executable, self.log))
        os.chmod(semanage, 0o755)
        self.path = os.environ["PATH"]
        os.environ["PATH"] = self.dir + os.pathsep + self.path

    def tearDown(self):
        os.environ["PATH"] = self.path
        shutil.rmtree(self.dir)

    def page(self):
        "A page whose selected row and whose dialog hold the specification"
        page = mock.MagicMock()
        store = mock.MagicMock()
        store.get_value.side_effect = lambda it, column: {
            self.module.SPEC_COL: self.fspec,
            self.module.FTYPE_COL: "all files"}[column]
        page.view.get_selection().get_selected.return_value = (store, 0)
        page.fcontextEntry.get_text.return_value = self.fspec
        page.fcontextTypeEntry.get_text.return_value = "user_home_t"
        page.fcontextMLSEntry.get_text.return_value = "s0"
        page.fcontextFileTypeCombo.get_model().get_value.return_value = \
            "regular file"
        return page

    def arguments(self):
        "Return the arguments that semanage was run with, once"
        with open(self.log) as f:
            arguments = json.load(f)
        os.unlink(self.log)
        self.assertFalse(os.path.exists(self.marker))
        return arguments

    def test_delete(self):
        "Verify that Delete runs semanage with the specification of the row"
        page = self.page()
        self.module.fcontextPage.delete(page)
        self.assertEqual(self.arguments(),
                         ["fcontext", "-d", "-f", "a", "--", self.fspec])
        page.error.assert_not_called()

    def test_modify(self):
        "Verify that Properties runs semanage with the specification of the dialog"
        page = self.page()
        self.module.fcontextPage.modify(page)
        self.assertEqual(self.arguments(),
                         ["fcontext", "-m", "-t", "user_home_t", "-r", "s0",
                          "-f", "f", "--", self.fspec])
        page.error.assert_not_called()

    def test_add(self):
        "Verify that Add runs semanage with the specification of the dialog"
        page = self.page()
        self.module.fcontextPage.add(page)
        self.assertEqual(self.arguments(),
                         ["fcontext", "-a", "-t", "user_home_t", "-r", "s0",
                          "-f", "f", "--", self.fspec])
        page.error.assert_not_called()

    def test_failure(self):
        "Verify that the messages of a failed semanage are shown"
        with open(os.path.join(self.dir, "semanage"), "w") as f:
            f.write("#!/bin/sh\necho 'ValueError: no such rule' >&2\nexit 1\n")
        page = self.page()
        self.module.fcontextPage.delete(page)
        page.error.assert_called_once_with("ValueError: no such rule")

    def test_level(self):
        "Verify that the level of a rule is taken whole, with its categories"
        for level in ("s0", "s0:c1,c2", "s15:c0.c1023", "s0-s15:c0.c1023",
                      "s0:c1-s15:c0.c1023"):
            con = self.module.context("etc_t:" + level)
            self.assertEqual((con.type, con.mls), ("etc_t", level))
            self.assertEqual(str(con), "etc_t:" + level)
        con = self.module.context("<<None>>")
        self.assertEqual((con.type, con.mls), ("<<None>>", "s0"))

    def test_properties_level(self):
        "Verify that Properties opens with the whole level of the row"
        page = self.page()
        store = page.view.get_selection().get_selected.return_value[0]
        store.get_value.side_effect = lambda it, column: {
            self.module.SPEC_COL: "/srv/data(/.*)?",
            self.module.TYPE_COL: "var_t:s0:c1,c2",
            self.module.FTYPE_COL: "all files"}[column]
        page.fcontextFileTypeCombo.get_model().get_iter_first.return_value = None
        self.module.fcontextPage.dialogInit(page)
        page.fcontextTypeEntry.set_text.assert_called_once_with("var_t")
        page.fcontextMLSEntry.set_text.assert_called_once_with("s0:c1,c2")


if __name__ == "__main__":
    unittest.main()
