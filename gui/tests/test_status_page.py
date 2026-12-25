#!/usr/bin/python3
#
# Regression test for the "System Default Enforcing Mode" menu on the Status
# page.  Stand-ins take the place of GTK and of the selinux bindings, and
# every file lives in a temporary directory, so that no root privileges, no
# display and no SELinux enabled system are required.

import os
import sys
import tempfile
import unittest
from unittest import mock
from xml.etree import ElementTree

GUIDIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# Do not leave a __pycache__ directory behind in gui/
sys.dont_write_bytecode = True
sys.path.insert(0, GUIDIR)

YES = -8
NO = -9

gi = mock.MagicMock()
gi.repository.Gtk.ResponseType.YES = YES
gi.repository.Gtk.ResponseType.NO = NO
selinux = mock.MagicMock()
with mock.patch.dict(sys.modules, {"gi": gi, "gi.repository": gi.repository,
                                   "selinux": selinux}):
    import statusPage

# Keep the messages untranslated whatever catalogues are installed
statusPage._ = str

# What selinux_getenforcemode() reports for each SELINUX= setting
MODES = {"disabled": -1, "permissive": 0, "enforcing": 1}


def mode_menu_rows():
    ui = ElementTree.parse(os.path.join(GUIDIR, "system-config-selinux.ui"))
    model = ui.findtext(".//object[@id='enabledOptionMenu']/property[@name='model']")
    return [col.text.lower() for col in
            ui.findall(".//object[@id='%s']/data/row/col" % model)]


class Widget(mock.MagicMock):
    """Stands in for a combo box or a check button.  Like GTK, set_active()
    runs the connected handler before it returns if the value changed."""

    active = None
    handler = None

    def connect(self, signal, handler):
        self.handler = handler

    def get_active(self):
        return self.active

    def set_active(self, active):
        if active != self.active:
            self.active = active
            if self.handler:
                self.handler(self)


class DefaultModeTests(unittest.TestCase):

    def start(self, mode):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = directory.name + "/"
        self.config = root + "config"
        self.relabel = root + ".autorelabel"
        os.makedirs(root + "targeted/policy")
        with open(self.config, "w") as f:
            f.write("SELINUX=%s\nSELINUXTYPE=targeted\n" % mode)

        selinux.is_selinux_enabled.return_value = mode != "disabled"
        selinux.security_getenforce.return_value = MODES[mode]
        selinux.selinux_getenforcemode.return_value = [0, MODES[mode]]
        selinux.selinux_getpolicytype.return_value = [0, "targeted"]
        selinux.selinux_path.return_value = root
        statusPage.SELINUX_CONFDIRS = (root,)
        statusPage.RELABELFILE = self.relabel

        widgets = {}
        xml = mock.MagicMock()
        xml.get_object = lambda name: widgets.setdefault(name, Widget())
        self.page = statusPage.statusPage(xml)
        self.menu = widgets["enabledOptionMenu"]
        self.rows = mode_menu_rows()

    def choose(self, mode, answer):
        """Select mode in the menu, reply answer; return the questions asked"""
        # Only one answer is on offer: asking twice raises StopIteration
        self.page.verify = mock.Mock(side_effect=[answer])
        self.menu.set_active(self.rows.index(mode))
        return [call[0][0] for call in self.page.verify.call_args_list]

    def check(self, mode, relabel):
        with open(self.config) as f:
            self.assertEqual(f.read(), "SELINUX=%s\nSELINUXTYPE=targeted\n" % mode)
        self.assertEqual(self.menu.get_active(), self.rows.index(mode))
        self.assertEqual(os.path.exists(self.relabel), relabel)

    def test_enable_asks_and_relabels(self):
        for mode in ("permissive", "enforcing"):
            with self.subTest(mode=mode):
                self.start("disabled")
                questions = self.choose(mode, YES)
                self.assertEqual(len(questions), 1)
                self.assertIn("SELinux enabled", questions[0])
                self.check(mode, True)

    def test_enable_declined(self):
        for mode in ("permissive", "enforcing"):
            with self.subTest(mode=mode):
                self.start("disabled")
                self.assertEqual(len(self.choose(mode, NO)), 1)
                self.check("disabled", False)

    def test_disable_asks(self):
        for mode in ("permissive", "enforcing"):
            with self.subTest(mode=mode):
                self.start(mode)
                questions = self.choose("disabled", YES)
                self.assertEqual(len(questions), 1)
                self.assertIn("SELinux disabled", questions[0])
                self.check("disabled", False)

    def test_disable_declined(self):
        for mode in ("permissive", "enforcing"):
            with self.subTest(mode=mode):
                self.start(mode)
                self.assertEqual(len(self.choose("disabled", NO)), 1)
                self.check(mode, False)

    def test_no_question_while_enabled(self):
        self.start("enforcing")
        self.assertEqual(self.choose("permissive", NO), [])
        self.check("permissive", False)
        self.assertEqual(self.choose("enforcing", NO), [])
        self.check("enforcing", False)

    def test_declined_after_accepted(self):
        self.start("disabled")
        self.choose("permissive", YES)
        self.assertEqual(len(self.choose("enforcing", NO)), 1)
        self.check("permissive", True)

        self.start("enforcing")
        self.choose("permissive", YES)
        self.assertEqual(len(self.choose("disabled", NO)), 1)
        self.check("permissive", False)

    def test_back_to_disabled(self):
        self.start("disabled")
        self.choose("permissive", YES)
        self.assertEqual(self.choose("disabled", NO), [])
        self.check("disabled", True)


if __name__ == "__main__":
    unittest.main()
