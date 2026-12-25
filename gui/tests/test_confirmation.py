# The Yes/No boxes of the GUIs must only let a change through on Yes. GTK,
# selinux and sepolicy are replaced by mocks and all files live in a temporary
# directory: no display, no root and no SELinux enabled system are required.

import os
import sys
import tempfile
import unittest
from unittest import mock

for name in ("gi", "gi.repository", "selinux", "sepolicy",
             "sepolicy.generate", "sepolicy.interface"):
    sys.modules[name] = mock.MagicMock()

# Do not leave a __pycache__ directory behind in gui/
sys.dont_write_bytecode = True
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from gi.repository import Gtk
import selinux
import polgengui
import statusPage

YES = Gtk.ResponseType.YES = -8
NO = Gtk.ResponseType.NO = -9
# A box closed through the window manager or with Escape makes
# gtk_dialog_run() return DELETE_EVENT; a destroyed one makes it return NONE.
DELETE_EVENT = Gtk.ResponseType.DELETE_EVENT = -4
NONE = Gtk.ResponseType.NONE = -1
REFUSALS = (NO, DELETE_EVENT, NONE)

MODES = ("disabled", "permissive", "enforcing")
TYPES = ("minimum", "mls", "targeted")


def answer(*responses):
    "Set the responses of the boxes to come; a box beyond them is an error"
    Gtk.MessageDialog.reset_mock()
    Gtk.MessageDialog.return_value.run.side_effect = responses


def fake_widget():
    "Combo box or check button whose set_active() emits the signal, like GTK"
    widget = mock.Mock(state=None, callbacks=[])

    def set_active(state):
        changed = state != widget.state
        widget.state = state
        for callback in widget.callbacks if changed else []:
            callback(widget)

    widget.set_active.side_effect = set_active
    widget.get_active.side_effect = lambda: widget.state
    widget.connect.side_effect = lambda signal, cb: widget.callbacks.append(cb)
    return widget


class StatusPageTests(unittest.TestCase):

    def open_page(self, mode, type="targeted"):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = tmp.name + "/"
        for i in TYPES:
            os.makedirs(self.dir + i + "/policy")
        with open(self.dir + "config", "w") as fd:
            fd.write("SELINUX=%s\nSELINUXTYPE=%s\n" % (mode, type))

        statusPage.SELINUX_CONFDIRS = (self.dir,)
        statusPage.RELABELFILE = self.dir + ".autorelabel"
        selinux.selinux_path.return_value = self.dir
        selinux.is_selinux_enabled.return_value = 0
        selinux.selinux_getpolicytype.return_value = [0, type]
        selinux.selinux_getenforcemode.return_value = [0, MODES.index(mode) - 1]

        xml = mock.Mock()
        xml.get_object.side_effect = lambda name: fake_widget()
        self.page = statusPage.statusPage(xml)

    def pick(self, name, *responses):
        answer(*responses)
        if name in MODES:
            self.page.enabledOptionMenu.set_active(MODES.index(name))
        else:
            self.page.selinuxTypeOptionMenu.set_active(TYPES.index(name))
        self.assertEqual(Gtk.MessageDialog.call_count, len(responses))

    def assertState(self, mode, type, relabel):
        with open(self.dir + "config") as fd:
            self.assertEqual(fd.read(), "SELINUX=%s\nSELINUXTYPE=%s\n" % (mode, type))
        self.assertEqual(os.path.exists(statusPage.RELABELFILE), relabel)
        self.assertEqual(self.page.enabledOptionMenu.get_active(), MODES.index(mode))
        if type in TYPES:
            self.assertEqual(self.page.selinuxTypeOptionMenu.get_active(), TYPES.index(type))

    def test_change_type(self):
        for response in REFUSALS:
            with self.subTest(response=response):
                self.open_page("enforcing")
                self.pick("mls", response)
                self.assertState("enforcing", "targeted", False)
                self.pick("mls", YES)
                self.assertState("enforcing", "mls", True)
                self.pick("minimum", response)
                self.assertState("enforcing", "mls", True)
                self.pick("targeted")
                self.assertState("enforcing", "targeted", True)

    def test_change_type_not_installed(self):
        for response in REFUSALS:
            with self.subTest(response=response):
                self.open_page("enforcing", "removed")
                self.pick("mls", response)
                self.assertState("enforcing", "removed", False)

    def test_enable(self):
        for response in REFUSALS:
            for mode, other in (("permissive", "enforcing"), ("enforcing", "permissive")):
                with self.subTest(response=response, mode=mode):
                    self.open_page("disabled")
                    self.pick(mode, response)
                    self.assertState("disabled", "targeted", False)
                    self.pick("mls", response)
                    self.assertState("disabled", "targeted", False)
                    self.pick(mode, YES)
                    self.assertState(mode, "targeted", True)
                    self.pick(other, response)
                    self.assertState(mode, "targeted", True)
                    self.pick("disabled")
                    self.assertState("disabled", "targeted", True)

    def test_disable(self):
        for response in REFUSALS:
            for mode, other in (("permissive", "enforcing"), ("enforcing", "permissive")):
                with self.subTest(response=response, mode=mode):
                    self.open_page(mode)
                    self.pick("disabled", response)
                    self.assertState(mode, "targeted", False)
                    self.pick(other)
                    self.assertState(other, "targeted", False)
                    self.pick("disabled", response)
                    self.assertState(other, "targeted", False)
                    self.pick("disabled", YES)
                    self.assertState("disabled", "targeted", False)
                    self.pick(mode)
                    self.assertState(mode, "targeted", False)


class PolgenTests(unittest.TestCase):

    def check(self, types, modules):
        for response in REFUSALS + (YES,):
            with self.subTest(response=response):
                answer(response)
                window = object.__new__(polgengui.childWindow)
                window.name = ""
                window.all_types = types
                window.all_modules = modules
                entry = mock.Mock()
                entry.get_text.return_value = "polgen_test"
                window.on_focus_out_event(entry, None)
                self.assertEqual(Gtk.MessageDialog.call_count, 1)
                self.assertEqual(window.name, "polgen_test" if response == YES else "")
                self.assertEqual(entry.set_text.called, response != YES)

    def test_existing_type(self):
        self.check(["polgen_test"], [])

    def test_existing_module(self):
        self.check([], ["polgen_test"])


if __name__ == "__main__":
    unittest.main()
