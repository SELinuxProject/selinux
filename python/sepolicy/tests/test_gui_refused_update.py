#
# Check what "sepolicy gui" does with the pending changes once the org.selinux
# D-Bus service has accepted or refused an update. gui.py is loaded from the
# source tree with placeholders for everything it imports (PyGObject,
# dbus-python, the selinux bindings and sepolicy, which requires setools), so
# this needs neither a display, a system bus nor an SELinux enabled system.

import importlib.util
import os
import sys
import unittest
from unittest import mock

# Do not leave a __pycache__ behind in the source tree.
sys.dont_write_bytecode = True

GUI_PY = os.path.join(os.path.dirname(os.path.abspath(__file__)), os.pardir, "sepolicy", "gui.py")

UPDATE = "login -m -s user_u -r s0-s0:c0.c3 bob\n"
REFUSAL = "MLS range s0-s0:c0.c3 for Unix user bob exceeds allowed range s0 for SELinux user user_u"


class DBusException(Exception):
    pass


def load_gui():
    placeholders = {}
    for name in ("gi", "gi.repository", "dbus", "selinux", "sepolicy",
                 "sepolicy.sedbus", "sepolicy.network", "sepolicy.manpage"):
        placeholders[name] = mock.MagicMock()
    placeholders["dbus"].exceptions.DBusException = DBusException
    spec = importlib.util.spec_from_file_location("sepolicy_gui", GUI_PY)
    module = importlib.util.module_from_spec(spec)
    with mock.patch.dict(sys.modules, placeholders):
        spec.loader.exec_module(module)
    return module


gui = load_gui()


class UpdateTheSystemTests(unittest.TestCase):

    def setUp(self):
        # Only the state update_the_system() works on, no window
        self.gui = gui.SELinuxGui.__new__(gui.SELinuxGui)
        self.gui.dbus = mock.Mock()
        self.gui.close_popup = mock.Mock()
        self.gui.wait_mouse = mock.Mock()
        self.gui.ready_mouse = mock.Mock()
        self.gui.error = mock.Mock()
        self.gui.update_treestore = []
        self.gui.init_cur()
        self.gui.cur_dict["login"]["bob"] = {"action": "-m", "seuser": "user_u", "range": "s0-s0:c0.c3"}

    def test_accepted_update_is_no_longer_pending(self):
        "Verify an update the service accepted is dropped from the pending changes"
        self.gui.update_the_system()
        self.gui.dbus.semanage.assert_called_once_with(UPDATE)
        self.gui.error.assert_not_called()
        self.assertFalse(self.gui.modified())
        self.gui.ready_mouse.assert_called_once_with()

    def test_refused_update_is_reported_and_stays_pending(self):
        "Verify an update the service refused is reported and left pending"
        self.gui.dbus.semanage.side_effect = DBusException(REFUSAL)
        self.gui.update_the_system()
        self.gui.dbus.semanage.assert_called_once_with(UPDATE)
        self.gui.error.assert_called_once_with(REFUSAL)
        self.assertTrue(self.gui.modified())
        self.assertEqual(self.gui.format_update(), UPDATE)
        self.gui.ready_mouse.assert_called_once_with()


if __name__ == "__main__":
    unittest.main()
