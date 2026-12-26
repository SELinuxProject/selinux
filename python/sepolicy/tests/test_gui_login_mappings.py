#!/usr/bin/python3
#
# Check that the Users page of "sepolicy gui" lists the login mappings that
# are in effect once changes were applied, and not the ones that sepolicy
# cached before. A stale list is what the Modify dialog is filled from, so a
# later change of the range alone would bring the old SELinux user back.
#
# This needs neither a display, the org.selinux D-Bus service nor an SELinux
# enabled system: the widgets are placeholders and the mappings are read from
# a throw-away seusers file.

import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

import selinux

# Test the sepolicy module of the source tree, without leaving files there
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
sys.dont_write_bytecode = True

# Only the logic of the GUI is exercised, so PyGObject and dbus-python are
# replaced with placeholders, whether they are installed or not.
gi = mock.MagicMock()
sys.modules["gi"] = gi
sys.modules["gi.repository"] = gi.repository
dbus = mock.MagicMock()
dbus.exceptions.DBusException = type("DBusException", (Exception,), {})
sys.modules["dbus"] = dbus
sys.modules["dbus.service"] = dbus.service
sys.modules["dbus.mainloop"] = dbus.mainloop
sys.modules["dbus.mainloop.glib"] = dbus.mainloop.glib

# sepolicy imports setools at module level, but reading the login mappings
# does not use it. Provide placeholders when setools is not available, e.g.
# in CI.
try:
    import setools  # noqa: F401
except ImportError:
    setools = mock.MagicMock()
    sys.modules["setools"] = setools
    for name in ("boolquery", "portconquery", "policyrep", "objclassquery", "rbacrulequery",
                 "rolequery", "terulequery", "typeattrquery", "typequery", "userquery"):
        sys.modules["setools." + name] = getattr(setools, name)

import sepolicy
import sepolicy.gui

# No events are ever pending for SELinuxGui.idle_func()
sepolicy.gui.Gtk.events_pending.return_value = False


class FakeListStore(object):
    """The part of Gtk.ListStore that SELinuxGui.login_initialize() uses"""

    def __init__(self):
        self.rows = []

    def clear(self):
        self.rows = []

    def append(self):
        self.rows.append({})
        return len(self.rows) - 1

    def set_value(self, iter, column, value):
        self.rows[iter][column] = value

    def logins(self):
        return [(row[0], row[1], row[2]) for row in self.rows]


class FakeSELinuxDBus(object):
    """Stands in for the org.selinux service: applies "login -m" to seusers"""

    def __init__(self, seusers):
        self.seusers = seusers

    def customized(self):
        return ""

    def semanage(self, buf):
        with open(self.seusers) as fd:
            mappings = [line.strip().split(":", 2) for line in fd]
        for command in buf.splitlines():
            # login -m -s SEUSER -r RANGE NAME
            rec = command.split()
            for mapping in mappings:
                if mapping[0] == rec[6]:
                    mapping[1] = rec[3]
                    mapping[2] = rec[5]
        with open(self.seusers, "w") as fd:
            for mapping in mappings:
                fd.write(":".join(mapping) + "\n")


class FakeSELinuxGui(sepolicy.gui.SELinuxGui):
    """SELinuxGui without its window, on the Users page"""

    def __init__(self, seusers):
        self.dbus = FakeSELinuxDBus(seusers)
        self.login_liststore = FakeListStore()
        self.update_treestore = []
        # No application is selected on the Users page
        self.completion_entry.get_text.return_value = ""
        self.opage = sepolicy.gui.LOGIN_PAGE
        self.init_cur()

    def __getattr__(self, name):
        # Every other widget is a placeholder
        widget = mock.MagicMock()
        setattr(self, name, widget)
        return widget

    def modify_login_and_apply(self, name, seuser, mls_range):
        """Modify dialog, Update and Apply"""
        self.cur_dict["login"][name] = {"action": "-m", "seuser": seuser, "range": mls_range}
        self.update = True
        self.apply_changes_button_press()


class LoginMappingsTests(unittest.TestCase):

    def setUp(self):
        self.tmpdir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmpdir)
        seusers = os.path.join(self.tmpdir, "seusers")
        with open(seusers, "w") as fd:
            fd.write("__default__:unconfined_u:s0-s0:c0.c1023\n")
            fd.write("bob:unconfined_u:s0-s0:c0.c1023\n")

        # SELinuxGui.reinit() also reads the file contexts of the installed
        # policy, which are of no interest here
        for target, attribute, value in ((selinux, "selinux_usersconf_path", seusers),
                                         (sepolicy, "get_fcdict", {}),
                                         (sepolicy, "get_local_file_paths", [])):
            patcher = mock.patch.object(target, attribute, return_value=value)
            patcher.start()
            self.addCleanup(patcher.stop)

        # Do not hand cached values to the next test
        sepolicy.reinit()
        self.addCleanup(sepolicy.reinit)
        self.gui = FakeSELinuxGui(seusers)

    def test_users_page_after_apply(self):
        "Verify that the Users page lists a login mapping as it is after Apply"
        self.gui.login_initialize()
        self.assertIn(("bob", "unconfined_u", "s0-s0:c0.c1023"), self.gui.login_liststore.logins())

        self.gui.modify_login_and_apply("bob", "staff_u", "s0-s0:c0.c1023")

        # Another page was looked at, then Users again: show_users_page()
        self.gui.login_initialize()
        self.assertIn(("bob", "staff_u", "s0-s0:c0.c1023"), self.gui.login_liststore.logins())
        self.assertNotIn(("bob", "unconfined_u", "s0-s0:c0.c1023"), self.gui.login_liststore.logins())

    def test_show_modified_only_after_apply(self):
        "Verify that the list filled again when Apply resets the filters is the one after Apply"
        self.gui.login_initialize()
        self.assertIn(("bob", "unconfined_u", "s0-s0:c0.c1023"), self.gui.login_liststore.logins())

        # With "Show modified only" ticked, clear_filters() unticks it and its
        # "toggled" handler fills the list again
        checkbutton = self.gui.show_modified_only
        checkbutton.get_active.return_value = False
        checkbutton.set_active.side_effect = lambda active: self.gui.on_show_modified_only(checkbutton)

        self.gui.modify_login_and_apply("bob", "staff_u", "s0-s0:c0.c1023")

        self.assertIn(("bob", "staff_u", "s0-s0:c0.c1023"), self.gui.login_liststore.logins())
        self.assertNotIn(("bob", "unconfined_u", "s0-s0:c0.c1023"), self.gui.login_liststore.logins())


if __name__ == "__main__":
    unittest.main()
