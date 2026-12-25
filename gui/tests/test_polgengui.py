#!/usr/bin/python3
#
# Check that selinux-polgengui generates a policy only from the pages its
# wizard shows for the selected policy type. The widgets of the other pages
# keep what was entered for a previously selected type, and none of it may
# end up in the new policy.
#
# polgengui.py builds its widgets when it is imported and needs PyGObject,
# a display and sepolicy (which requires setools and an installed policy).
# State-only stand-ins take their place here, so that the test needs none
# of them, e.g. in CI; polgengui.py itself is the one from this tree.

import os
import sys
import types
import unittest
from unittest import mock


class FakeListStore:
    """Gtk.ListStore: rows are addressed by their position, starting at 1."""

    def __init__(self, *column_types):
        self.rows = []

    def append(self):
        self.rows.append({})
        return len(self.rows)

    def set_value(self, iter, column, value):
        self.rows[iter - 1][column] = value

    def get_value(self, iter, column):
        return self.rows[iter - 1][column]

    def get_iter_first(self):
        return self.iter_next(0)

    def iter_next(self, iter):
        return iter + 1 if iter < len(self.rows) else None

    def set_sort_column_id(self, column, order):
        pass


class FakeWidget:
    """Any widget of polgen.ui, and the Gtk.TreeSelection of a tree view.

    Keeps text, check mark, model and selected rows; the rest is ignored.
    """

    def __init__(self):
        self.text = ""
        self.active = False
        self.model = None
        self.selected = []

    def __getattr__(self, name):
        return lambda *args, **kwargs: None

    def get_text(self):
        return self.text

    def set_text(self, text):
        self.text = text

    def get_active(self):
        return self.active

    def set_active(self, active):
        self.active = active

    def set_model(self, model):
        self.model = model

    def get_selection(self):
        return self

    def select_iter(self, iter):
        self.selected.append(iter)

    def get_selected(self):
        return self.model, self.selected[0] if self.selected else None

    def selected_foreach(self, func, data):
        for iter in self.selected:
            func(self.model, None, iter, data)


class FakeBuilder:
    """Gtk.Builder: hands out one widget per name without loading a file."""

    def __init__(self):
        self.objects = {}

    def __getattr__(self, name):
        return lambda *args, **kwargs: None

    def get_object(self, name):
        return self.objects.setdefault(name, FakeWidget())


class FakePolicy:
    """sepolicy.generate.policy: keeps what the wizard passes on to it."""

    generated = None

    def __init__(self, name, type):
        self.name = name
        self.type = type
        self.roles = []
        self.transition_domains = []
        self.in_tcp = self.in_udp = self.out_tcp = self.out_udp = None
        self.files = []
        self.dirs = []

    def __getattr__(self, name):
        return lambda *args, **kwargs: None

    def set_admin_roles(self, roles):
        self.roles = roles

    def set_transition_domains(self, transition_domains):
        self.transition_domains = transition_domains

    def set_in_tcp(self, all, reserved, unreserved, ports):
        self.in_tcp = [all, reserved, unreserved, ports]

    def set_in_udp(self, all, reserved, unreserved, ports):
        self.in_udp = [all, reserved, unreserved, ports]

    def set_out_tcp(self, all, ports):
        self.out_tcp = [all, ports]

    def set_out_udp(self, all, ports):
        self.out_udp = [all, ports]

    def add_file(self, file):
        self.files.append(file)

    def add_dir(self, file):
        self.dirs.append(file)

    def generate(self, outputdir):
        FakePolicy.generated = self
        return ""


def fake_gi():
    gi = types.ModuleType("gi")
    gi.require_version = lambda *args: None
    gi.repository = types.ModuleType("gi.repository")
    gi.repository.Gtk = mock.MagicMock()
    gi.repository.Gtk.Builder = FakeBuilder
    gi.repository.Gtk.ListStore = FakeListStore
    gi.repository.GObject = mock.MagicMock()
    return {"gi": gi, "gi.repository": gi.repository}


def fake_sepolicy():
    generate = types.ModuleType("sepolicy.generate")
    # The policy types of python/sepolicy/sepolicy/generate.py
    generate.DAEMON = 0
    generate.DBUS = 1
    generate.INETD = 2
    generate.CGI = 3
    generate.SANDBOX = 4
    generate.USER = 5
    generate.EUSER = 6
    generate.TUSER = 7
    generate.XUSER = 8
    generate.LUSER = 9
    generate.AUSER = 10
    generate.RUSER = 11
    generate.APPLICATIONS = [generate.DAEMON, generate.DBUS, generate.INETD, generate.USER, generate.CGI]
    generate.USERS = [generate.XUSER, generate.TUSER, generate.LUSER, generate.AUSER, generate.RUSER]
    generate.get_all_types = lambda: []
    generate.get_all_roles = lambda: ["staff_r", "sysadm_r"]
    generate.get_all_users = lambda: ["staff_u", "user_u"]
    generate.policy = FakePolicy

    interface = types.ModuleType("sepolicy.interface")
    interface.get_user = lambda: ["mozilla", "ssh"]
    interface.get_admin = lambda: ["apache"]

    sepolicy = types.ModuleType("sepolicy")
    sepolicy.generate = generate
    sepolicy.interface = interface
    return {"sepolicy": sepolicy, "sepolicy.generate": generate, "sepolicy.interface": interface}


# Do not leave a __pycache__ directory behind in gui/
sys.dont_write_bytecode = True
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), os.pardir))
sys.modules.update(fake_gi())
sys.modules.update(fake_sepolicy())

import polgengui

generate = polgengui.sepolicy.generate

RADIOBUTTONS = {
    generate.DAEMON: "init_radiobutton",
    generate.DBUS: "dbus_radiobutton",
    generate.INETD: "inetd_radiobutton",
    generate.CGI: "cgi_radiobutton",
    generate.SANDBOX: "sandbox_radiobutton",
    generate.USER: "user_radiobutton",
    generate.EUSER: "existing_user_radiobutton",
    generate.TUSER: "terminal_user_radiobutton",
    generate.XUSER: "xwindows_user_radiobutton",
    generate.LUSER: "login_user_radiobutton",
    generate.AUSER: "admin_user_radiobutton",
    generate.RUSER: "root_user_radiobutton",
}


class HiddenPagesTests(unittest.TestCase):

    def setUp(self):
        # Every test starts the wizard anew.
        polgengui.xml.objects.clear()
        polgengui.get_all_modules = lambda: []
        self.wizard = polgengui.childWindow()
        self.wizard.setupScreen()
        self.wizard.info = lambda message: None
        self.wizard.error = self.fail
        self.wizard.name_entry.set_text("clerk")
        self.wizard.exec_entry.set_text("/usr/bin/clerk")
        self.wizard.existing_user_treeview.get_selection().select_iter(1)
        FakePolicy.generated = None

    def select(self, treeview, value):
        store = treeview.model
        for iter in range(1, len(store.rows) + 1):
            if store.get_value(iter, 0) == value:
                treeview.get_selection().select_iter(iter)
                return
        self.fail("no row %s" % value)

    def fill_in_every_page(self):
        """What may be left on the pages after policies of other types."""
        wizard = self.wizard
        self.select(wizard.role_treeview, "sysadm")
        self.select(wizard.transition_treeview, "ssh")
        wizard.in_tcp_all_checkbutton.set_active(True)
        wizard.in_udp_entry.set_text("53")
        wizard.out_tcp_entry.set_text("443")
        wizard.out_udp_all_checkbutton.set_active(True)
        for path, kind in [("/etc/clerk.conf", polgengui.FILE), ("/var/lib/clerk", polgengui.DIR)]:
            iter = wizard.store.append()
            wizard.store.set_value(iter, 0, path)
            wizard.store.set_value(iter, 1, kind)

    def generate(self, policy_type):
        for radiobutton in RADIOBUTTONS.values():
            getattr(self.wizard, radiobutton).set_active(False)
        getattr(self.wizard, RADIOBUTTONS[policy_type]).set_active(True)
        self.assertEqual(self.wizard.get_type(), policy_type)
        self.wizard.generate_policy()
        policy = FakePolicy.generated
        self.assertIsNotNone(policy)
        self.assertEqual(policy.type, policy_type)
        return policy

    def test_user_role_without_roles_page(self):
        "Roles selected for an Admin User Role are not given to a User Role"
        self.assertNotIn(self.wizard.ROLE_PAGE, self.wizard.pages[generate.LUSER])
        self.select(self.wizard.role_treeview, "sysadm")
        self.assertEqual(self.generate(generate.LUSER).roles, [])

    def test_admin_user_role_with_roles_page(self):
        "Roles selected for an Admin User Role are given to it"
        self.assertIn(self.wizard.ROLE_PAGE, self.wizard.pages[generate.AUSER])
        self.select(self.wizard.role_treeview, "sysadm")
        self.assertEqual(self.generate(generate.AUSER).roles, ["sysadm"])

    def test_only_pages_of_the_selected_type(self):
        "Every policy type uses the input of the pages it shows, and no other"
        self.fill_in_every_page()
        for policy_type in sorted(RADIOBUTTONS):
            with self.subTest(policy_type=policy_type):
                wizard = self.wizard
                pages = wizard.pages[policy_type]
                policy = self.generate(policy_type)
                self.assertEqual(policy.roles,
                                 ["sysadm"] if wizard.ROLE_PAGE in pages else [])
                self.assertEqual(policy.transition_domains,
                                 ["ssh"] if wizard.TRANSITION_PAGE in pages else [])
                self.assertEqual(policy.in_tcp,
                                 [True, False, False, ""] if wizard.IN_NET_PAGE in pages else None)
                self.assertEqual(policy.in_udp,
                                 [False, False, False, "53"] if wizard.IN_NET_PAGE in pages else None)
                self.assertEqual(policy.out_tcp,
                                 [False, "443"] if wizard.OUT_NET_PAGE in pages else None)
                self.assertEqual(policy.out_udp,
                                 [True, ""] if wizard.OUT_NET_PAGE in pages else None)
                self.assertEqual(policy.files,
                                 ["/etc/clerk.conf"] if wizard.FILES_PAGE in pages else [])
                self.assertEqual(policy.dirs,
                                 ["/var/lib/clerk"] if wizard.FILES_PAGE in pages else [])


if __name__ == "__main__":
    unittest.main()
