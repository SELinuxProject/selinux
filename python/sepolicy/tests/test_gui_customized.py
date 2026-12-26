# Check that sepolicy gui reads the login and user records of "semanage
# export", which it gets at startup and after each update. The records of a
# policy without MLS have no level and no range.
#
# Only the parser is run, on a placeholder for the window, so this needs
# neither a display, D-Bus, setools nor an SELinux enabled system.

import importlib.util
import os
import sys
import types
import unittest
from unittest import mock

# Leave no __pycache__ directory behind in the sepolicy package
sys.dont_write_bytecode = True

GUI_PY = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "sepolicy", "gui.py")


def load_gui():
    # gui.py imports GTK, D-Bus, the selinux bindings and sepolicy (which
    # requires setools) at module level. The parser uses none of them, so
    # provide placeholders while the module is loaded.
    names = ["gi", "gi.repository", "dbus", "selinux",
             "sepolicy", "sepolicy.sedbus", "sepolicy.network", "sepolicy.manpage"]
    with mock.patch.dict(sys.modules, {name: mock.MagicMock() for name in names}):
        spec = importlib.util.spec_from_file_location("sepolicy_gui_under_test", GUI_PY)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
    return module


gui = load_gui()


class CustomizedTests(unittest.TestCase):

    def parsed(self, record):
        # What the window keeps of this record of semanage export
        kind = record.split()[0]
        window = types.SimpleNamespace(disable_unconfined_button=mock.Mock(),
                                       disable_permissive_button=mock.Mock())
        gui.SELinuxGui.previously_modified_initialize(window, "%s -D\n%s\n" % (kind, record))
        return window.cust_dict[kind]

    def test_login_without_mls(self):
        self.assertEqual(self.parsed("login -a -s staff_u root"),
                         {"root": {"seuser": "staff_u"}})

    def test_login_with_mls(self):
        self.assertEqual(self.parsed("login -a -s staff_u -r 's0-s0:c0.c1023' root"),
                         {"root": {"seuser": "staff_u", "range": "s0-s0:c0.c1023"}})
        self.assertEqual(self.parsed("login -a -s staff_u -r 's0' %wheel"),
                         {"%wheel": {"seuser": "staff_u", "range": "s0"}})

    def test_login_with_blank(self):
        self.assertEqual(self.parsed("login -a -s staff_u '%domain users'"),
                         {"%domain users": {"seuser": "staff_u"}})

    def test_user_without_mls(self):
        self.assertEqual(self.parsed("user -a -R 'staff_r' web_u"),
                         {"web_u": {"role": "staff_r"}})
        self.assertEqual(self.parsed("user -a -R 'staff_r system_r' web_u"),
                         {"web_u": {"role": "staff_r system_r"}})
        self.assertEqual(self.parsed("user -a -R 'staff_r' -P staff web_u"),
                         {"web_u": {"role": "staff_r"}})

    def test_user_with_mls(self):
        expected = {"level": "s1", "range": "s0-s2", "role": "staff_r"}
        self.assertEqual(self.parsed("user -a -L s1 -r s0-s2 -R 'staff_r' web_u"),
                         {"web_u": expected})
        self.assertEqual(self.parsed("user -a -L s1 -r s0-s2 -R 'staff_r' -P staff web_u"),
                         {"web_u": expected})
        self.assertEqual(self.parsed("user -a -L s1 -r s0-s2 -R 'staff_r system_r' -P user web_u"),
                         {"web_u": dict(expected, role="staff_r system_r")})

    def test_kinds_without_records(self):
        # The pages and the Delete windows look up every kind of record
        window = types.SimpleNamespace(disable_unconfined_button=mock.Mock(),
                                       disable_permissive_button=mock.Mock())
        export = "".join("%s -D\n" % kind for kind in
                         ("boolean", "login", "interface", "user", "port", "node", "fcontext", "module"))
        gui.SELinuxGui.previously_modified_initialize(window, export + "login -a -s staff_u root\n")
        self.assertEqual(window.cust_dict["login"], {"root": {"seuser": "staff_u"}})
        for kind in ("boolean", "fcontext", "fcontext-equiv", "port", "user", "module", "node", "interface"):
            self.assertEqual(window.cust_dict.get(kind), {}, kind)
        window.disable_unconfined_button.set_active.assert_not_called()

        gui.SELinuxGui.previously_modified_initialize(window, export)
        self.assertEqual(window.cust_dict["login"], {})

    def test_other_records(self):
        # These are read as before
        self.assertEqual(self.parsed("boolean -m -1 httpd_can_sendmail"),
                         {"httpd_can_sendmail": {"active": True}})
        self.assertEqual(self.parsed("port -a -t http_port_t -r 's0' -p tcp 8089"),
                         {("8089", "tcp"): {"type": "http_port_t"}})
        self.assertEqual(self.parsed("interface -a -t netif_t -r 's0' eth9"),
                         {"eth9": {"type": "netif_t"}})


if __name__ == "__main__":
    unittest.main()
