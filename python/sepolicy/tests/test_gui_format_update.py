# Check the semanage commands that sepolicy gui makes of the changes that
# were queued in its dialogs, for the kinds of records whose commands are
# not covered by the tests of a single dialog: file context rules, which
# are kept by path and file class, and ports, which are kept by port and
# protocol.
#
# Only format_update() is run, on a SELinuxGui object whose __init__() was
# bypassed, so this needs neither a display, D-Bus, setools nor an SELinux
# enabled system.

import importlib.util
import os
import sys
import unittest
from unittest import mock

# Leave no __pycache__ directory behind in the sepolicy package
sys.dont_write_bytecode = True

GUI_PY = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "sepolicy", "gui.py")


def load_gui():
    # gui.py imports GTK, D-Bus, the selinux bindings and sepolicy (which
    # requires setools) at module level. format_update() uses none of them,
    # so provide placeholders while the module is loaded.
    names = ["gi", "gi.repository", "dbus", "selinux",
             "sepolicy", "sepolicy.sedbus", "sepolicy.network", "sepolicy.manpage"]
    with mock.patch.dict(sys.modules, {name: mock.MagicMock() for name in names}):
        spec = importlib.util.spec_from_file_location("sepolicy_gui_under_test", GUI_PY)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
    return module


gui = load_gui()
# The names that the dialogs show for the file classes, as sepolicy has them
gui.reverse_file_type_str = {"all files": "a", "regular file": "f", "directory": "d"}


class FormatUpdateTests(unittest.TestCase):

    def setUp(self):
        self.gui = object.__new__(gui.SELinuxGui)
        self.gui.update_treestore = []
        self.gui.cur_dict = {"boolean": {}, "login": {}, "user": {},
                             "fcontext-equiv": {}, "fcontext": {}, "port": {}}

    def test_fcontext_add(self):
        "The dialog queues the name of the file class, semanage gets its letter"
        self.gui.cur_dict["fcontext"][("/srv/www(/.*)?", "regular file")] = {
            "action": "-a", "type": "httpd_sys_content_t"}
        self.assertEqual(self.gui.format_update(),
                         "fcontext -a -t httpd_sys_content_t -f f /srv/www(/.*)?\n")

    def test_fcontext_modify(self):
        self.gui.cur_dict["fcontext"][("/srv/www(/.*)?", "all files")] = {
            "action": "-m", "type": "httpd_sys_content_t", "oldtype": "var_t",
            "oldpath": "/srv/www(/.*)?", "oldclass": "all files"}
        self.assertEqual(self.gui.format_update(),
                         "fcontext -m -t httpd_sys_content_t -f a /srv/www(/.*)?\n")

    def test_fcontext_delete(self):
        "A deletion is queued with the letter of the file class and names it"
        self.gui.cur_dict["fcontext"][("/srv/www(/.*)?", "d")] = {
            "action": "-d", "type": "httpd_sys_content_t"}
        self.assertEqual(self.gui.format_update(),
                         "fcontext -d -f d /srv/www(/.*)?\n")

    def test_fcontext_is_no_equivalence(self):
        "A file context rule is not taken for an equivalence, nor the reverse"
        self.gui.cur_dict["fcontext"][("/srv/www", "all files")] = {
            "action": "-a", "type": "httpd_sys_content_t"}
        self.gui.cur_dict["fcontext-equiv"]["/srv/web"] = {"action": "-a", "src": "/var/www"}
        self.assertEqual(sorted(self.gui.format_update().splitlines()),
                         ["fcontext -a -e /var/www /srv/web",
                          "fcontext -a -t httpd_sys_content_t -f a /srv/www"])

    def test_port_add(self):
        self.gui.cur_dict["port"][("8081", "tcp")] = {
            "action": "-a", "type": "http_port_t", "mls": "s0"}
        self.assertEqual(self.gui.format_update(),
                         "port -a -t http_port_t -p tcp 8081\n")

    def test_port_modify_after_fcontext(self):
        "A port takes its own type, not the one of the last file context rule"
        self.gui.cur_dict["fcontext"][("/srv/www", "all files")] = {
            "action": "-a", "type": "httpd_sys_content_t"}
        self.gui.cur_dict["port"][("8081", "tcp")] = {
            "action": "-m", "type": "http_port_t", "mls": "s0"}
        self.assertEqual(self.gui.format_update().splitlines()[-1],
                         "port -m -t http_port_t -p tcp 8081")

    def test_port_delete(self):
        self.gui.cur_dict["port"][("8081", "tcp")] = {"action": "-d", "type": "http_port_t"}
        self.assertEqual(self.gui.format_update(), "port -d -p tcp 8081\n")


if __name__ == "__main__":
    unittest.main()
