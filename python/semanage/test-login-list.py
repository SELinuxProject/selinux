#!/usr/bin/python3
#
# Check that "semanage login -l" shows the logins/<user> files the way
# service_seusers(5) describes them and getseuser(3) applies them, i.e.
# one service:seuser[:range] entry per line. Neither root nor an SELinux
# enabled system is needed, only importable bindings and seobject.

import contextlib
import io
import os
import shutil
import sys
import tempfile
import types
import unittest
from unittest import mock

# seobject imports sepolicy (which requires setools) at module level, but
# the login listing exercised here never uses it. Provide an empty
# placeholder when setools is not available, e.g. in CI.
try:
    import sepolicy  # noqa: F401
except ImportError:
    sys.modules["sepolicy"] = types.ModuleType("sepolicy")

try:
    import setools  # noqa: F401
except ImportError:
    setools = types.ModuleType("setools")
    setools.policyrep = types.ModuleType("setools.policyrep")
    setools.policyrep.SELinuxPolicy = type("SELinuxPolicy", (), {})
    setools.typequery = types.ModuleType("setools.typequery")
    setools.typequery.TypeQuery = type("TypeQuery", (), {})
    sys.modules["setools"] = setools
    sys.modules["setools.policyrep"] = setools.policyrep
    sys.modules["setools.typequery"] = setools.typequery

# Load the seobject of this checkout, not one that happens to be installed.
sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import seobject


class LoginListTests(unittest.TestCase):

    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="semanage-login-test-")
        self.addCleanup(shutil.rmtree, self.root)
        os.mkdir(os.path.join(self.root, "logins"))

    def listing(self, **logins):
        for name, content in logins.items():
            with open(os.path.join(self.root, "logins", name), "w") as f:
                f.write(content)

        # Bypass semanageRecords.__init__() and get_all(), which want a
        # policy store, and translate(), which may ask a running mcstransd.
        records = object.__new__(seobject.loginRecords)
        out = io.StringIO()
        with mock.patch.object(records, "get_all", return_value={}), \
             mock.patch.object(seobject, "is_mls_enabled", 1, create=True), \
             mock.patch.object(seobject, "translate", lambda raw: raw), \
             mock.patch.object(seobject.selinux, "selinux_policy_root", return_value=self.root), \
             contextlib.redirect_stdout(out):
            records.list(heading=0)

        # Drop the blank line and the "Local customization in" line.
        return [line.split() for line in out.getvalue().splitlines()[2:]]

    def test_range(self):
        self.assertEqual(self.listing(alice="sshd:guest_u:s0\n"),
                         [["alice", "guest_u", "s0", "sshd"]])

    def test_no_range(self):
        self.assertEqual(self.listing(bob="sshd:guest_u\n"),
                         [["bob", "guest_u", "sshd"]])

    def test_range_with_categories(self):
        self.assertEqual(self.listing(carol="sshd:staff_u:s0:c0-s0:c0.c3\n"),
                         [["carol", "staff_u", "s0:c0-s0:c0.c3", "sshd"]])

    def test_several_entries(self):
        self.assertEqual(self.listing(root="ipa:user_u:s0\nthis_service:unconfined_u:s0\n",
                                      rch="*:user_u\nipa:unconfined_u:s0"),
                         [["rch", "user_u", "*"],
                          ["rch", "unconfined_u", "s0", "ipa"],
                          ["root", "user_u", "s0", "ipa"],
                          ["root", "unconfined_u", "s0", "this_service"]])

    def test_lines_without_seuser(self):
        self.assertEqual(self.listing(dave="# ./logins/dave\n\nipa:\nftp::s0\nsshd:guest_u:s0\n",
                                      erin=""),
                         [["dave", "guest_u", "s0", "sshd"]])


if __name__ == "__main__":
    unittest.main()
