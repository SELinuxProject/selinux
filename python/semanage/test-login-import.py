#!/usr/bin/python3
#
# Add SELinux users and login mappings to them in one transaction, as
# semanage import does, against a private, throw-away policy store. This
# needs neither root nor an SELinux enabled system, only the semanage
# bindings and seobject importable.

import os
import shutil
import sys
import tempfile
import types
import unittest
from unittest import mock

import semanage

# seobject imports sepolicy (which requires setools) at module level, but
# the user and login record operations exercised here never use it. Provide
# an empty placeholder when setools is not available, e.g. in CI, so that
# the bindings themselves are still exercised.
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

import seobject

BASE_CIL = b"""
(typeattribute cil_gen_require)
(roleattribute cil_gen_require)
(handleunknown allow)
(mls true)
(sid security)
(sidorder (security))
(sensitivity s0)
(sensitivityorder (s0))
(category c0)
(categoryorder (c0))
(sensitivitycategory s0 (c0))
(user system_u)
(userrole system_u object_r)
(userlevel system_u (s0))
(userrange system_u ((s0) (s0)))
(userrole system_u user_r)
(role object_r)
(role user_r)
(roletype user_r test_t)
(roletype object_r test_t)
(type test_t)
(sidcontext security (system_u object_r test_t ((s0) (s0))))
(class test_class (test_perm))
(classorder (test_class))
(allow test_t self (test_class (test_perm)))
"""

STORE = "store"


class LoginImportTests(unittest.TestCase):

    # libsemanage computes its paths once per process, so all tests share a
    # store and use different names.
    @classmethod
    def setUpClass(cls):
        cls.root = tempfile.mkdtemp(prefix="semanage-login-test-")
        os.makedirs(os.path.join(cls.root, "etc", "selinux"))
        with open(os.path.join(cls.root, "etc", "selinux", "semanage.conf"), "w") as f:
            f.write("disable-genhomedircon = true\n")
            f.write("[sefcontext_compile]\n")
            f.write("path = /bin/true\n")
            f.write("args = $@\n")
            f.write("[end]\n")
        base = os.path.join(cls.root, STORE, "active", "modules", "100", "base")
        os.makedirs(base)
        with open(os.path.join(base, "cil"), "wb") as f:
            f.write(BASE_CIL)
        with open(os.path.join(base, "lang_ext"), "w") as f:
            f.write("cil")
        semanage.semanage_set_root(cls.root)

    @classmethod
    def tearDownClass(cls):
        semanage.semanage_set_root("/")
        shutil.rmtree(cls.root)

    def connect(self):
        sh = semanage.semanage_handle_create()
        self.assertIsNotNone(sh)
        self.addCleanup(semanage.semanage_handle_destroy, sh)
        semanage.semanage_set_create_store(sh, 1)
        semanage.semanage_set_reload(sh, 0)
        semanage.semanage_set_check_contexts(sh, 0)
        semanage.semanage_set_store_root(sh, "")
        semanage.semanage_select_store(sh, STORE, semanage.SEMANAGE_CON_DIRECT)
        self.assertGreaterEqual(semanage.semanage_connect(sh), 0)
        self.addCleanup(semanage.semanage_disconnect, sh)
        return sh

    def setUp(self):
        self.sh = self.connect()

        # Build the policy of the new store
        self.assertGreaterEqual(semanage.semanage_begin_transaction(self.sh), 0)
        semanage.semanage_set_rebuild(self.sh, 1)
        self.assertGreaterEqual(semanage.semanage_commit(self.sh), 0)

        # Do not depend on the accounts of this system, nor on its login
        # mappings: with REQUIRESEUSERS=1 and no match, the lookup fails.
        for patch in (
                mock.patch.object(seobject, "is_mls_enabled", 1, create=True),
                mock.patch.object(seobject.selinux, "getseuserbyname",
                                  side_effect=OSError),
                mock.patch.object(seobject.pwd, "getpwnam"),
                mock.patch.object(seobject, "untranslate", lambda level: level)):
            patch.start()
            self.addCleanup(patch.stop)

        self.trans = self.records(seobject.semanageRecords)
        self.users = self.records(seobject.seluserRecords)
        self.logins = self.records(seobject.loginRecords)
        self.trans.start()
        self.addCleanup(setattr, seobject.semanageRecords, "transaction", False)

    def records(self, cls):
        # Bypass semanageRecords.__init__(), which consults the policy
        # configuration of the running system.
        records = object.__new__(cls)
        records.sh = self.sh
        records.args = None
        records.noreload = True
        records.mylog = seobject.nulllogger()
        return records

    def add_user(self, name, serange="s0"):
        self.users.add(name, ["user_r"], "s0", serange, "user")

    def check(self, name, sename, serange):
        self.trans.finish()
        self.assertEqual(self.logins.get_all()[name][:2], (sename, serange))

    def test_user_first(self):
        self.add_user("first_u")
        self.logins.add("first", "first_u", "s0")
        self.check("first", "first_u", "s0")

    def test_login_first(self):
        # The order in the output of semanage export
        self.logins.add("second", "second_u", "s0")
        self.add_user("second_u")
        self.check("second", "second_u", "s0")

    def test_default_range(self):
        self.add_user("third_u", "s0-s0:c0")
        self.logins.add("third", "third_u", "")
        self.check("third", "third_u", "s0-s0:c0")

    def test_modify(self):
        self.logins.add("fourth", "system_u", "s0")
        self.trans.finish()
        self.trans.start()
        self.add_user("fourth_u")
        self.logins.modify("fourth", "fourth_u")
        self.check("fourth", "fourth_u", "s0")

    def test_delete(self):
        self.logins.add("seventh", "system_u", "s0")
        self.trans.finish()
        self.trans.start()
        self.logins.delete("seventh")
        self.trans.finish()
        self.assertNotIn("seventh", self.logins.get_all())

    def test_deleteall_duplicate_lines(self):
        "Verify the deletion of all mappings when seusers.local has a login twice"
        self.trans.finish()
        local = os.path.join(self.root, STORE, "active", "seusers.local")
        with open(local, "w") as f:
            f.write("eighth:system_u:s0\neighth:system_u:s0\n")
        # Build the policy of the store with them
        self.assertGreaterEqual(semanage.semanage_begin_transaction(self.sh), 0)
        semanage.semanage_set_rebuild(self.sh, 1)
        self.assertGreaterEqual(semanage.semanage_commit(self.sh), 0)
        (rc, ulist) = semanage.semanage_seuser_list_local(self.sh)
        self.assertGreaterEqual(rc, 0)
        self.assertEqual([semanage.semanage_seuser_get_name(u) for u in ulist],
                         ["eighth", "eighth"])

        self.logins.deleteall()
        self.assertEqual(self.logins.get_all(True), {})
        with open(local) as f:
            lines = [l for l in f.read().splitlines() if l and not l.startswith("#")]
        self.assertEqual(lines, [])

    def test_missing_user(self):
        self.logins.add("fifth", "missing_u", "s0")
        with self.assertRaises((OSError, ValueError)):
            self.trans.finish()
        # Read the store again, not what the failed commit left in memory
        self.logins.sh = self.connect()
        self.assertNotIn("fifth", self.logins.get_all())

    def test_missing_user_default_range(self):
        with self.assertRaises((OSError, ValueError)):
            self.logins.add("sixth", "missing_u", "")


if __name__ == "__main__":
    unittest.main()
