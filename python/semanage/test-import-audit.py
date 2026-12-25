#!/usr/bin/python3
#
# Change SELinux users and an interface in transactions, as semanage import
# does, against a private, throw-away policy store, and check the records
# that seobject hands to audit or, without the audit bindings, to syslog.
# This needs neither root nor an SELinux enabled system, only the semanage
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
# the user and interface record operations exercised here never use it.
# Provide an empty placeholder when setools is not available, e.g. in CI,
# so that the bindings themselves are still exercised.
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
(user system_u)
(userrole system_u object_r)
(userlevel system_u (s0))
(userrange system_u ((s0) (s0)))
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


class ImportAuditTests(unittest.TestCase):

    # libsemanage computes its paths once per process, so all tests share a
    # store and use different names.
    @classmethod
    def setUpClass(cls):
        cls.root = tempfile.mkdtemp(prefix="semanage-audit-test-")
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

    def setUp(self):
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

        # Build the policy of the new store
        self.assertGreaterEqual(semanage.semanage_begin_transaction(sh), 0)
        semanage.semanage_set_rebuild(sh, 1)
        self.assertGreaterEqual(semanage.semanage_commit(sh), 0)

        # semanageRecords.__init__() takes the handle that is there. Collect
        # the records where they would leave the process.
        self.records = []
        patches = [
            mock.patch.object(seobject.semanageRecords, "handle", sh),
            mock.patch.object(seobject, "is_mls_enabled", 1, create=True),
            mock.patch.object(seobject, "untranslate", lambda level: level),
            mock.patch.object(seobject.syslog, "syslog", self.syslog)]
        if hasattr(seobject, "audit"):
            patches += [
                mock.patch.object(seobject.audit, function, self.audit)
                for function in ("audit_log_semanage_message",
                                 "audit_log_user_comm_message")]
        for patch in patches:
            patch.start()
            self.addCleanup(patch.stop)

        self.trans = seobject.semanageRecords()
        self.addCleanup(setattr, seobject.semanageRecords, "transaction", False)

    def audit(self, *args):
        self.records.append((args[-1], " ".join(str(arg) for arg in args[2:-1])))

    def syslog(self, priority, message):
        result, text = message.split(": ", 1)
        self.records.append((int(result == "Successful"), text))

    def results(self, name):
        return [success for success, text in self.records if name in text]

    # semanage import makes a new object for every line
    def add_user(self, name, role="user_r"):
        seobject.seluserRecords().add(name, [role], "s0", "s0", "user")

    def delete_user(self, name):
        seobject.seluserRecords().delete(name)

    def test_command(self):
        self.add_user("command_u")
        self.assertEqual(self.results("command_u"), [1])

    def test_import(self):
        self.trans.start()
        self.add_user("first_u")
        seobject.interfaceRecords().add("first0", "s0", "test_t")
        self.assertEqual(self.records, [])
        self.trans.finish()
        self.assertEqual(self.results("first_u"), [1])
        self.assertEqual(self.results("first0"), [1])
        self.assertEqual(len(self.records), 2)

    def test_import_delete(self):
        self.add_user("second_u")
        self.records.clear()
        # The lines that delete are committed first, and the others in a
        # second transaction of the same object.
        self.trans.start()
        self.delete_user("second_u")
        self.trans.finish()
        self.assertEqual(self.results("second_u"), [1])
        self.trans.start()
        self.add_user("third_u")
        self.trans.finish()
        self.assertEqual(self.results("second_u"), [1])
        self.assertEqual(self.results("third_u"), [1])
        self.assertEqual(len(self.records), 2)

    def test_import_rejected_line(self):
        self.trans.start()
        self.add_user("fourth_u")
        with self.assertRaises(ValueError):
            self.delete_user("missing_u")
        self.assertEqual(self.results("fourth_u"), [0])
        self.assertEqual(len(self.records), 1)

    def test_import_failed_commit(self):
        self.trans.start()
        self.add_user("fifth_u", "missing_r")
        with self.assertRaises((OSError, ValueError)):
            self.trans.finish()
        self.assertNotIn(1, self.results("fifth_u"))


if __name__ == "__main__":
    unittest.main()
