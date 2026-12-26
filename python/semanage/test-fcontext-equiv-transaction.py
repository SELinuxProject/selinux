#!/usr/bin/python3
#
# Check that seobject.fcontextRecords changes file_contexts.subs, which is
# not part of the policy store, only together with the rest of a semanage
# transaction: not while the transaction is still open, and not when its
# commit fails. Runs against a private, throw-away policy store and policy
# root, so it needs neither root nor an SELinux enabled system, only the
# selinux and semanage bindings.

import os
import shutil
import sys
import tempfile
import types
import unittest
from unittest import mock

import selinux
import semanage

# seobject imports sepolicy (which requires setools) at module level.
# Provide placeholders when setools is not available, e.g. in CI; the
# tests replace what fcontextRecords uses of sepolicy anyway.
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
(roletype object_r test_t)
(type test_t)
(sidcontext security (system_u object_r test_t ((s0) (s0))))
(class test_class (test_perm))
(classorder (test_class))
(allow test_t self (test_class (test_perm)))
"""

STORE = "store"

OLD_SUBS = "/srv/archive /srv/payroll\n"
NEW_SUBS = "/srv/archive /srv/records\n"


class FcontextEquivTransactionTests(unittest.TestCase):

    # libsemanage works out the paths below its root only once per process,
    # so all tests share one root.
    @classmethod
    def setUpClass(cls):
        cls.root = tempfile.mkdtemp(prefix="semanage-fcontext-equiv-test-")
        os.makedirs(os.path.join(cls.root, "etc", "selinux"))
        with open(os.path.join(cls.root, "etc", "selinux", "semanage.conf"), "w") as f:
            f.write("disable-genhomedircon = true\n")
            f.write("[sefcontext_compile]\n")
            f.write("path = /bin/true\n")
            f.write("args = $@\n")
            f.write("[end]\n")
            # Only run by the tests that want the commit to fail.
            f.write("[setfiles]\n")
            f.write("path = /bin/false\n")
            f.write("args = -q -c $@ $<\n")
            f.write("[end]\n")
        base = os.path.join(cls.root, STORE, "active", "modules", "100", "base")
        os.makedirs(base)
        with open(os.path.join(base, "cil"), "wb") as f:
            f.write(BASE_CIL)
        with open(os.path.join(base, "lang_ext"), "w") as f:
            f.write("cil")
        semanage.semanage_set_root(cls.root)

        # Where libsemanage installs the policy of the private store; make
        # it the policy root, so that file_contexts.subs is looked up there.
        policy_root = os.path.join(cls.root, "etc", "selinux", STORE)
        os.makedirs(os.path.join(policy_root, "contexts", "files"))
        selinux.selinux_set_policy_root(policy_root)
        cls.subs_path = selinux.selinux_file_context_subs_path()

    @classmethod
    def tearDownClass(cls):
        selinux.selinux_reset_config()
        semanage.semanage_set_root("/")
        shutil.rmtree(cls.root)

    def setUp(self):
        self.assertTrue(self.subs_path.startswith(self.root))
        if os.path.exists(self.subs_path):
            os.unlink(self.subs_path)

        self.sh = semanage.semanage_handle_create()
        self.assertIsNotNone(self.sh)
        semanage.semanage_set_create_store(self.sh, 1)
        semanage.semanage_set_reload(self.sh, 0)
        semanage.semanage_set_check_contexts(self.sh, 0)
        semanage.semanage_set_store_root(self.sh, "")
        semanage.semanage_select_store(self.sh, STORE, semanage.SEMANAGE_CON_DIRECT)
        self.assertGreaterEqual(semanage.semanage_connect(self.sh), 0)

        # Have every seobject record use the private store, and keep
        # seobject away from the policy and the audit log of the host.
        seobject.semanageRecords.handle = self.sh
        seobject.semanageRecords.transaction = False
        fake_sepolicy = types.SimpleNamespace(ATTRIBUTE=0, info=lambda *args: [{"types": []}])
        fake_audit = types.SimpleNamespace(audit_encode_nv_string=lambda name, value, size: "%s=%s" % (name, value))
        for name, value in (("sepolicy", fake_sepolicy), ("audit", fake_audit), ("logger", seobject.nulllogger)):
            patcher = mock.patch.object(seobject, name, value, create=True)
            patcher.start()
            self.addCleanup(patcher.stop)

    def tearDown(self):
        seobject.semanageRecords.handle = None
        seobject.semanageRecords.transaction = False
        seobject.fcontextRecords.equiv_pending = None
        semanage.semanage_disconnect(self.sh)
        semanage.semanage_handle_destroy(self.sh)

    def fail_commit(self):
        # Make libsemanage rebuild the policy and validate its file
        # contexts with the setfiles of the test, /bin/false.
        semanage.semanage_set_rebuild(self.sh, 1)
        semanage.semanage_set_check_contexts(self.sh, 1)

    def write_subs(self, content):
        with open(self.subs_path, "w") as f:
            f.write(content)

    def read_subs(self):
        with open(self.subs_path) as f:
            return f.read()

    def test_commit(self):
        self.write_subs(OLD_SUBS)

        seobject.fcontextRecords().modify_equal("/srv/archive", "/srv/records")
        self.assertEqual(self.read_subs(), NEW_SUBS)

        seobject.fcontextRecords().deleteall()
        self.assertEqual(self.read_subs(), "")

    def test_transaction_not_committed(self):
        self.write_subs(OLD_SUBS)

        # As "semanage import" does: the commands of the list run inside
        # one transaction, each with a record object of its own.
        trans = seobject.semanageRecords()
        trans.start()
        seobject.fcontextRecords().modify_equal("/srv/archive", "/srv/records")
        seobject.fcontextRecords().add_equal("/srv/backup", "/srv/records")

        # Later commands see the equivalences of the earlier ones...
        self.assertEqual(seobject.fcontextRecords().equiv,
                         {"/srv/archive": "/srv/records", "/srv/backup": "/srv/records"})
        # ... but the transaction is still open, and is given up when a
        # later command fails: none of it may have reached the file.
        self.assertEqual(self.read_subs(), OLD_SUBS)

    def test_transaction_committed(self):
        self.write_subs(OLD_SUBS)

        trans = seobject.semanageRecords()
        trans.start()
        seobject.fcontextRecords().modify_equal("/srv/archive", "/srv/records")
        seobject.fcontextRecords().add_equal("/srv/backup", "/srv/records")
        self.assertEqual(self.read_subs(), OLD_SUBS)
        trans.finish()

        self.assertEqual(self.read_subs(), NEW_SUBS + "/srv/backup /srv/records\n")
        self.assertEqual(seobject.fcontextRecords().equiv,
                         {"/srv/archive": "/srv/records", "/srv/backup": "/srv/records"})

    def test_commit_fails(self):
        self.write_subs(OLD_SUBS)
        os.chmod(self.subs_path, 0o600)
        self.fail_commit()

        with self.assertRaises((OSError, ValueError)):
            seobject.fcontextRecords().modify_equal("/srv/archive", "/srv/records")

        self.assertEqual(self.read_subs(), OLD_SUBS)
        self.assertEqual(os.stat(self.subs_path).st_mode & 0o777, 0o600)

    def test_commit_fails_without_subs_file(self):
        self.fail_commit()

        with self.assertRaises((OSError, ValueError)):
            seobject.fcontextRecords().add_equal("/srv/archive", "/srv/records")

        self.assertFalse(os.path.exists(self.subs_path))


if __name__ == "__main__":
    unittest.main()
