#!/usr/bin/python3
#
# Check that seobject.fcontextRecords does not undo a change that another
# process made to file_contexts.subs while it waited for the transaction
# lock. Everything happens in a private, throw-away policy store and policy
# root. This needs neither root nor an SELinux enabled system, only the
# selinux and semanage bindings and seobject importable.

import os
import shutil
import sys
import tempfile
import types
import unittest
from unittest import mock

import selinux
import semanage

# seobject imports sepolicy (which requires setools) at module level, but
# the file context operations exercised here never use it. Provide an
# empty placeholder when setools is not available, e.g. in CI.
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

# fcontextRecords formats its log messages with the audit bindings even
# when nothing is logged. Provide the one helper it needs when they are
# not available.
if not hasattr(seobject, "audit"):
    seobject.audit = types.ModuleType("audit")
    seobject.audit.audit_encode_nv_string = lambda name, value, length: "%s=%s" % (name, value)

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


class FcontextEquivLockTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        # libsemanage works out the paths of the store once in a process,
        # so all tests have to use the same root.
        cls.root = tempfile.mkdtemp(prefix="semanage-fcontext-lock-test-")
        semanage.semanage_set_root(cls.root)
        # file_contexts.subs is not in the store but in the policy root.
        cls.policy_root = os.path.join(cls.root, "etc", "selinux", STORE)
        assert selinux.selinux_set_policy_root(cls.policy_root) == 0
        cls.subs = selinux.selinux_file_context_subs_path()
        assert cls.subs.startswith(cls.policy_root + "/")

    @classmethod
    def tearDownClass(cls):
        semanage.semanage_set_root("/")
        shutil.rmtree(cls.root)

    def setUp(self):
        # a new store and policy root for each test
        for name in os.listdir(self.root):
            shutil.rmtree(os.path.join(self.root, name))
        os.makedirs(os.path.dirname(self.subs))
        with open(os.path.join(self.root, "etc", "selinux", "semanage.conf"), "w") as f:
            f.write("disable-genhomedircon = true\n")
            f.write("[sefcontext_compile]\n")
            f.write("path = /bin/true\n")
            f.write("args = $@\n")
            f.write("[end]\n")
        base = os.path.join(self.root, STORE, "active", "modules", "100", "base")
        os.makedirs(base)
        with open(os.path.join(base, "cil"), "wb") as f:
            f.write(BASE_CIL)
        with open(os.path.join(base, "lang_ext"), "w") as f:
            f.write("cil")

        self.sh = semanage.semanage_handle_create()
        self.assertIsNotNone(self.sh)
        semanage.semanage_set_create_store(self.sh, 1)
        semanage.semanage_set_reload(self.sh, 0)
        # Do not spawn setfiles to validate file contexts: the host setfiles
        # may not match the libsepol this test was built against (or may
        # not exist at all).
        semanage.semanage_set_check_contexts(self.sh, 0)
        semanage.semanage_set_store_root(self.sh, "")
        semanage.semanage_select_store(self.sh, STORE, semanage.SEMANAGE_CON_DIRECT)
        self.assertGreaterEqual(semanage.semanage_connect(self.sh), 0)
        seobject.is_mls_enabled = 1

    def tearDown(self):
        semanage.semanage_disconnect(self.sh)
        semanage.semanage_handle_destroy(self.sh)

    def write_subs(self, equiv):
        with open(self.subs, "w") as f:
            for target, substitute in equiv.items():
                f.write("%s %s\n" % (target, substitute))

    def read_subs(self):
        with open(self.subs) as f:
            return dict(line.split() for line in f)

    def fcontext_records(self):
        "Return records that have read file_contexts.subs as it is now"
        # Replace semanageRecords.__init__(), which consults the policy
        # configuration of the running system, and the query for the file
        # types of its policy.
        def init(records, args=None):
            records.sh = self.sh
            records.noreload = True
            records.mylog = seobject.nulllogger()

        with mock.patch.object(seobject.semanageRecords, "__init__", init), \
                mock.patch.object(seobject.sepolicy, "ATTRIBUTE", None, create=True), \
                mock.patch.object(seobject.sepolicy, "info", side_effect=RuntimeError, create=True):
            return seobject.fcontextRecords()

    def other_process_commits(self, equiv):
        # Taking the transaction lock waits for as long as another process
        # holds it. Have that process replace file_contexts.subs just before
        # it lets go of the lock: after the records of the test were made
        # and before their transaction begins.
        begin_transaction = seobject.semanage_begin_transaction

        def wait_for_lock(sh):
            self.write_subs(equiv)
            return begin_transaction(sh)

        return mock.patch.object(seobject, "semanage_begin_transaction", wait_for_lock)

    def test_add_equal(self):
        "Verify an equivalence that another process added is kept by an add"
        records = self.fcontext_records()
        with self.other_process_commits({"/srv/web/keys": "/etc/pki/private"}):
            records.add_equal("/data/site", "/srv/web")
        self.assertEqual(self.read_subs(), {"/srv/web/keys": "/etc/pki/private",
                                            "/data/site": "/srv/web"})

    def test_add_equal_after_delete(self):
        "Verify an equivalence that another process deleted is not put back by an add"
        self.write_subs({"/srv/web/keys": "/etc/pki/private"})
        records = self.fcontext_records()
        with self.other_process_commits({}):
            records.add_equal("/data/site", "/srv/web")
        self.assertEqual(self.read_subs(), {"/data/site": "/srv/web"})

    def test_modify_equal(self):
        "Verify an equivalence that another process added is kept by a modify"
        self.write_subs({"/data/site": "/srv/web"})
        records = self.fcontext_records()
        with self.other_process_commits({"/data/site": "/srv/web",
                                         "/srv/web/keys": "/etc/pki/private"}):
            records.modify_equal("/data/site", "/srv/www")
        self.assertEqual(self.read_subs(), {"/srv/web/keys": "/etc/pki/private",
                                            "/data/site": "/srv/www"})

    def test_delete(self):
        "Verify an equivalence that another process added is kept by a delete"
        self.write_subs({"/data/site": "/srv/web"})
        records = self.fcontext_records()
        with self.other_process_commits({"/data/site": "/srv/web",
                                         "/srv/web/keys": "/etc/pki/private"}):
            records.delete("/data/site", "")
        self.assertEqual(self.read_subs(), {"/srv/web/keys": "/etc/pki/private"})

    def test_no_other_process(self):
        "Verify the equivalences are as before when nothing else changes them"
        self.write_subs({"/srv/web/keys": "/etc/pki/private"})
        records = self.fcontext_records()
        records.add_equal("/data/site", "/srv/web")
        records.modify_equal("/data/site", "/srv/www")
        self.assertEqual(self.read_subs(), {"/srv/web/keys": "/etc/pki/private",
                                            "/data/site": "/srv/www"})
        records.delete("/srv/web/keys", "")
        self.assertEqual(self.read_subs(), {"/data/site": "/srv/www"})


if __name__ == "__main__":
    unittest.main()
