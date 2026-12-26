#!/usr/bin/python3
#
# Exercise seobject.booleanRecords against a private, throw-away policy
# store and check when it asks libsemanage to change the active value of
# a boolean, i.e. the value in the running kernel: only when the store it
# manages is the one of the running policy and that policy has the boolean.
# This needs neither root nor an SELinux enabled system, only the selinux
# and semanage bindings: the questions seobject asks libselinux about the
# running system are answered by the test.

import os
import shutil
import sys
import tempfile
import types
import unittest
from unittest import mock

import semanage

# seobject imports sepolicy (which requires setools) at module level, but
# the boolean record operations exercised here never use it. Provide an
# empty placeholder when setools is not available, e.g. in CI, so that
# seobject itself is still exercised.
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

# Test the seobject next to this directory, not an installed one.
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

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
(class test_class (test_perm test_bool_perm))
(classorder (test_class))
(allow test_t self (test_class (test_perm)))
(boolean test_bool false)
(booleanif test_bool
    (true (allow test_t self (test_class (test_bool_perm)))))
"""

STORE = "store"


class BooleanStoreTests(unittest.TestCase):

    # libsemanage sets up the paths of a store once per process, so all
    # tests share one store.
    @classmethod
    def setUpClass(cls):
        cls.root = tempfile.mkdtemp(prefix="semanage-boolean-test-")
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
        cls.sh = semanage.semanage_handle_create()
        semanage.semanage_set_create_store(cls.sh, 1)
        semanage.semanage_set_reload(cls.sh, 0)
        # Do not spawn setfiles to validate file contexts: the test policy
        # defines none, and the host setfiles may not match the libsepol
        # this test was built against (or may not exist at all).
        semanage.semanage_set_check_contexts(cls.sh, 0)
        semanage.semanage_set_store_root(cls.sh, "")
        semanage.semanage_select_store(cls.sh, STORE, semanage.SEMANAGE_CON_DIRECT)
        semanage.semanage_connect(cls.sh)
        # Build the policy: the booleans are read from it.
        semanage.semanage_begin_transaction(cls.sh)
        semanage.semanage_set_rebuild(cls.sh, 1)
        semanage.semanage_commit(cls.sh)

    @classmethod
    def tearDownClass(cls):
        semanage.semanage_disconnect(cls.sh)
        semanage.semanage_handle_destroy(cls.sh)
        semanage.semanage_set_root("/")
        shutil.rmtree(cls.root)

    def setUp(self):
        # What libselinux would tell seobject about the running system:
        # its policy type, which selinux_set_policy_root() replaces, and
        # the booleans of the kernel.
        self.policytype = STORE
        self.kernel = {"test_bool": 0}
        self.set_active = mock.Mock(side_effect=self.kernel_set_active)
        patches = [
            mock.patch.object(seobject.selinux, "selinux_getpolicytype",
                              lambda: [0, self.policytype]),
            mock.patch.object(seobject.selinux, "selinux_set_policy_root",
                              self.set_policy_root),
            mock.patch.object(seobject.selinux, "security_get_boolean_names",
                              lambda: [0, list(self.kernel)]),
            mock.patch.object(seobject.selinux, "security_get_boolean_pending",
                              lambda name: self.kernel[name]),
            mock.patch.object(seobject.selinux, "security_get_boolean_active",
                              lambda name: self.kernel[name]),
            mock.patch.object(seobject.selinux, "selinux_boolean_sub",
                              lambda name: name),
            mock.patch.object(seobject.sepolicy, "load_store_policy",
                              lambda store: None, create=True),
            mock.patch.object(seobject, "logger", seobject.nulllogger),
            # libsemanage would write the active value to the kernel.
            mock.patch.object(seobject, "semanage_bool_set_active",
                              self.set_active),
            # Hand seobject the connection to the private store, and have
            # it look at the running system anew in every test.
            mock.patch.object(seobject.semanageRecords, "handle", self.sh),
            mock.patch.object(seobject.semanageRecords, "store", None),
            mock.patch.object(seobject.semanageRecords, "localstore", None,
                              create=True),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)

    def set_policy_root(self, path):
        self.policytype = os.path.basename(path)
        return 0

    def kernel_set_active(self, sh, key, boolean):
        name = semanage.semanage_bool_get_name(boolean)
        if name not in self.kernel:
            return -1
        self.kernel[name] = semanage.semanage_bool_get_value(boolean)
        return 0

    def customize(self, records):
        """Set test_bool, off in the policy, to on in the store."""
        records.modify("test_bool", "on")
        self.assertEqual(records.get_all(True)["test_bool"][0], 1)

    def deleteall(self, records):
        """Drop the customization: the store is back at off."""
        records.deleteall()
        self.assertEqual(records.get_all(True), {})
        self.assertEqual(records.get_all()["test_bool"][0], 0)

    def test_deleteall_duplicate_records(self):
        """Verify the deletion of all customizations when booleans.local
        has a boolean twice, as it can after booleans.subs_dist made one
        customized boolean another name of a second one"""
        records = seobject.booleanRecords(STORE)
        local = os.path.join(self.root, STORE, "active", "booleans.local")
        with open(local, "w") as f:
            f.write("test_bool=1\ntest_bool=0\n")
        (rc, blist) = semanage.semanage_bool_list_local(self.sh)
        self.assertGreaterEqual(rc, 0)
        self.assertEqual([semanage.semanage_bool_get_name(b) for b in blist],
                         ["test_bool", "test_bool"])

        self.deleteall(records)
        with open(local) as f:
            lines = [l for l in f.read().splitlines() if l and not l.startswith("#")]
        self.assertEqual(lines, [])

    def test_running_store(self):
        records = seobject.booleanRecords(STORE)
        self.customize(records)
        self.assertEqual(self.kernel, {"test_bool": 1})
        self.deleteall(records)
        self.assertEqual(self.kernel, {"test_bool": 0})

    def test_running_store_boolean_not_in_kernel(self):
        self.kernel = {}
        records = seobject.booleanRecords(STORE)
        self.customize(records)
        self.deleteall(records)
        self.set_active.assert_not_called()

    def test_other_store(self):
        self.policytype = "running"
        self.kernel = {"test_bool": 1}
        records = seobject.booleanRecords(STORE)
        self.customize(records)
        self.deleteall(records)
        self.set_active.assert_not_called()
        self.assertEqual(self.kernel, {"test_bool": 1})

    def test_other_store_later_object(self):
        # As in "semanage import -S STORE": an earlier record object has
        # already pointed libselinux at the store.
        self.policytype = "running"
        self.kernel = {"test_bool": 1}
        seobject.semanageRecords(STORE)
        self.assertEqual(self.policytype, STORE)
        records = seobject.booleanRecords(STORE)
        self.customize(records)
        self.deleteall(records)
        self.set_active.assert_not_called()
        self.assertEqual(self.kernel, {"test_bool": 1})

    def test_export_stored_value(self):
        # What "semanage export" and "semanage boolean --extract" print is
        # the value kept in the store, also after the boolean was changed
        # for the time being, as by setsebool without -P.
        records = seobject.booleanRecords(STORE)
        self.assertEqual(records.customized(), [])
        self.customize(records)
        self.assertEqual(records.customized(), ["-m -1 test_bool"])
        self.kernel["test_bool"] = 0
        self.assertEqual(records.get_all(True), {"test_bool": [1, 0, 0]})
        self.assertEqual(records.customized(), ["-m -1 test_bool"])
        self.deleteall(records)
        self.kernel["test_bool"] = 1
        self.assertEqual(records.customized(), [])

if __name__ == "__main__":
    unittest.main()
