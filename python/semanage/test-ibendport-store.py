#!/usr/bin/python3
#
# Exercise seobject.ibendportRecords.add() on end ports that are already
# defined, against a private, throw-away policy store. "semanage ibendport -a"
# and "semanage import" are expected to modify such a record instead of
# failing. This needs neither root nor an SELinux enabled system, only the
# semanage bindings and seobject importable.

import contextlib
import io
import os
import shutil
import sys
import tempfile
import types
import unittest

# Leave no __pycache__ behind in the source tree
sys.dont_write_bytecode = True

import semanage

# seobject imports sepolicy (which requires setools) at module level. Provide
# placeholders when setools is not available, e.g. in CI; the only sepolicy
# function the ibendport record operations use is replaced in setUpClass().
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

# The policy itself labels end port 1 of mlx5_0.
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
(roletype object_r test_ibendport_t)
(roletype object_r other_ibendport_t)
(type test_t)
(type test_ibendport_t)
(type other_ibendport_t)
(sidcontext security (system_u object_r test_t ((s0) (s0))))
(class test_class (test_perm))
(classorder (test_class))
(allow test_t self (test_class (test_perm)))
(ibendportcon mlx5_0 1 (system_u object_r test_ibendport_t ((s0) (s0))))
"""

STORE = "store"


class IbendportStoreTests(unittest.TestCase):

    # libsemanage derives the paths of the store from its root only once per
    # process, so all the tests share one store and one connection.
    @classmethod
    def setUpClass(cls):
        cls.root = tempfile.mkdtemp(prefix="semanage-ibendport-test-")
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
        if semanage.semanage_connect(cls.sh) < 0:
            raise RuntimeError("Could not connect to the test store")

        # Build the policy of the store, so that the end port it defines is
        # visible to the record operations.
        semanage.semanage_set_rebuild(cls.sh, 1)
        if semanage.semanage_begin_transaction(cls.sh) < 0 or semanage.semanage_commit(cls.sh) < 0:
            raise RuntimeError("Could not build the policy of the test store")

        # The test policy has no type aliases to resolve.
        cls.real_type_name = getattr(seobject.sepolicy, "get_real_type_name", None)
        seobject.sepolicy.get_real_type_name = lambda name: name

    @classmethod
    def tearDownClass(cls):
        if cls.real_type_name is None:
            del seobject.sepolicy.get_real_type_name
        else:
            seobject.sepolicy.get_real_type_name = cls.real_type_name
        semanage.semanage_disconnect(cls.sh)
        semanage.semanage_handle_destroy(cls.sh)
        semanage.semanage_set_root("/")
        shutil.rmtree(cls.root)

    def setUp(self):
        # Bypass semanageRecords.__init__(), which consults the policy
        # configuration of the running system, and do by hand what it and
        # ibendportRecords.__init__() would have done.
        self.records = object.__new__(seobject.ibendportRecords)
        self.records.sh = self.sh
        self.records.noreload = True
        self.records.mylog = seobject.nulllogger()
        self.records.valid_types = set(["test_ibendport_t", "other_ibendport_t"])
        seobject.is_mls_enabled = semanage.semanage_mls_enabled(self.sh)

    def add(self, ibendport, ibdev_name, setype):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.records.add(ibendport, ibdev_name, "", setype)
        return out.getvalue()

    def test_add_defined_in_policy(self):
        self.assertEqual(self.records.get_all()[(1, "mlx5_0")], ("test_ibendport_t", "s0"))
        self.assertNotIn((1, "mlx5_0"), self.records.get_all(True))

        out = self.add("1", "mlx5_0", "other_ibendport_t")
        self.assertIn("mlx5_0/1", out)
        self.assertEqual(self.records.get_all(True)[(1, "mlx5_0")], ("other_ibendport_t", "s0"))

    def test_add_defined_locally(self):
        out = self.add("2", "mlx5_0", "test_ibendport_t")
        self.assertEqual(out, "")
        self.assertEqual(self.records.get_all(True)[(2, "mlx5_0")], ("test_ibendport_t", "s0"))

        out = self.add("2", "mlx5_0", "other_ibendport_t")
        self.assertIn("mlx5_0/2", out)
        self.assertEqual(self.records.get_all(True)[(2, "mlx5_0")], ("other_ibendport_t", "s0"))


if __name__ == "__main__":
    unittest.main()
