#!/usr/bin/python3
#
# Run "semanage user" against a private, throw-away policy store and check
# that modifying an SELinux user only changes the attributes named on the
# command line. Like test-permissive-store.py, this needs neither root nor
# an SELinux enabled system, only the semanage bindings.

import importlib.machinery
import importlib.util
import os
import shutil
import sys
import tempfile
import types
import unittest
from unittest import mock

import semanage

# seobject imports sepolicy (which requires setools) at module level. The
# only use made of it here is semanage -R asking for the list of roles,
# which is mocked below. Provide an empty placeholder when setools is not
# available, e.g. in CI.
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

# Test the seobject.py and the semanage script of this source tree.
SRCDIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, SRCDIR)

import seobject


def load_semanage_script():
    # The semanage script has no .py suffix, so it cannot simply be imported.
    loader = importlib.machinery.SourceFileLoader("semanage_script", os.path.join(SRCDIR, "semanage"))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


# staff_u is defined by the policy with a labeling prefix, a default level
# and a range which all differ from what semanage user -a defaults to.
BASE_CIL = b"""
(handleunknown allow)
(mls true)
(sid security)
(sidorder (security))
(sensitivity s0)
(sensitivity s1)
(sensitivityorder (s0 s1))
(category c0)
(category c1)
(category c2)
(categoryorder (c0 c1 c2))
(sensitivitycategory s0 (range c0 c2))
(sensitivitycategory s1 (range c0 c2))
(class test_class (test_perm))
(classorder (test_class))
(role object_r)
(role staff_r)
(role sysadm_r)
(type test_t)
(roletype object_r test_t)
(roletype staff_r test_t)
(roletype sysadm_r test_t)
(allow test_t self (test_class (test_perm)))
(user system_u)
(userrole system_u object_r)
(userlevel system_u (s0))
(userrange system_u ((s0) (s1 (range c0 c2))))
(sidcontext security (system_u object_r test_t ((s0) (s0))))
(user staff_u)
(userrole staff_u staff_r)
(userprefix staff_u staff)
(userlevel staff_u (s1))
(userrange staff_u ((s0) (s1 (range c0 c2))))
"""

STORE = "store"


class UserModifyTests(unittest.TestCase):

    # libsemanage sets up the paths of the policy store once per process,
    # hence one store for all tests; setUp() arranges for the local changes
    # of a test to be dropped again.
    @classmethod
    def setUpClass(cls):
        cls.root = tempfile.mkdtemp(prefix="semanage-user-test-")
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

        # Build the policy, so that the users it defines can be queried.
        semanage.semanage_begin_transaction(cls.sh)
        semanage.semanage_set_rebuild(cls.sh, 1)
        semanage.semanage_commit(cls.sh)

        cls.semanage = load_semanage_script()

    @classmethod
    def tearDownClass(cls):
        semanage.semanage_disconnect(cls.sh)
        semanage.semanage_handle_destroy(cls.sh)
        semanage.semanage_set_root("/")
        shutil.rmtree(cls.root)

    def setUp(self):
        # Have semanage work on this handle instead of opening the policy
        # store of the running system, and keep it from logging the changes.
        # semanage user -R only accepts the roles sepolicy finds in the
        # policy of the running system.
        patches = (
            (seobject.semanageRecords, "handle", self.sh),
            (seobject, "is_mls_enabled", semanage.semanage_mls_enabled(self.sh)),
            (seobject, "logger", seobject.nulllogger),
            (sys.modules["sepolicy"], "get_all_roles", lambda: ["object_r", "staff_r", "sysadm_r"]),
        )
        for target, attribute, value in patches:
            patcher = mock.patch.object(target, attribute, value, create=True)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.assertEqual(seobject.is_mls_enabled, 1)
        self.addCleanup(seobject.seluserRecords().deleteall)

    def run_semanage(self, *argv):
        # What semanage does with each line of "semanage import"
        args = self.semanage.createCommandParser().parse_args(argv)
        args.func(args)

    def get_user(self, name):
        # (labeling prefix, MLS level, MLS range, roles)
        return seobject.seluserRecords().get_all()[name]

    def test_modify_range_only(self):
        self.assertEqual(self.get_user("staff_u"), ("staff", "s1", "s0-s1:c0.c2", "staff_r"))

        self.run_semanage("user", "-m", "-r", "s0-s1:c0", "staff_u")
        self.assertEqual(self.get_user("staff_u"), ("staff", "s1", "s0-s1:c0", "staff_r"))

    def test_modify_roles_only(self):
        self.run_semanage("user", "-m", "-R", "staff_r sysadm_r", "staff_u")
        prefix, level, mlsrange, roles = self.get_user("staff_u")
        self.assertEqual((prefix, level, mlsrange), ("staff", "s1", "s0-s1:c0.c2"))
        self.assertEqual(sorted(roles.split()), ["staff_r", "sysadm_r"])

    def test_modify_level_and_prefix(self):
        self.run_semanage("user", "-m", "-L", "s0", "staff_u")
        self.assertEqual(self.get_user("staff_u"), ("staff", "s0", "s0-s1:c0.c2", "staff_r"))

        self.run_semanage("user", "-m", "-P", "user", "staff_u")
        self.assertEqual(self.get_user("staff_u"), ("user", "s0", "s0-s1:c0.c2", "staff_r"))

    def test_prefix_not_storable(self):
        # users_extra holds "user NAME prefix VALUE;" on one line: a prefix
        # that could not be read back from there must be refused, not be
        # written to a store that can then no longer be read.
        for prefix in ("a;b", ";", " staff", "a\nb"):
            with self.subTest(prefix=prefix):
                with self.assertRaises((ValueError, OSError)):
                    self.run_semanage("user", "-m", "-P", prefix, "staff_u")
                with self.assertRaises((ValueError, OSError)):
                    self.run_semanage("user", "-a", "-R", "staff_r", "-P", prefix, "test_u")
                self.assertNotIn("test_u", seobject.seluserRecords().get_all())
                self.assertEqual(self.get_user("staff_u"), ("staff", "s1", "s0-s1:c0.c2", "staff_r"))

    def test_modify_nothing(self):
        with self.assertRaises(ValueError):
            self.run_semanage("user", "-m", "staff_u")
        self.assertEqual(self.get_user("staff_u"), ("staff", "s1", "s0-s1:c0.c2", "staff_r"))

    def test_add_defaults(self):
        self.run_semanage("user", "-a", "-R", "staff_r", "test_u")
        self.assertEqual(self.get_user("test_u"), ("user", "s0", "s0", "staff_r"))

    def test_add_existing_user(self):
        # semanage user -a modifies a user which is already defined.
        self.run_semanage("user", "-a", "-R", "staff_r", "-r", "s0-s1:c0", "staff_u")
        self.assertEqual(self.get_user("staff_u"), ("staff", "s1", "s0-s1:c0", "staff_r"))

    def test_export_import_default_prefix(self):
        # A local prefix has to be exported even when it is "user", as it
        # is not the one the policy gives to staff_u.
        self.run_semanage("user", "-m", "-P", "user", "staff_u")
        customized = seobject.seluserRecords().customized()
        self.assertEqual(customized, ["-a -L s1 -r s0-s1:c0.c2 -R 'staff_r' -P user staff_u"])

        self.run_semanage("user", "-D")
        self.assertEqual(self.get_user("staff_u"), ("staff", "s1", "s0-s1:c0.c2", "staff_r"))

        self.run_semanage("user", *self.semanage.mkargv(customized[0]))
        self.assertEqual(self.get_user("staff_u"), ("user", "s1", "s0-s1:c0.c2", "staff_r"))


if __name__ == "__main__":
    unittest.main()
