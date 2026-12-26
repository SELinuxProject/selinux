#!/usr/bin/python3
#
# Exercise the checks seobject.fcontextRecords makes of a file specification
# against the path equivalences (file_contexts.subs and subs_dist), using a
# private, throw-away policy store. This needs neither root nor an SELinux
# enabled system, only the semanage bindings and seobject importable.

import os
import shutil
import sys
import tempfile
import types
import unittest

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

# Specifications which only match paths that are substituted because of the
# equivalence "/srv/tenants /var/tenants", and the ones to use instead.
SHADOWED = {
    "/srv/tenants": "/var/tenants",
    "/srv/tenants(/.*)?": "/var/tenants(/.*)?",
    "/srv/tenants(/closed)?": "/var/tenants(/closed)?",
    "/srv/tenants/closed": "/var/tenants/closed",
    "/srv/tenants/closed(/.*)?": "/var/tenants/closed(/.*)?",
}

# Specifications which match paths that are not substituted.
NOT_SHADOWED = [
    "/srv",
    "/srv(/.*)?",
    "/srv/tenants2",
    "/srv/tenants2(/.*)?",
    "/srv/tenants-old/closed",
    "/srv/tenants(2)?",
    "/srv/tenants.*",
    "/var/tenants",
    "/var/tenants(/.*)?",
]


class FcontextEquivTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        # libsemanage works out the paths of the store once in a process,
        # so all tests have to use the same root.
        cls.root = tempfile.mkdtemp(prefix="semanage-fcontext-test-")
        semanage.semanage_set_root(cls.root)

    @classmethod
    def tearDownClass(cls):
        semanage.semanage_set_root("/")
        shutil.rmtree(cls.root)

    def setUp(self):
        # a new store for each test
        for name in os.listdir(self.root):
            shutil.rmtree(os.path.join(self.root, name))
        os.makedirs(os.path.join(self.root, "etc", "selinux"))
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

        # Bypass fcontextRecords.__init__(), which consults the policy
        # configuration and the path equivalences of the running system.
        seobject.is_mls_enabled = 1
        self.records = object.__new__(seobject.fcontextRecords)
        self.records.sh = self.sh
        self.records.noreload = True
        self.records.mylog = seobject.nulllogger()
        self.records.equiv = {}
        self.records.equiv_dist = {}
        self.records.equal_ind = False
        # fcontextRecords.commit() writes the equivalences to the
        # file_contexts.subs of the running system: never let it. Nor let
        # begin() replace those of the test with what that file holds.
        self.records.commit = self.commit
        self.records.read_equiv = lambda: None

    def tearDown(self):
        semanage.semanage_disconnect(self.sh)
        semanage.semanage_handle_destroy(self.sh)

    def commit(self):
        self.records.equal_ind = False
        seobject.semanageRecords.commit(self.records)

    def local_specs(self):
        return sorted(spec for spec, ftype in self.records.get_all(True))

    def set_equiv(self, name):
        self.records.equiv = {}
        self.records.equiv_dist = {}
        setattr(self.records, name, {"/srv/tenants": "/var/tenants"})

    def test_validate(self):
        for name in ("equiv", "equiv_dist"):
            self.set_equiv(name)
            for spec, instead in SHADOWED.items():
                with self.assertRaises(ValueError, msg=spec) as cm:
                    self.records.validate(spec)
                self.assertIn("conflicts with equivalency rule '/srv/tenants /var/tenants'", str(cm.exception))
                self.assertIn("Try adding '%s' instead" % instead, str(cm.exception))
            for spec in NOT_SHADOWED:
                self.records.validate(spec)

    def test_add(self):
        for name in ("equiv", "equiv_dist"):
            self.set_equiv(name)
            for spec in SHADOWED:
                with self.assertRaises(ValueError, msg=spec):
                    self.records.add(spec, "<<none>>")
            self.assertEqual(self.local_specs(), [])

        for spec in NOT_SHADOWED:
            self.records.add(spec, "<<none>>")
        self.assertEqual(self.local_specs(), sorted(NOT_SHADOWED))

    def test_modify(self):
        # A specification stored before the equivalence was defined can
        # still be deleted, but no longer be modified.
        self.records.add("/srv/tenants(/.*)?", "<<none>>")
        self.set_equiv("equiv")
        with self.assertRaises(ValueError):
            self.records.modify("/srv/tenants(/.*)?", "<<none>>", "", "", "")
        self.records.delete("/srv/tenants(/.*)?", "")
        self.assertEqual(self.local_specs(), [])

    def test_add_equal(self):
        # An equivalence of the distribution can be replaced by a local one
        # for the same path, but there can be none below it.
        self.set_equiv("equiv_dist")
        self.records.add_equal("/srv/tenants", "/var/archive")
        self.assertEqual(self.records.equiv, {"/srv/tenants": "/var/archive"})

        self.set_equiv("equiv_dist")
        with self.assertRaises(ValueError):
            self.records.add_equal("/srv/tenants/closed", "/var/archive")
        self.assertEqual(self.records.equiv, {})

    def test_modify_equal(self):
        # As when it is added, an equivalence must not get a substitute
        # that ends with '/': libselinux would look "/srv/chroot/etc/shadow"
        # up as "/etc//shadow", which only the entries for all of /etc match.
        self.records.equiv = {"/srv/chroot/etc": "/etc", "/srv/chroot": "/mnt"}
        for substitute in ("/etc/", "/usr/etc/", "//"):
            with self.assertRaises(ValueError, msg=substitute) as cm:
                self.records.modify_equal("/srv/chroot/etc", substitute)
            self.assertIn("not allowed to end with '/'", str(cm.exception))
            self.assertEqual(self.records.equiv["/srv/chroot/etc"], "/etc")
            self.assertFalse(self.records.equal_ind)

        self.records.modify_equal("/srv/chroot/etc", "/usr/etc")
        self.assertEqual(self.records.equiv["/srv/chroot/etc"], "/usr/etc")
        # the root directory stays a valid substitute
        self.records.modify_equal("/srv/chroot", "/")
        self.assertEqual(self.records.equiv["/srv/chroot"], "/")



if __name__ == "__main__":
    unittest.main()
