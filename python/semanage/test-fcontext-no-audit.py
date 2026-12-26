#!/usr/bin/python3
#
# Exercise the modifying operations of seobject.fcontextRecords when the
# Python audit bindings are not available, i.e. when seobject falls back to
# its syslog logger. This runs against a private, throw-away policy store and
# needs neither root nor an SELinux enabled system, only the selinux and
# semanage bindings and seobject importable.

import os
import shutil
import sys
import tempfile
import types
import unittest
from unittest import mock

import selinux
import semanage

# Make "import audit" raise ImportError in seobject, whether or not the
# bindings are installed.
sys.modules["audit"] = None

# seobject imports sepolicy (which requires setools) at module level. Provide
# an empty placeholder when setools is not available, e.g. in CI; the one
# sepolicy function the file context operations call is replaced in setUp().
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
(roletype object_r other_t)
(type other_t)
(sidcontext security (system_u object_r test_t ((s0) (s0))))
(class test_class (test_perm))
(classorder (test_class))
(allow test_t self (test_class (test_perm)))
"""

STORE = "store"


class FcontextNoAuditTests(unittest.TestCase):

    # libsemanage computes the paths of the store once per process, so all
    # tests share one root.
    @classmethod
    def setUpClass(cls):
        cls.root = tempfile.mkdtemp(prefix="semanage-fcontext-test-")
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

        # fcontextRecords.commit() writes the equivalence rules to
        # file_contexts.subs below the policy root.
        policy_root = os.path.join(cls.root, "etc", "selinux", STORE)
        os.makedirs(os.path.join(policy_root, "contexts", "files"))
        selinux.selinux_set_policy_root(policy_root)
        cls.subs_file = selinux.selinux_file_context_subs_path()

        semanage.semanage_set_root(cls.root)

    @classmethod
    def tearDownClass(cls):
        semanage.semanage_set_root("/")
        selinux.selinux_reset_config()
        shutil.rmtree(cls.root)

    def setUp(self):
        self.sh = semanage.semanage_handle_create()
        self.assertIsNotNone(self.sh)
        semanage.semanage_set_create_store(self.sh, 1)
        semanage.semanage_set_reload(self.sh, 0)
        # Do not spawn setfiles to validate file contexts: the host setfiles
        # may not match the libsepol this test was built against (or may not
        # exist at all).
        semanage.semanage_set_check_contexts(self.sh, 0)
        semanage.semanage_set_store_root(self.sh, "")
        semanage.semanage_select_store(self.sh, STORE, semanage.SEMANAGE_CON_DIRECT)
        self.assertGreaterEqual(semanage.semanage_connect(self.sh), 0)

        # Bypass fcontextRecords.__init__(), which consults the policy
        # configuration and the policy of the running system.
        self.records = object.__new__(seobject.fcontextRecords)
        self.records.sh = self.sh
        self.records.noreload = True
        self.records.mylog = seobject.logger()
        self.records.valid_types = ["test_t", "other_t"]
        self.records.equiv = {}
        self.records.equiv_dist = {}
        self.records.equal_ind = False
        seobject.is_mls_enabled = 1

        patcher = mock.patch.object(seobject.sepolicy, "get_real_type_name",
                                    lambda name: name, create=True)
        patcher.start()
        self.addCleanup(patcher.stop)

        # Collect what the fallback logger sends to syslog.
        self.messages = []
        patcher = mock.patch.object(seobject.syslog, "syslog",
                                    lambda priority, message: self.messages.append(message))
        patcher.start()
        self.addCleanup(patcher.stop)

    def tearDown(self):
        semanage.semanage_disconnect(self.sh)
        semanage.semanage_handle_destroy(self.sh)

    def local(self):
        return self.records.get_all(locallist=1)

    def test_fallback_logger(self):
        # The audit logger keeps an audit_fd, the syslog one does not.
        self.assertFalse(hasattr(seobject.logger, "audit_fd"))

    def test_add_modify_delete(self):
        spec = "/srv/www(/.*)?"
        self.assertEqual(self.local(), {})

        self.records.add(spec, "test_t", "", "s0", "system_u")
        self.assertEqual(self.local(),
                         {(spec, "all files"): ("system_u", "object_r", "test_t", "s0")})

        self.records.modify(spec, "other_t", "", "", "")
        self.assertEqual(self.local(),
                         {(spec, "all files"): ("system_u", "object_r", "other_t", "s0")})

        self.records.delete(spec, "")
        self.assertEqual(self.local(), {})

        for message in (
                'Successful:  resrc=fcontext op=add tglob="%s" ftype=any tcontext=system_u:object_r:test_t:s0' % spec,
                'Successful:  resrc=fcontext op=modify tglob="%s" ftype=any tcontext=system_u:object_r:other_t:s0' % spec,
                'Successful:  resrc=fcontext op=delete tglob="%s" ftype=any' % spec):
            self.assertIn(message, self.messages)

    def test_deleteall(self):
        self.records.add("/srv/www(/.*)?", "test_t", "", "s0", "system_u")
        self.records.add("/srv/ftp", "other_t", "d", "s0", "system_u")
        self.assertEqual(len(self.local()), 2)

        self.records.deleteall()
        self.assertEqual(self.local(), {})

    def test_equal(self):
        self.records.add_equal("/srv/web", "/var/www")
        self.assertEqual(self.records.equiv, {"/srv/web": "/var/www"})
        with open(self.subs_file) as f:
            self.assertEqual(f.read(), "/srv/web /var/www\n")

        # Adding an existing equivalence modifies it instead.
        self.records.add_equal("/srv/web", "/var/lib/www")
        self.records.modify_equal("/srv/web", "/usr/share/www")
        with open(self.subs_file) as f:
            self.assertEqual(f.read(), "/srv/web /usr/share/www\n")

        self.records.delete("/srv/web", "")
        self.assertEqual(self.records.equiv, {})
        with open(self.subs_file) as f:
            self.assertEqual(f.read(), "")

        for message in (
                'Successful:  resrc=fcontext op=add-equal sglob="/srv/web" tglob="/var/www"',
                'Successful:  resrc=fcontext op=modify-equal sglob="/srv/web" tglob="/var/lib/www"',
                'Successful:  resrc=fcontext op=modify-equal sglob="/srv/web" tglob="/usr/share/www"',
                'Successful:  resrc=fcontext op=delete-equal tglob="/srv/web"'):
            self.assertIn(message, self.messages)


if __name__ == "__main__":
    unittest.main()
