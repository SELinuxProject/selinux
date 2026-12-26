#!/usr/bin/python3
#
# Check that seobject.fcontextRecords changes file_contexts.subs, which is
# not part of the policy store, only together with the rest of a semanage
# transaction: not while the transaction is still open, and not when its
# commit fails. The file is written as a whole from what was read of it, so
# check as well that nothing is written when it could not all be read.
# Runs against a private, throw-away policy store and policy
# root, so it needs neither root nor an SELinux enabled system, only the
# selinux and semanage bindings.

import errno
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
TWO_SUBS = OLD_SUBS + "/srv/mirror /srv/payroll\n"


class CutShort:
    """A file whose first line can be read, and no more of it."""

    def __init__(self, fd):
        self.fd = fd

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.fd.close()

    def close(self):
        self.fd.close()

    def __iter__(self):
        yield self.fd.readline()
        raise OSError(errno.EIO, os.strerror(errno.EIO))

    def readlines(self):
        return list(self)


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

    def unreadable_subs(self, after, error=None):
        """Have the open of file_contexts.subs that follows the next
        @after ones fail with @error, or give a file that cannot be read
        to its end, once. The opens before and after it work."""
        policy_open = selinux.policy_open
        opens = []

        def one_failure(path, *args, **kwargs):
            if path != self.subs_path:
                return policy_open(path, *args, **kwargs)
            opens.append(path)
            if len(opens) != after + 1:
                return policy_open(path, *args, **kwargs)
            if error is not None:
                raise OSError(error, os.strerror(error), path)
            return CutShort(policy_open(path, *args, **kwargs))

        patcher = mock.patch.object(selinux, "policy_open", one_failure)
        patcher.start()
        self.addCleanup(patcher.stop)
        return opens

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

    def test_no_subs_file(self):
        # Only a file that is not there has no equivalences.
        seobject.fcontextRecords().add_equal("/srv/backup", "/srv/records")
        self.assertEqual(self.read_subs(), "/srv/backup /srv/records\n")

    def reread_fails(self, error):
        self.write_subs(OLD_SUBS)

        # The command reads the file when it starts, and again once it
        # has the transaction lock: that is the read which fails.
        records = seobject.fcontextRecords()
        opens = self.unreadable_subs(0, error)
        with self.assertRaises(ValueError):
            records.add_equal("/srv/backup", "/srv/records")
        self.assertEqual(len(opens), 1)

        # It is not taken for a file without equivalences, to which the
        # new one is added.
        self.assertEqual(self.read_subs(), OLD_SUBS)

    def test_reread_emfile(self):
        self.reread_fails(errno.EMFILE)

    def test_reread_eio(self):
        self.reread_fails(errno.EIO)

    def test_reread_cut_short(self):
        self.write_subs(TWO_SUBS)

        records = seobject.fcontextRecords()
        self.unreadable_subs(0)
        with self.assertRaises(ValueError):
            records.add_equal("/srv/backup", "/srv/records")

        # The equivalences after the one that could be read are not lost.
        self.assertEqual(self.read_subs(), TWO_SUBS)

    def test_first_read_fails(self):
        self.write_subs(OLD_SUBS)

        # As in "semanage import", where the transaction is open before
        # the command reads the file for the first time.
        trans = seobject.semanageRecords()
        trans.start()
        self.unreadable_subs(0, errno.EIO)
        with self.assertRaises(ValueError):
            seobject.fcontextRecords()
        self.assertEqual(self.read_subs(), OLD_SUBS)

    def test_line_is_no_equivalence(self):
        content = OLD_SUBS + "/srv/mirror\n"
        self.write_subs(content)

        with self.assertRaises(ValueError):
            seobject.fcontextRecords()
        self.assertEqual(self.read_subs(), content)

    def test_commit_after_failed_read(self):
        self.write_subs(TWO_SUBS)

        # A caller that goes on after the read has failed cannot have its
        # equivalences written in place of the file either.
        records = seobject.fcontextRecords()
        self.unreadable_subs(0, errno.EIO)
        with self.assertRaises(ValueError):
            records.begin()
        records.equiv = {"/srv/backup": "/srv/records"}
        records.equal_ind = True
        with self.assertRaises(ValueError):
            records.commit()
        self.assertEqual(self.read_subs(), TWO_SUBS)


if __name__ == "__main__":
    unittest.main()
