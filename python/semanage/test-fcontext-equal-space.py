#!/usr/bin/python3
#
# Exercise the file context equivalence operations of
# seobject.fcontextRecords against a private file_contexts.subs, checking
# that every line they write can be read back as one "target substitute"
# pair. This needs neither root nor an SELinux enabled system, only the
# selinux and semanage bindings and seobject importable.

import io
import os
import shutil
import sys
import tempfile
import types
import unittest
from unittest import mock

# Leave no __pycache__ directory behind
sys.dont_write_bytecode = True
# seobject imports sepolicy (which requires setools) at module level, but
# the equivalence operations exercised here never use it. Provide empty
# placeholders when setools is not available, e.g. in CI.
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

# The equivalence operations format their audit records with the audit
# bindings, which seobject leaves undefined when they cannot be imported.
if not hasattr(seobject, "audit"):
    seobject.audit = types.ModuleType("audit")
    seobject.audit.audit_encode_nv_string = lambda name, value, _: "%s=%s" % (name, value)

# Paths that cannot be one field of a line of file_contexts.subs.
BAD_PATHS = (
    "",
    "/srv/web archive",
    "/srv/web\tarchive",
    "/srv/web\n/etc",
    "/srv/web\rarchive",
    "/srv/web\x0barchive",
    "/srv/web\x0carchive",
    "/srv/web\x1carchive",
    "/srv/web\u00a0archive",
    "/srv/web\u2028archive",
    " /srv/web",
    "/srv/web ",
)


class FcontextEqualTests(unittest.TestCase):

    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="semanage-fcontext-equal-test-")
        self.addCleanup(shutil.rmtree, self.dir)
        self.subs = os.path.join(self.dir, "file_contexts.subs")

        # Keep away from the policy of the running system: write a private
        # file_contexts.subs, and act as within a transaction, like
        # semanage import, so that libsemanage is not called at all.
        patcher = mock.patch.object(seobject.selinux, "selinux_file_context_subs_path", return_value=self.subs)
        patcher.start()
        self.addCleanup(patcher.stop)
        patcher = mock.patch.object(seobject.semanageRecords, "transaction", True)
        patcher.start()
        self.addCleanup(patcher.stop)

        # Bypass fcontextRecords.__init__(), which consults the policy
        # configuration of the running system.
        self.records = object.__new__(seobject.fcontextRecords)
        self.records.mylog = seobject.nulllogger()
        self.records.equiv = {}
        self.records.equiv_dist = {}
        self.records.equal_ind = False
        self.addCleanup(setattr, seobject.fcontextRecords, "equiv_pending", None)

    def read_subs(self):
        # The equivalences are given to libsemanage when the transaction is
        # committed: read what it would get as file_contexts.subs the way
        # fcontextRecords.__init__() reads the file.
        equiv = {}
        content = seobject.fcontextRecords.pending_subs()
        if content is None:
            return equiv
        with io.StringIO(content) as fd:
            for i in fd.readlines():
                i = i.strip()
                if len(i) == 0:
                    continue
                if i.startswith("#"):
                    continue
                target, substitute = i.split()
                equiv[target] = substitute
        return equiv

    def test_add_modify(self):
        self.records.add_equal("/data/archive", "/srv/web")
        self.assertEqual(self.read_subs(), {"/data/archive": "/srv/web"})

        self.records.add_equal("/data/archive", "/srv/ftp")
        self.assertEqual(self.read_subs(), {"/data/archive": "/srv/ftp"})

        self.records.modify_equal("/data/archive", "/srv/web")
        self.assertEqual(self.read_subs(), {"/data/archive": "/srv/web"})

        self.records.add_equal("/data/site", "/srv/web")
        self.assertEqual(self.read_subs(), {"/data/archive": "/srv/web", "/data/site": "/srv/web"})

    def test_add_bad_substitute(self):
        for path in BAD_PATHS:
            with self.subTest(substitute=path):
                self.assertRaises(ValueError, self.records.add_equal, "/data/archive", path)
                self.assertEqual(self.records.equiv, {})
                self.assertFalse(os.path.exists(self.subs))

    def test_add_bad_target(self):
        for path in BAD_PATHS:
            with self.subTest(target=path):
                self.assertRaises(ValueError, self.records.add_equal, path, "/srv/web")
                self.assertEqual(self.records.equiv, {})
                self.assertFalse(os.path.exists(self.subs))

    def test_add_existing_bad_substitute(self):
        self.records.add_equal("/data/archive", "/srv/web")
        for path in BAD_PATHS:
            with self.subTest(substitute=path):
                self.assertRaises(ValueError, self.records.add_equal, "/data/archive", path)
                self.assertEqual(self.records.equiv, {"/data/archive": "/srv/web"})
                self.assertEqual(self.read_subs(), {"/data/archive": "/srv/web"})

    def test_modify_bad_substitute(self):
        self.records.add_equal("/data/archive", "/srv/web")
        for path in BAD_PATHS:
            with self.subTest(substitute=path):
                self.assertRaises(ValueError, self.records.modify_equal, "/data/archive", path)
                self.assertEqual(self.records.equiv, {"/data/archive": "/srv/web"})
                self.assertEqual(self.read_subs(), {"/data/archive": "/srv/web"})


if __name__ == "__main__":
    unittest.main()
