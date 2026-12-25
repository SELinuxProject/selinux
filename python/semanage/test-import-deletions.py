#!/usr/bin/python3
#
# Run semanage import against a private, throw-away policy store and check
# which lines it applies first, in a transaction of their own: the lines
# that delete, and not a line that only has "-d" in a path or in a name.
# This needs neither root nor an SELinux enabled system, only the semanage
# bindings and seobject importable.

import importlib.machinery
import importlib.util
import io
import os
import shutil
import sys
import tempfile
import types
import unittest
from unittest import mock

import semanage

# seobject imports sepolicy (which requires setools) at module level. Provide
# empty placeholders when they are not available, e.g. in CI; the few
# attributes used here are replaced for each test anyway.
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

# The semanage command, for its handleImport()
loader = importlib.machinery.SourceFileLoader(
    "semanage_command",
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "semanage"))
command = importlib.util.module_from_spec(
    importlib.util.spec_from_loader(loader.name, loader))
sys.dont_write_bytecode = True
loader.exec_module(command)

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
(roletype object_r test_data_t)
(type test_t)
(type test_data_t)
(sidcontext security (system_u object_r test_t ((s0) (s0))))
(class test_class (test_perm))
(classorder (test_class))
(allow test_t self (test_class (test_perm)))
"""

MODULE_CIL = b"""
(type test_module_t)
"""

STORE = "store"
MODULE = "test_module"

# Local file context rules are matched last to first: where two of them
# match a path, the one that was added later gives the label.
SRV = "fcontext -a -f a -t test_t -r 's0' '/srv(/.*)?'\n"
SRV_DATA = "fcontext -a -f a -t test_data_t -r 's0' '/srv/pg-data(/.*)?'\n"
SRV_UPPER = "fcontext -a -f a -t test_data_t -r 's0' '/srv/pg-Data(/.*)?'\n"
OPT = "fcontext -a -f a -t test_t -r 's0' '/opt(/.*)?'\n"


class ImportDeletionsTests(unittest.TestCase):

    # libsemanage computes its paths once per process, so the tests share
    # one root and each gets a new store.
    @classmethod
    def setUpClass(cls):
        cls.root = tempfile.mkdtemp(prefix="semanage-import-test-")
        os.makedirs(os.path.join(cls.root, "etc", "selinux"))
        with open(os.path.join(cls.root, "etc", "selinux", "semanage.conf"), "w") as f:
            f.write("disable-genhomedircon = true\n")
            f.write("[sefcontext_compile]\n")
            f.write("path = /bin/true\n")
            f.write("args = $@\n")
            f.write("[end]\n")
        semanage.semanage_set_root(cls.root)

    @classmethod
    def tearDownClass(cls):
        semanage.semanage_set_root("/")
        shutil.rmtree(cls.root)

    def setUp(self):
        for name in (STORE, "final", "subs"):
            self.addCleanup(shutil.rmtree, os.path.join(self.root, name), True)

        for name, cil in (("base", BASE_CIL), (MODULE, MODULE_CIL)):
            module = os.path.join(self.root, STORE, "active", "modules", "100", name)
            os.makedirs(module)
            with open(os.path.join(module, "cil"), "wb") as f:
                f.write(cil)
            with open(os.path.join(module, "lang_ext"), "w") as f:
                f.write("cil")

        self.sh = semanage.semanage_handle_create()
        self.assertIsNotNone(self.sh)
        self.addCleanup(semanage.semanage_handle_destroy, self.sh)
        semanage.semanage_set_create_store(self.sh, 1)
        semanage.semanage_set_reload(self.sh, 0)
        # Do not spawn setfiles to validate the file contexts: the one of
        # the host may not match the libsepol this test runs with.
        semanage.semanage_set_check_contexts(self.sh, 0)
        semanage.semanage_set_store_root(self.sh, "")
        semanage.semanage_select_store(self.sh, STORE, semanage.SEMANAGE_CON_DIRECT)
        self.assertGreaterEqual(semanage.semanage_connect(self.sh), 0)
        self.addCleanup(semanage.semanage_disconnect, self.sh)

        # Build the policy of the new store
        self.assertGreaterEqual(semanage.semanage_begin_transaction(self.sh), 0)
        semanage.semanage_set_rebuild(self.sh, 1)
        self.assertGreaterEqual(semanage.semanage_commit(self.sh), 0)
        semanage.semanage_set_rebuild(self.sh, 0)

        # semanageRecords.__init__() consults the policy configuration of
        # the running system: have every record class use the test store.
        sh = self.sh

        def init(records, args=None):
            records.sh = sh
            records.args = args
            records.store = ""
            records.noreload = True
            records.mylog = seobject.nulllogger()

        # Answer for the policy of the test store what seobject and the
        # command ask sepolicy about the running one, and keep the file
        # context equivalences, the accounts, the login mappings and the
        # audit bindings of this system out of it.
        subs = os.path.join(self.root, "subs")
        os.mkdir(subs)
        types_of = [{"types": ["test_t", "test_data_t"]}]
        audit = types.SimpleNamespace(
            audit_encode_nv_string=lambda name, value, size: "%s=%s" % (name, value))
        for target, name, value in (
                (seobject.semanageRecords, "__init__", init),
                (seobject, "is_mls_enabled", 1),
                (seobject, "untranslate", lambda level: level),
                (seobject, "audit", audit),
                (seobject.sepolicy, "ATTRIBUTE", "attribute"),
                (seobject.sepolicy, "info", lambda setype, name: iter(types_of)),
                (seobject.sepolicy, "get_real_type_name", lambda name: name),
                (seobject.sepolicy, "get_all_roles", lambda: ["user_r"]),
                (seobject.selinux, "selinux_file_context_subs_path",
                 lambda: os.path.join(subs, "file_contexts.subs")),
                (seobject.selinux, "selinux_file_context_subs_dist_path",
                 lambda: os.path.join(subs, "file_contexts.subs_dist")),
                (seobject.selinux, "getseuserbyname", mock.Mock(side_effect=OSError)),
                (seobject.pwd, "getpwnam", mock.Mock())):
            patch = mock.patch.object(target, name, value, create=True)
            patch.start()
            self.addCleanup(patch.stop)
        self.addCleanup(setattr, seobject.semanageRecords, "transaction", False)

    def specs(self):
        # The local file context rules, in the order of file_contexts.local
        rc, fcontexts = semanage.semanage_fcontext_list_local(self.sh)
        self.assertGreaterEqual(rc, 0)
        return [semanage.semanage_fcontext_get_expr(fcontext) for fcontext in fcontexts]

    def logins(self):
        return {name: login[0] for name, login in seobject.loginRecords().get_all(True).items()}

    def disabled(self):
        return [module[0] for module in seobject.moduleRecords().get_all() if not module[1]]

    def do_import(self, lines, look):
        # Returns what look() finds after each commit of the import
        seen = []
        finish = seobject.semanageRecords.finish

        def finish_and_look(records):
            finish(records)
            seen.append(look())

        args = types.SimpleNamespace(noreload=True)
        with mock.patch.object(sys, "stdin", io.StringIO(lines)), \
                mock.patch.object(seobject.semanageRecords, "finish", finish_and_look):
            command.handleImport(args)
        return seen

    def test_path_with_option_text(self):
        # "-d" and "-D" are parts of these paths, nothing is deleted
        seen = self.do_import(SRV + SRV_DATA + SRV_UPPER + OPT, self.specs)
        self.assertEqual(seen, [["/srv(/.*)?", "/srv/pg-data(/.*)?", "/srv/pg-Data(/.*)?", "/opt(/.*)?"]])

    def test_export_import(self):
        specs = ["/srv(/.*)?", "/srv/pg-data(/.*)?"]
        self.assertEqual(self.do_import(SRV + SRV_DATA, self.specs), [specs])
        # What semanage export writes for the file contexts
        lines = ["fcontext -D\n"]
        lines += ["fcontext %s\n" % line for line in seobject.fcontextRecords().customized()]
        self.assertEqual(len(lines), 3)
        self.assertEqual(self.do_import("".join(lines), self.specs), [[], specs])

    def test_name_with_option_text(self):
        # The login is mapped to a user that the same transaction adds,
        # in the order of semanage export
        lines = ("login -a -s test_u -r 's0' www-data\n"
                 "user -a -L s0 -r s0 -R 'user_r' test_u\n")
        self.assertEqual(self.do_import(lines, self.logins), [{"www-data": "test_u"}])
        seen = self.do_import("login -D\nuser -D\n" + lines, self.logins)
        self.assertEqual(seen, [{}, {"www-data": "test_u"}])

    def test_delete(self):
        self.assertEqual(self.do_import(SRV + OPT, self.specs), [["/srv(/.*)?", "/opt(/.*)?"]])
        # A rule is removed first and then added again, behind the others
        seen = self.do_import(SRV + "fcontext -d -f a '/srv(/.*)?'\n", self.specs)
        self.assertEqual(seen, [["/opt(/.*)?"], ["/opt(/.*)?", "/srv(/.*)?"]])
        seen = self.do_import(OPT + "fcontext --delete -f a '/opt(/.*)?'\n", self.specs)
        self.assertEqual(seen, [["/srv(/.*)?"], ["/srv(/.*)?", "/opt(/.*)?"]])

    def test_deleteall(self):
        self.assertEqual(self.do_import(SRV, self.specs), [["/srv(/.*)?"]])
        seen = self.do_import(OPT + "fcontext -D\n", self.specs)
        self.assertEqual(seen, [[], ["/opt(/.*)?"]])
        seen = self.do_import(SRV + "fcontext --deleteall\n", self.specs)
        self.assertEqual(seen, [[], ["/srv(/.*)?"]])

    def test_module_disable(self):
        # -d of a module disables it, in the first transaction as well
        seen = self.do_import(SRV + "module -d %s\n" % MODULE, self.disabled)
        self.assertEqual(seen, [[MODULE], [MODULE]])


if __name__ == "__main__":
    unittest.main()
