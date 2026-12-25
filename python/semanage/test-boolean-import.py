#!/usr/bin/python3
#
# Remove the local customizations of booleans with the command and with
# semanage import, against a private, throw-away policy store, with plain
# files standing in for the booleans of selinuxfs. This needs neither root
# nor an SELinux enabled system, only the selinux and semanage bindings and
# seobject importable.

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

import selinux
import semanage

# seobject imports sepolicy (which requires setools) at module level, but
# the boolean record operations exercised here never use it. Provide an
# empty placeholder when setools is not available, e.g. in CI, so that the
# bindings themselves are still exercised.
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
(roletype object_r test_t)
(type test_t)
(sidcontext security (system_u object_r test_t ((s0) (s0))))
(class test_class (test_perm))
(classorder (test_class))
(allow test_t self (test_class (test_perm)))
(boolean test_off false)
(boolean test_other false)
(boolean test_on true)
"""

MODULE_CIL = b"""
(boolean test_module_bool false)
"""

STORE = "store"
MODULE = "test_module"
# The booleans of the policy and their values in it
DEFAULTS = {"test_off": 0, "test_other": 0, "test_on": 1, "test_module_bool": 0}


class BooleanImportTests(unittest.TestCase):

    # libsemanage computes its paths once per process, so the tests share
    # one root and each gets a new store.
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
        cls.selinuxfs = os.path.join(cls.root, "selinuxfs")
        selinux.set_selinuxmnt(cls.selinuxfs)
        semanage.semanage_set_root(cls.root)

    @classmethod
    def tearDownClass(cls):
        semanage.semanage_set_root("/")
        selinux.fini_selinuxmnt()
        shutil.rmtree(cls.root)

    def setUp(self):
        for name in (STORE, "final", "selinuxfs"):
            self.addCleanup(shutil.rmtree, os.path.join(self.root, name), True)

        for name, cil in (("base", BASE_CIL), (MODULE, MODULE_CIL)):
            module = os.path.join(self.root, STORE, "active", "modules", "100", name)
            os.makedirs(module)
            with open(os.path.join(module, "cil"), "wb") as f:
                f.write(cil)
            with open(os.path.join(module, "lang_ext"), "w") as f:
                f.write("cil")

        # Plain files stand in for the booleans of selinuxfs: the kernel
        # runs with the values of the policy.
        os.makedirs(os.path.join(self.selinuxfs, "booleans"))
        with open(os.path.join(self.selinuxfs, "commit_pending_bools"), "w") as f:
            f.write("0")
        for name, value in DEFAULTS.items():
            with open(os.path.join(self.selinuxfs, "booleans", name), "w") as f:
                f.write("%d %d" % (value, value))

        self.sh = semanage.semanage_handle_create()
        self.assertIsNotNone(self.sh)
        self.addCleanup(semanage.semanage_handle_destroy, self.sh)
        semanage.semanage_set_create_store(self.sh, 1)
        semanage.semanage_set_reload(self.sh, 0)
        semanage.semanage_set_check_contexts(self.sh, 0)
        semanage.semanage_set_store_root(self.sh, "")
        semanage.semanage_select_store(self.sh, STORE, semanage.SEMANAGE_CON_DIRECT)
        self.assertGreaterEqual(semanage.semanage_connect(self.sh), 0)
        self.addCleanup(semanage.semanage_disconnect, self.sh)

        # Build the policy of the new store: the booleans are read from it.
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

        patch = mock.patch.object(seobject.semanageRecords, "__init__", init)
        patch.start()
        self.addCleanup(patch.stop)
        self.addCleanup(setattr, seobject.semanageRecords, "transaction", False)
        self.addCleanup(setattr, seobject.booleanRecords, "reset_pending", [])

        self.records = seobject.booleanRecords()

    def active(self, name):
        return selinux.security_get_boolean_active(name)

    def customized(self):
        return {name: value[0] for name, value in self.records.get_all(True).items()}

    def customize(self, name, value):
        self.records.modify(name, value)
        self.assertEqual(self.customized(), {name: seobject.booleanRecords().dict[value.upper()]})
        self.assertEqual(self.active(name), 1 - DEFAULTS[name])

    def setsebool(self, name, value):
        # as setsebool without -P does
        selinux.security_set_boolean(name, value)
        selinux.security_commit_booleans()
        self.assertEqual(self.active(name), value)

    def do_import(self, lines):
        # Returns the active values after each commit of the import
        seen = []
        finish = seobject.semanageRecords.finish

        def finish_and_look(records):
            finish(records)
            seen.append({name: self.active(name) for name in DEFAULTS})

        args = types.SimpleNamespace(noreload=True)
        with mock.patch.object(sys, "stdin", io.StringIO(lines)), \
                mock.patch.object(seobject.semanageRecords, "finish", finish_and_look):
            command.handleImport(args)
        return seen

    def assertDefault(self, name):
        self.assertNotIn(name, self.customized())
        self.assertEqual(self.records.get_all()[name][0], DEFAULTS[name])
        self.assertEqual(self.active(name), DEFAULTS[name])

    def test_delete(self):
        self.customize("test_off", "on")
        self.records.delete("test_off")
        self.assertDefault("test_off")

    def test_deleteall(self):
        self.customize("test_off", "on")
        self.records.deleteall()
        self.assertDefault("test_off")

    def test_import_deleteall(self):
        self.customize("test_off", "on")
        self.do_import("boolean -D\n")
        self.assertDefault("test_off")

    def test_import_deleteall_default_on(self):
        self.customize("test_on", "off")
        self.do_import("boolean -D\n")
        self.assertDefault("test_on")

    def test_import_deleteall_switched_off(self):
        self.customize("test_off", "on")
        self.setsebool("test_off", 0)
        self.do_import("boolean -D\n")
        self.assertDefault("test_off")

    def test_import_deleteall_nothing(self):
        # Nothing was customized: a value set with setsebool stays
        self.setsebool("test_off", 1)
        self.do_import("boolean -D\n")
        self.assertEqual(self.customized(), {})
        self.assertEqual(self.active("test_off"), 1)

    def test_import_same(self):
        # What semanage export writes: the boolean never leaves its value
        self.customize("test_off", "on")
        seen = self.do_import("boolean -D\nboolean -m -1 test_off\n")
        self.assertEqual(self.customized(), {"test_off": 1})
        self.assertEqual([values["test_off"] for values in seen], [1, 1])

    def test_import_same_default_on(self):
        self.customize("test_on", "off")
        seen = self.do_import("boolean -D\nboolean -m -0 test_on\n")
        self.assertEqual(self.customized(), {"test_on": 0})
        self.assertEqual([values["test_on"] for values in seen], [0, 0])

    def test_import_fails(self):
        # The customization that the import has removed is there again
        self.customize("test_off", "on")
        with mock.patch.object(sys, "stderr", io.StringIO()) as stderr, \
                self.assertRaises(SystemExit) as cm:
            self.do_import("boolean -D\nboolean -m -1 test_other\nboolean -m -1 nosuch_bool\n")
        self.assertEqual(cm.exception.code, 1)
        self.assertIn("restoring the local customizations", stderr.getvalue())
        self.assertEqual(self.customized(), {"test_off": 1})
        self.assertEqual(self.active("test_off"), 1)
        self.assertDefault("test_other")

    def test_import_other(self):
        self.customize("test_off", "on")
        self.do_import("boolean -D\nboolean -m -1 test_other\n")
        self.assertEqual(self.customized(), {"test_other": 1})
        self.assertEqual(self.active("test_other"), 1)
        self.assertDefault("test_off")

    def test_import_module_disabled(self):
        # The boolean goes with its module, in the transaction that removes
        # the customization: there is nothing to reset.
        self.customize("test_module_bool", "on")
        self.do_import("boolean -D\nmodule -d %s\n" % MODULE)
        self.assertEqual(self.customized(), {})
        self.assertNotIn("test_module_bool", self.records.get_all())


if __name__ == "__main__":
    unittest.main()
