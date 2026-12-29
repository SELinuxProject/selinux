#!/usr/bin/python3
#
# Check that the lines which semanage export and semanage fcontext -E write
# for the local file context rules bring every rule back when semanage
# import reads them: also a rule with the context <<none>>, and the SELinux
# user of a rule. This uses a private, throw-away policy store and needs
# neither root nor an SELinux enabled system, only the semanage bindings
# and seobject importable.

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

# seobject imports sepolicy (which requires setools) at module level, but
# uses it here only to resolve the name of a type, which setUp() replaces.
# Provide empty placeholders when setools is not available, e.g. in CI.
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

# Test the seobject.py and the semanage command next to this file.
SRCDIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, SRCDIR)

import seobject  # noqa: E402

# The semanage command has no .py suffix, so name its loader explicitly.
loader = importlib.machinery.SourceFileLoader("semanage_command", os.path.join(SRCDIR, "semanage"))
semanage_command = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
sys.dont_write_bytecode = True
loader.exec_module(semanage_command)

BASE_CIL = b"""
(typeattribute cil_gen_require)
(roleattribute cil_gen_require)
(handleunknown allow)
(mls true)
(sid security)
(sidorder (security))
(sensitivity s0)
(sensitivityorder (s0))
(category c0)
(categoryorder (c0))
(sensitivitycategory s0 (c0))
(user system_u)
(userrole system_u object_r)
(userlevel system_u (s0))
(userrange system_u ((s0) (s0 (c0))))
(user staff_u)
(userrole staff_u object_r)
(userlevel staff_u (s0))
(userrange staff_u ((s0) (s0 (c0))))
(role object_r)
(roletype object_r test_t)
(roletype object_r other_t)
(type test_t)
(type other_t)
(sidcontext security (system_u object_r test_t ((s0) (s0))))
(class test_class (test_perm))
(classorder (test_class))
(allow test_t self (test_class (test_perm)))
(filecon "/policy(/.*)?" any (staff_u object_r test_t ((s0) (s0))))
"""

STORE = "store"

# For each local rule: the arguments of fcontextRecords.add() (file
# specification, type, file type option, range, SELinux user), the context
# that the rule then has (user, role, type, range; None for <<none>>), and
# the line that is exported for it.
RULES = [
    (("/range(/.*)?", "test_t", "a", "s0:c0", ""),
     ("system_u", "object_r", "test_t", "s0:c0"),
     "-a -f a -t test_t -s system_u -r 's0:c0' '/range(/.*)?'"),
    (("/user(/.*)?", "test_t", "d", "", "staff_u"),
     ("staff_u", "object_r", "test_t", "s0"),
     "-a -f d -t test_t -s staff_u -r 's0' '/user(/.*)?'"),
    (("/none(/.*)?", "<<none>>", "a", "", ""),
     None,
     "-a -f a -t '<<none>>' '/none(/.*)?'"),
    (("/none/file", "<<none>>", "f", "", ""),
     None,
     "-a -f f -t '<<none>>' '/none/file'"),
    # The policy has a rule for this specification, with another user. An
    # import line without the user would keep the user of that rule.
    (("/policy(/.*)?", "other_t", "a", "", "system_u"),
     ("system_u", "object_r", "other_t", "s0"),
     "-a -f a -t other_t -s system_u -r 's0' '/policy(/.*)?'"),
]


class FcontextExportTests(unittest.TestCase):

    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="semanage-fcontext-test-")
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

        semanage.semanage_set_root(self.root)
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

        # Build the policy of the store once: the rules are checked against
        # it, and one of them replaces a rule of the policy.
        self.assertGreaterEqual(semanage.semanage_begin_transaction(self.sh), 0)
        semanage.semanage_set_rebuild(self.sh, 1)
        self.assertGreaterEqual(semanage.semanage_commit(self.sh), 0)
        semanage.semanage_set_rebuild(self.sh, 0)

        # Bypass semanageRecords.__init__() and fcontextRecords.__init__(),
        # which consult the policy configuration of the running system.
        self.records = object.__new__(seobject.fcontextRecords)
        self.records.sh = self.sh
        self.records.noreload = True
        self.records.mylog = seobject.nulllogger()
        self.records.valid_types = ["test_t", "other_t"]
        self.records.equiv = {}
        self.records.equiv_dist = {}
        self.records.equal_ind = False

        # seobject defines is_mls_enabled only once it has connected, and
        # has the audit module only where python-audit is installed.
        # A transaction reads the path equivalences again when it begins:
        # give it a file of the test, not the one of the running system.
        subs = os.path.join(self.root, "file_contexts.subs")
        replaced = [(seobject, "is_mls_enabled", semanage.semanage_mls_enabled(self.sh)),
                    (seobject.sepolicy, "get_real_type_name", lambda name: name),
                    (seobject.selinux, "selinux_file_context_subs_path", lambda: subs)]
        if not hasattr(seobject, "audit"):
            replaced.append((seobject, "audit", types.SimpleNamespace(
                audit_encode_nv_string=lambda name, value, length: "%s=%s" % (name, value))))
        for target, name, value in replaced:
            patcher = mock.patch.object(target, name, value, create=True)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.addCleanup(setattr, seobject.semanageRecords, "transaction", False)

    def tearDown(self):
        semanage.semanage_disconnect(self.sh)
        semanage.semanage_handle_destroy(self.sh)
        semanage.semanage_set_root("/")
        shutil.rmtree(self.root)

    def import_line(self, line):
        # What semanage import does with a line of an export, on the
        # records of the test store.
        parser = semanage_command.createCommandParser(importing=True)
        args = parser.parse_args(semanage_command.mkargv("fcontext %s\n" % line))
        self.assertEqual(args.action, "add")
        self.records.add(args.file_spec, args.type, args.ftype, args.range, args.seuser)

    def test_export_import(self):
        self.assertEqual(seobject.is_mls_enabled, 1)
        rules = {}
        self.records.start()
        for (target, setype, ftype, serange, seuser), context, line in RULES:
            self.records.add(target, setype, ftype, serange, seuser)
            rules[(target, semanage.semanage_fcontext_get_type_str(seobject.file_types[ftype]))] = context
        self.records.finish()
        self.assertEqual(self.records.get_all(True), rules)

        exported = self.records.customized()

        # An export starts with "fcontext -D", and semanage import commits
        # the deletions before it adds the rules.
        self.records.start()
        for (target, setype, ftype, serange, seuser), context, line in RULES:
            self.records.delete(target, ftype)
        self.records.finish()
        self.assertEqual(self.records.get_all(True), {})

        self.records.start()
        for line in exported:
            self.import_line(line)
        self.records.finish()
        self.assertEqual(self.records.get_all(True), rules)

        # -f and -t stay the first options after -a: sepolicy gui and the
        # D-Bus client read the file type and the type by their position.
        self.assertEqual(exported, [line for args, context, line in RULES])


if __name__ == "__main__":
    unittest.main()
