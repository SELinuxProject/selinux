#!/usr/bin/python3
#
# Run semanage import against a private, throw-away policy store and check
# which lines it applies first, in a transaction of their own: the lines
# that delete, and not a line that only has "-d" in a path or in a name;
# and that an import which fails leaves the customizations as they were.
# This needs neither root nor an SELinux enabled system, only the semanage
# bindings and seobject importable.

import importlib.machinery
import importlib.util
import io
import os
import shutil
import signal
import sys
import tempfile
import time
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
(category c0)
(categoryorder (c0))
(sensitivitycategory s0 (c0))
(user system_u)
(userrole system_u object_r)
(userlevel system_u (s0))
(userrange system_u ((s0) (s0 (c0))))
(role object_r)
(role user_r)
(role staff_r)
(roletype user_r test_t)
(roletype staff_r test_t)
(roletype object_r test_t)
(roletype object_r test_data_t)
(type test_t)
(type test_data_t)
(sidcontext security (system_u object_r test_t ((s0) (s0))))
(class test_class (test_perm))
(classorder (test_class))
(allow test_t self (test_class (test_perm)))
(filecon "/srv/tenants(/.*)?" any (system_u object_r test_t ((s0 (c0)) (s0 (c0)))))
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
            f.write("[load_policy]\n")
            f.write("path = /bin/sh\n")
            f.write("args = %s\n" % os.path.join(cls.root, "load.sh"))
            f.write("[end]\n")
        # The program that loads the policy, for the tests that have one
        # loaded: it refuses once when the file "refuse" is there, and then
        # also leaves a directory where libsemanage moves the store that
        # it has to take back.
        with open(os.path.join(cls.root, "load.sh"), "w") as f:
            f.write("cd %s || exit 2\n" % cls.root)
            f.write("[ -e refuse ] || exit 0\n")
            f.write("rm refuse\n")
            f.write("mkdir -p %s/tmp/in-the-way\n" % STORE)
            f.write("exit 1\n")
        semanage.semanage_set_root(cls.root)

    @classmethod
    def tearDownClass(cls):
        semanage.semanage_set_root("/")
        shutil.rmtree(cls.root)

    def setUp(self):
        for name in (STORE, "final", "final.prev", os.path.join("etc", "selinux", STORE)):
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
        # audit bindings of this system out of it. The equivalences are
        # where libsemanage installs them for the test store.
        subs = os.path.join(self.root, "etc", "selinux", STORE, "contexts", "files")
        os.makedirs(subs, exist_ok=True)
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
                (seobject.sepolicy, "get_all_roles", lambda: ["user_r", "staff_r"]),
                (seobject, "TypeQuery", mock.Mock(side_effect=OSError)),
                (seobject.ibpkeyRecords, "valid_types", ["test_t", "test_data_t"]),
                (seobject.ibendportRecords, "valid_types", ["test_t", "test_data_t"]),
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

    def fail_import(self, lines, between=None):
        # Returns the commits of an import that fails, its exit status and
        # what it writes to standard error. between() is what somebody
        # else does after the first commit of the import, the deletions.
        commits = []
        finish = seobject.semanageRecords.finish

        def finish_and_count(records):
            finish(records)
            commits.append(1)
            if between and len(commits) == 1:
                between()

        args = types.SimpleNamespace(noreload=True)
        stderr = io.StringIO()
        with mock.patch.object(sys, "stdin", io.StringIO(lines)), \
                mock.patch.object(sys, "stderr", stderr), \
                mock.patch.object(sys, "stdout", io.StringIO()), \
                mock.patch.object(seobject.semanageRecords, "finish", finish_and_count), \
                self.assertRaises(SystemExit) as cm:
            command.handleImport(args)
        return len(commits), cm.exception.code, stderr.getvalue()

    def customize(self):
        # Customizations of several kinds, and what semanage export writes
        lines = (SRV + OPT +
                 "fcontext -a -e /srv /mnt/srv\n"
                 "login -a -s test_u -r 's0' www-data\n"
                 "user -a -L s0 -r s0 -R 'user_r' test_u\n"
                 "port -a -t test_t -r 's0' -p tcp 8088\n"
                 "module -d %s\n" % MODULE)
        self.do_import(lines, self.specs)
        exported = command.customizations(types.SimpleNamespace(noreload=True))
        self.assertEqual(len(exported), 7)
        return exported

    def test_failed_import_restores(self):
        exported = self.customize()
        args = types.SimpleNamespace(noreload=True)
        deleteall = "".join("%s -D\n" % kind for kind in command.manageditems)

        # A line of the second transaction fails, after lines that work
        lines = deleteall + OPT + "port -a -t test_t -r 's0' -p tcp 8089\n" + \
            "port -a -t nosuch_t -r 's0' -p tcp 8090\n" + SRV
        commits, code, stderr = self.fail_import(lines)
        self.assertEqual(code, 1)
        self.assertIn("nosuch_t", stderr)
        self.assertIn("restoring the local customizations", stderr)
        self.assertNotIn("could not be restored", stderr)
        # the deletions, and what puts back all that they removed
        self.assertEqual(commits, 2)
        self.assertEqual(sorted(command.customizations(args)), sorted(exported))
        self.assertEqual(self.logins(), {"www-data": "test_u"})
        self.assertEqual(self.disabled(), [MODULE])

        # What was removed gets its place back: the rule that came after
        # it is behind it again
        commits, code, stderr = self.fail_import(
            "fcontext -d -f a '/srv(/.*)?'\nport -D\nport -a -t nosuch_t -r 's0' -p tcp 8090\n")
        self.assertEqual((commits, code), (2, 1))
        self.assertEqual(self.specs(), ["/srv(/.*)?", "/opt(/.*)?"])
        self.assertEqual(command.customizations(args), exported)

        # A line that lacks an option is only refused when it is run
        commits, code, stderr = self.fail_import(
            "login -D\nuser -D\n" + OPT + "port -a -t test_t -p tcp\n")
        self.assertEqual((commits, code), (2, 2))
        self.assertEqual(sorted(command.customizations(args)), sorted(exported))
        self.assertEqual(self.logins(), {"www-data": "test_u"})

        # An import that is interrupted, at the first port that it adds
        add = seobject.portRecords.add
        calls = []

        def interrupted_add(records, *arguments):
            calls.append(arguments)
            if len(calls) == 1:
                raise KeyboardInterrupt
            return add(records, *arguments)

        with mock.patch.object(seobject.portRecords, "add", interrupted_add):
            commits, code, stderr = self.fail_import(
                deleteall + OPT + "port -a -t test_t -r 's0' -p tcp 8089\n")
        self.assertEqual((commits, code), (2, 0))
        self.assertEqual(sorted(command.customizations(args)), sorted(exported))

        # The import of what was exported still works afterwards
        seen = self.do_import(deleteall + "".join(line + "\n" for line in exported), self.logins)
        self.assertEqual(seen, [{}, {"www-data": "test_u"}])
        self.assertEqual(sorted(command.customizations(args)), sorted(exported))

    def label(self, path):
        # The type that the installed file contexts of the store give to
        # a path
        selinux = seobject.selinux
        system = selinux.selinux_policy_root()
        if system:
            self.addCleanup(selinux.selinux_set_policy_root, system)
        self.assertEqual(selinux.selinux_set_policy_root(
            os.path.join(self.root, "etc", "selinux", STORE)), 0)
        handle = selinux.selabel_open(selinux.SELABEL_CTX_FILE, None, 0)
        self.assertIsNotNone(handle)
        try:
            return selinux.selabel_lookup_raw(handle, path, 0)[1].split(":")[2]
        finally:
            selinux.selabel_close(handle)

    def test_failed_import_restores_order(self):
        # Of two rules that match a path the later one gives it its label.
        # An import that removes the earlier one and then fails must not
        # leave it as the later one.
        args = types.SimpleNamespace(noreload=True)
        lines = ("fcontext -a -f a -t test_t -r 's0' '/svc/.*'\n"
                 "fcontext -a -f a -t test_data_t -r 's0' '/svc/item.*'\n"
                 "fcontext -a -f a -t test_t -r 's0' '/svc/item/www(/.*)?'\n"
                 "fcontext -a -e /svc /mnt\n")
        self.do_import(lines, self.specs)
        exported = command.customizations(args)

        def check():
            self.assertEqual(command.customizations(args), exported)
            self.assertEqual(self.specs(), ["/svc/.*", "/svc/item.*", "/svc/item/www(/.*)?"])
            self.assertEqual(self.label("/svc/item1"), "test_data_t")
            self.assertEqual(self.label("/svc/other"), "test_t")
            self.assertEqual(self.label("/mnt/item/www"), "test_t")

        check()
        for deletion in ("fcontext -d -f a '/svc/.*'\n", "fcontext -d -f a '/svc/item.*'\n",
                         "fcontext -d -f a '/svc/.*'\nfcontext -d -e /svc /mnt\n"
                         "fcontext -d -f a '/svc/item/www(/.*)?'\n"):
            commits, code, stderr = self.fail_import(deletion + "fcontext -a -t nosuch_t /bad\n")
            self.assertEqual((commits, code), (2, 1))
            self.assertIn("nosuch_t", stderr)
            self.assertNotIn("could not be restored", stderr)
            self.assertNotIn("cannot be put back", stderr)
            check()

        # Somebody else has added a rule since: it stays the last one
        def other():
            with mock.patch.object(sys, "stdout", io.StringIO()):
                seobject.fcontextRecords().add("/svc/item1", "test_t", "a", "s0", "system_u")

        commits, code, stderr = self.fail_import(
            "fcontext -d -f a '/svc/.*'\nfcontext -a -t nosuch_t /bad\n", other)
        self.assertEqual(code, 1)
        self.assertEqual(self.specs(), ["/svc/.*", "/svc/item.*", "/svc/item/www(/.*)?", "/svc/item1"])
        self.assertEqual(self.label("/svc/item1"), "test_t")
        self.assertEqual(self.label("/svc/item2"), "test_data_t")

    def test_restoring_keeps_the_order_of_others(self):
        # Somebody else changes the order of the rules that the import
        # has left, by removing one and adding it again, between the
        # deletions of the import and its failure. What they have
        # committed stays: the deleted rule is put back without moving
        # their rule to where it was before.
        lines = ("fcontext -a -f a -t test_t -r 's0' '/svc/.*'\n"
                 "fcontext -a -f a -t test_data_t -r 's0' '/svc/item.*'\n"
                 "fcontext -a -f a -t test_t -r 's0' '/other(/.*)?'\n")
        self.do_import(lines, self.specs)
        self.assertEqual(self.label("/svc/item1"), "test_data_t")

        def again(spec):
            def other():
                with mock.patch.object(sys, "stdout", io.StringIO()):
                    seobject.fcontextRecords().delete(spec, "a")
                    seobject.fcontextRecords().add(spec, "test_t", "a", "s0", "system_u")
            return other

        # The deleted rule was the last one and matches nothing that the
        # others match.
        commits, code, stderr = self.fail_import(
            "fcontext -d -f a '/other(/.*)?'\nfcontext -a -t nosuch_t /bad\n", again("/svc/.*"))
        self.assertEqual(code, 1)
        self.assertEqual(self.specs(), ["/svc/item.*", "/svc/.*", "/other(/.*)?"])
        self.assertEqual(self.label("/svc/item1"), "test_t")
        self.assertNotIn("another order", stderr)

        # The deleted rule was between two that are the other way round
        # now: it becomes the last rule, and the import says so.
        self.do_import("fcontext -D\n" + lines, self.specs)
        commits, code, stderr = self.fail_import(
            "fcontext -d -f a '/svc/item.*'\nfcontext -a -t nosuch_t /bad\n", again("/svc/.*"))
        self.assertEqual(code, 1)
        self.assertEqual(self.specs(), ["/other(/.*)?", "/svc/.*", "/svc/item.*"])
        self.assertEqual(self.label("/svc/item1"), "test_data_t")
        told = stderr[stderr.index("another order"):]
        self.assertIn("'/svc/item.*'", told)
        self.assertNotIn("could not be restored", stderr)

    def test_restoring_moves_nothing_past_a_rule_that_cannot_be_read(self):
        # The line that semanage export writes for a rule whose expression
        # begins with "-" cannot be taken apart: the expression is taken
        # for an option. So the rule cannot be removed and added again.
        # It is not left out when a deleted rule is put back: the rules
        # behind it stay behind it, and nothing is said about its line.
        records = seobject.fcontextRecords()
        with mock.patch.object(sys, "stdout", io.StringIO()):
            records.add("/prior", "test_t", "a", "s0", "system_u")
            records.add("/srv/.*", "test_t", "a", "s0", "system_u")
            records.add("-?/srv/a+", "test_data_t", "a", "s0", "system_u")
            records.add("/later", "test_t", "a", "s0", "system_u")
        specs = ["/prior", "/srv/.*", "-?/srv/a+", "/later"]
        self.assertEqual(self.specs(), specs)
        self.assertEqual(self.label("/srv/a"), "test_data_t")
        line = [l for l in command.customizations(types.SimpleNamespace(noreload=True)) if "-?" in l]
        self.assertEqual(len(line), 1)
        self.assertEqual(command.recordKey(command.createCommandParser(importing=True), line[0]), (line[0],))

        # The deleted rule came before it: it is added as the last rule,
        # and the import says that it is not where it was.
        commits, code, stderr = self.fail_import(
            "fcontext -d -f a /prior\nfcontext -a -t nosuch_t /bad\n")
        self.assertEqual((commits, code), (2, 1))
        self.assertIn("cannot be put back in their places", stderr)
        self.assertNotIn("could not be restored", stderr)
        self.assertNotIn("unrecognized arguments", stderr)
        self.assertEqual(self.specs(), specs[1:] + ["/prior"])
        self.assertEqual(self.label("/srv/a"), "test_data_t")
        self.assertEqual(self.label("/prior"), "test_t")

        # The deleted rule came behind it: only what is behind that
        # place is moved, and nothing is said.
        commits, code, stderr = self.fail_import(
            "fcontext -d -f a /later\nfcontext -a -t nosuch_t /bad\n")
        self.assertEqual((commits, code), (2, 1))
        self.assertNotIn("cannot be put back", stderr)
        self.assertEqual(self.specs(), specs[1:] + ["/prior"])
        self.assertEqual(self.label("/srv/a"), "test_data_t")

    def test_quotes_in_an_expression(self):
        # semanage export writes an expression in single quotes. A quote
        # in the expression is one of its characters: the line is read as
        # the rule that it was written for, by an import and when a failed
        # import puts a deleted rule back before it.
        args = types.SimpleNamespace(noreload=True)
        specs = ["/prior", "/srv/.*", '/srv/[a"]+', "/srv/[b']+", "/srv/c'", "'/srv/d", '/srv/"e"']
        records = seobject.fcontextRecords()
        with mock.patch.object(sys, "stdout", io.StringIO()):
            records.add(specs[0], "test_t", "a", "s0", "system_u")
            records.add(specs[1], "test_t", "a", "s0", "system_u")
            for spec in specs[2:]:
                records.add(spec, "test_data_t", "a", "s0", "system_u")
        self.assertEqual(self.specs(), specs)
        exported = command.customizations(args)
        parser = command.createCommandParser(importing=True)
        self.assertEqual([command.recordKey(parser, l)[1] for l in exported], specs)

        def check():
            self.assertEqual(self.specs(), specs)
            self.assertEqual(command.customizations(args), exported)
            self.assertEqual(self.label("/srv/a"), "test_data_t")
            self.assertEqual(self.label('/srv/"'), "test_data_t")
            self.assertEqual(self.label("/srv/b'"), "test_data_t")
            self.assertEqual(self.label("/srv/x"), "test_t")

        check()
        commits, code, stderr = self.fail_import(
            "fcontext -d -f a /prior\nfcontext -a -t nosuch_t /bad\n")
        self.assertEqual((commits, code), (2, 1))
        self.assertNotIn("cannot be put back", stderr)
        self.assertNotIn("could not be restored", stderr)
        check()

        # all of them are deleted, and put back
        commits, code, stderr = self.fail_import("fcontext -D\nfcontext -a -t nosuch_t /bad\n")
        self.assertEqual((commits, code), (2, 1))
        self.assertNotIn("could not be restored", stderr)
        check()

        # what semanage export writes is imported
        lines = "fcontext -D\n" + "".join(l + "\n" for l in exported)
        self.assertEqual(self.do_import(lines, self.specs), [[], specs])
        check()

        # other arguments are read as before
        self.assertEqual(command.mkargv("login -a -s 'test_u' -r \"s0 - s0\" -R 'a b' x"),
                         ["login", "-a", "-s", "test_u", "-r", "s0 - s0", "-R", "a b", "x"])
        self.assertEqual(command.mkargv("user -a -R '' -r 's0'-'s0' ' x '"),
                         ["user", "-a", "-R", "", "-r", "s0'-'s0", " x "])
        self.assertRaises(ValueError, command.mkargv, "fcontext -a -t test_t \"/a b")

    def test_order_of_restored_file_contexts(self):
        def rule(path, setype="test_t"):
            return "fcontext -a -f a -t %s -s system_u '%s'" % (setype, path)

        parser = command.createCommandParser(importing=True)
        a, b, c, x = (rule(path) for path in ("/a", "/b", "/c", "/x"))
        port = "port -a -t test_t -r 's0' -p tcp 8088"
        e = "fcontext -a -e /srv /mnt/e"
        # the last one is missing: nothing has to move
        self.assertEqual(command.fcontextOrder(parser, [a, b, c], [a, b], [c]), ([], [c], []))
        # the first one is: the others follow it again, and behind them
        # comes what was added since. Other records are not moved.
        self.assertEqual(command.fcontextOrder(parser, [a, port, e, b, c], [e, b, x, port], [a, c]),
                         ([b, x], [a, b, c, x], []))
        # a rule that somebody else has removed since is not put back
        self.assertEqual(command.fcontextOrder(parser, [a, b, c], [c], [a]), ([c], [a, c], []))
        # one that somebody else has changed keeps its place as it is
        changed = rule("/b", "test_data_t")
        self.assertEqual(command.fcontextOrder(parser, [a, b], [changed], [a]), ([changed], [a, changed], []))
        # The rules that are there keep the order that they have now,
        # whatever it was before: somebody else has made /a the last
        # rule, and the missing one came behind both.
        self.assertEqual(command.fcontextOrder(parser, [a, b, c], [b, a], [c]), ([], [c], []))
        self.assertEqual(command.fcontextOrder(parser, [a, b, c], [b, x, a], [c]), ([], [c], []))
        # It goes behind the rule that it came behind, and what was added
        # since stays behind it.
        self.assertEqual(command.fcontextOrder(parser, [a, b, c], [a, x], [b]), ([x], [b, x], []))
        # With nothing left that it came behind, it is the first rule
        self.assertEqual(command.fcontextOrder(parser, [a, b], [x], [a, b]), ([x], [a, b, x], []))
        # /b came behind /a and before /c, and /c is before /a now: no
        # place is behind the one and before the other. It is added as
        # the last rule, and returned as one without a place.
        self.assertEqual(command.fcontextOrder(parser, [a, b, c], [c, a], [b]), ([], [b], [b]))
        # A rule that has its place, /x behind the others, comes before it
        self.assertEqual(command.fcontextOrder(parser, [a, b, c, x], [c, a], [b, x]), ([], [x, b], [b]))

        # An import can delete all the rules of a large set. They are put
        # back in their order, and the lists are not searched for each
        # of them: the rules are compared with one another a number of
        # times that grows with their number, and not with its square.
        class Key(tuple):
            compared = 0
            __hash__ = tuple.__hash__

            def __eq__(self, other):
                Key.compared += 1
                return tuple.__eq__(self, other)

        key = command.recordKey
        many = [rule("/many/%d" % i) for i in range(300)]
        with mock.patch.object(command, "recordKey", lambda parser, line: Key(key(parser, line))):
            self.assertEqual(command.fcontextOrder(parser, many, [], many), ([], many, []))
            self.assertLessEqual(Key.compared, 4 * len(many))
            # and with rules that are left, among what was added since
            Key.compared = 0
            left = [x, many[100], many[200], a]
            gone = [line for line in many if line not in left]
            self.assertEqual(command.fcontextOrder(parser, many, left, gone),
                             (left, many[:100] + [x] + many[100:] + [a], []))
            self.assertLessEqual(Key.compared, 4 * len(many))

    def fcontexts(self):
        # The types of the local file context rules
        return {spec[0]: context[2] for spec, context in seobject.fcontextRecords().get_all(True).items()}

    def test_restores_only_what_it_deleted(self):
        # Somebody else changes records between the deletions of an import
        # and its failure. What the import puts back is what it has
        # deleted, and not a record that has been set again since.
        self.do_import("fcontext -a -f a -t test_t -r 's0' /prior\n"
                       "fcontext -a -f a -t test_t -r 's0' /unrelated\n"
                       "fcontext -a -f a -t test_t -r 's0' /again\n"
                       "port -a -t test_t -r 's0' -p tcp 8088\n"
                       "port -a -t test_t -r 's0' -p tcp 8089\n", self.specs)

        def others():
            with mock.patch.object(sys, "stdout", io.StringIO()):
                seobject.fcontextRecords().modify("/unrelated", "test_data_t", "a", "", "")
                seobject.fcontextRecords().add("/again", "test_data_t", "a", "s0", "system_u")
                seobject.portRecords().modify("8088", "tcp", "", "test_data_t")
                seobject.portRecords().add("8089", "tcp", "s0", "test_data_t")

        commits, code, stderr = self.fail_import(
            "fcontext -d -f a /prior\nfcontext -d -f a /again\nport -d -p tcp 8089\n"
            "fcontext -a -t nosuch_t /bad\n", others)
        self.assertEqual(code, 1)
        self.assertIn("nosuch_t", stderr)
        # /prior is back, the changed records are as they were changed
        self.assertEqual(self.fcontexts(), {"/prior": "test_t", "/unrelated": "test_data_t",
                                            "/again": "test_data_t"})
        ports = {str(port[0]): context[0] for port, context in seobject.portRecords().get_all(True).items()}
        self.assertEqual(ports, {"8088": "test_data_t", "8089": "test_data_t"})
        # and the import says which of its deletions it has not undone
        told = stderr[stderr.index("have been set again since"):]
        self.assertIn("'/again'", told)
        self.assertIn("-p tcp 8089", told)
        self.assertNotIn("/unrelated", told)
        self.assertNotIn("8088", told)
        self.assertNotIn("could not be restored", stderr)

    def test_interrupt_as_the_deletions_are_committed(self):
        # An interrupt that arrives while libsemanage commits the
        # deletions is raised when the call returns: the commit is made
        # and the import has not gone on to anything after it. What it
        # has deleted is put back, in its place.
        exported = self.customize()
        args = types.SimpleNamespace(noreload=True)
        specs = self.specs()
        commits = []
        finish = seobject.semanageRecords.finish

        def finish_and_interrupt(records):
            finish(records)
            commits.append(1)
            if len(commits) == 1:
                raise KeyboardInterrupt

        stderr = io.StringIO()
        with mock.patch.object(sys, "stdin", io.StringIO("fcontext -D\nlogin -D\n" + SRV_DATA)), \
                mock.patch.object(sys, "stderr", stderr), \
                mock.patch.object(sys, "stdout", io.StringIO()), \
                mock.patch.object(seobject.semanageRecords, "finish", finish_and_interrupt), \
                self.assertRaises(KeyboardInterrupt):
            command.handleImport(args)
        # the deletions, and what puts them back
        self.assertEqual(len(commits), 2)
        self.assertIn("restoring the local customizations", stderr.getvalue())
        self.assertNotIn("could not be restored", stderr.getvalue())
        self.assertEqual(command.customizations(args), exported)
        self.assertEqual(self.specs(), specs)
        self.assertEqual(self.logins(), {"www-data": "test_u"})

    def test_interrupt_as_a_commit_is_made(self):
        # The signal arrives while libsemanage makes a commit of the
        # import. Python would raise the interrupt as the call returns.
        # It is raised when the import knows that the commit is made:
        # after the first commit the deletions are put back, and after
        # the second one nothing is, as the import is through.
        exported = self.customize()
        args = types.SimpleNamespace(noreload=True)
        finish = seobject.semanageRecords.finish
        # The handler of Python that raises the interrupt is set here:
        # the tests can have been started with the signal ignored. The
        # one that was there is put back afterwards.
        self.addCleanup(signal.signal, signal.SIGINT, signal.getsignal(signal.SIGINT))
        signal.signal(signal.SIGINT, signal.default_int_handler)

        def interrupted(at):
            commits = []

            def finish_and_signal(records):
                finish(records)
                commits.append(1)
                if len(commits) == at:
                    os.kill(os.getpid(), signal.SIGINT)
                    # where a handler of Python runs
                    time.sleep(0)

            stderr = io.StringIO()
            with mock.patch.object(sys, "stdin", io.StringIO("fcontext -D\nlogin -D\n" + SRV_DATA)), \
                    mock.patch.object(sys, "stderr", stderr), \
                    mock.patch.object(sys, "stdout", io.StringIO()), \
                    mock.patch.object(seobject.semanageRecords, "finish", finish_and_signal), \
                    self.assertRaises(KeyboardInterrupt):
                command.handleImport(args)
            self.assertIs(signal.getsignal(signal.SIGINT), signal.default_int_handler)
            return len(commits), stderr.getvalue()

        commits, stderr = interrupted(2)
        self.assertEqual(commits, 2)
        self.assertNotIn("restoring the local customizations", stderr)
        self.assertEqual(self.specs(), ["/srv/pg-data(/.*)?"])
        self.assertEqual(self.logins(), {})

        deleteall = "".join("%s -D\n" % kind for kind in command.manageditems)
        self.do_import(deleteall + "".join(line + "\n" for line in exported), self.specs)
        self.assertEqual(command.customizations(args), exported)
        commits, stderr = interrupted(1)
        self.assertEqual(commits, 2)
        self.assertIn("restoring the local customizations", stderr)
        self.assertEqual(command.customizations(args), exported)

    # The signals that an import which puts its deletions back does not end
    # for, each with what Python has for it when semanage starts: the
    # handler that raises the interrupt, and the default action, which is
    # to end the process.
    HELD = ((signal.SIGINT, signal.default_int_handler),
            (signal.SIGTERM, signal.SIG_DFL),
            (signal.SIGHUP, signal.SIG_DFL))

    def test_interrupt_while_restoring(self):
        # The import puts back what it has deleted, and the signal
        # arrives before all of that is added again: a second Ctrl-C,
        # or the first one after a line of the import has failed, or a
        # SIGTERM or SIGHUP. The rest is added all the same, and the
        # import ends as it would have without that signal.
        exported = self.customize()
        args = types.SimpleNamespace(noreload=True)
        finish = seobject.semanageRecords.finish
        add = seobject.fcontextRecords.add
        restore = command.restoreDeleted
        # The tests can have been started with one of the signals ignored.
        # What was there is put back afterwards.
        for sig, start in self.HELD:
            self.addCleanup(signal.signal, sig, signal.getsignal(sig))
            signal.signal(sig, start)

        def interrupted(lines, first, expected, sig, start):
            commits = []
            restoring = []
            sent = []

            def finish_and_signal(records):
                finish(records)
                commits.append(1)
                if first and len(commits) == 1:
                    os.kill(os.getpid(), signal.SIGINT)
                    time.sleep(0)

            def restore_and_note(*rest):
                restoring.append(1)
                return restore(*rest)

            def add_and_signal(records, *rest):
                # the first rule that is put back: the other rules, the
                # login, the user, the port and the module are still to
                # come
                if restoring and not sent:
                    # A signal that is not ignored here would end the
                    # import, and one that Python has no handler for
                    # would end the tests with it: that one is not sent.
                    sent.append(signal.getsignal(sig))
                    if sent[0] is not signal.SIG_DFL:
                        os.kill(os.getpid(), sig)
                        time.sleep(0)
                return add(records, *rest)

            stderr = io.StringIO()
            with mock.patch.object(sys, "stdin", io.StringIO(lines)), \
                    mock.patch.object(sys, "stderr", stderr), \
                    mock.patch.object(sys, "stdout", io.StringIO()), \
                    mock.patch.object(command, "restoreDeleted", restore_and_note), \
                    mock.patch.object(seobject.fcontextRecords, "add", add_and_signal), \
                    mock.patch.object(seobject.semanageRecords, "finish", finish_and_signal), \
                    self.assertRaises(expected) as cm:
                command.handleImport(args)
            self.assertEqual(sent, [signal.SIG_IGN])
            self.assertIs(signal.getsignal(sig), start)
            self.assertFalse(seobject.semanageRecords.transaction)
            self.assertIn("restoring the local customizations", stderr.getvalue())
            self.assertNotIn("could not be restored", stderr.getvalue())
            self.assertEqual(command.customizations(args), exported)
            return cm.exception

        deleteall = "".join("%s -D\n" % kind for kind in command.manageditems)
        for sig, start in self.HELD:
            with self.subTest(sig=sig):
                # interrupted after the deletions, and then the signal
                interrupted(deleteall + SRV_DATA, True, KeyboardInterrupt, sig, start)
                # a line fails, and the signal comes after that: the
                # import ends with the failure
                failure = interrupted(deleteall + "fcontext -a -t nosuch_t /bad\n", False, SystemExit, sig, start)
                self.assertEqual(failure.code, 1)

    def test_interrupt_while_restoring_loads(self):
        # The signal arrives while the commit that puts the deletions back
        # waits for the program that loads the policy, and that program
        # gets it as well, as both do for Ctrl-C on a terminal. Neither
        # the wait nor the program ends for it: the commit is made, and
        # everything is back.
        exported = self.customize()
        args = types.SimpleNamespace(noreload=True)
        restore = command.restoreDeleted
        marker = os.path.join(self.root, "interrupt")
        survived = os.path.join(self.root, "survived")
        loader = os.path.join(self.root, "load.sh")
        with open(loader) as f:
            saved = f.read()

        def put_loader_back():
            with open(loader, "w") as f:
                f.write(saved)

        self.addCleanup(put_loader_back)
        for name in (marker, survived):
            self.addCleanup(lambda name=name: os.path.exists(name) and os.unlink(name))
        for sig, start in self.HELD:
            self.addCleanup(signal.signal, sig, signal.getsignal(sig))
            signal.signal(sig, start)

        # libsemanage loads the policy of the store that libselinux has as
        # the one of the system, if seobject does not turn that off
        selinux = seobject.selinux
        system = selinux.selinux_policy_root()
        if system:
            self.addCleanup(selinux.selinux_set_policy_root, system)
        self.assertEqual(selinux.selinux_set_policy_root(
            os.path.join(self.root, "etc", "selinux", STORE)), 0)
        self.addCleanup(semanage.semanage_set_reload, self.sh, 0)
        deleteall = "".join("%s -D\n" % kind for kind in command.manageditems)

        for sig, start in self.HELD:
            with self.subTest(sig=sig):
                armed = []

                def restore_and_arm(*rest):
                    # as above: the signal is only sent where it is
                    # ignored
                    armed.append(signal.getsignal(sig))
                    if armed[0] is not signal.SIG_DFL:
                        open(marker, "w").close()
                    return restore(*rest)

                with open(loader, "w") as f:
                    f.write("cd %s || exit 2\n" % self.root)
                    f.write("[ -e interrupt ] || exit 0\n")
                    f.write("rm interrupt\n")
                    # to the process that waits for this one, and to this one
                    f.write("kill -%d $PPID\n" % sig)
                    f.write("kill -%d $$\n" % sig)
                    f.write(": > survived\n")
                semanage.semanage_set_reload(self.sh, 1)
                stderr = io.StringIO()
                with mock.patch.object(sys, "stdin", io.StringIO(deleteall + "fcontext -a -t nosuch_t /bad\n")), \
                        mock.patch.object(sys, "stderr", stderr), \
                        mock.patch.object(sys, "stdout", io.StringIO()), \
                        mock.patch.object(seobject, "semanage_set_reload", lambda sh, load: None), \
                        mock.patch.object(command, "restoreDeleted", restore_and_arm), \
                        self.assertRaises(SystemExit) as cm:
                    command.handleImport(args)
                semanage.semanage_set_reload(self.sh, 0)
                self.assertEqual(cm.exception.code, 1)
                self.assertEqual(armed, [signal.SIG_IGN])
                # the program was run for the commit that puts back, got
                # the signal and went on
                self.assertFalse(os.path.exists(marker))
                self.assertTrue(os.path.exists(survived))
                os.unlink(survived)
                self.assertIs(signal.getsignal(sig), start)
                self.assertFalse(seobject.semanageRecords.transaction)
                self.assertIn("restoring the local customizations", stderr.getvalue())
                self.assertNotIn("could not be restored", stderr.getvalue())
                self.assertEqual(command.customizations(args), exported)

    def test_ignored_interrupt_stays_ignored(self):
        # A signal that is ignored stays ignored, as for a command that
        # a shell has started in the background: the import is not
        # interrupted by it, and the signal is ignored afterwards.
        self.customize()
        finish = seobject.semanageRecords.finish
        self.addCleanup(signal.signal, signal.SIGINT, signal.getsignal(signal.SIGINT))
        signal.signal(signal.SIGINT, signal.SIG_IGN)

        def finish_and_signal(records):
            finish(records)
            os.kill(os.getpid(), signal.SIGINT)
            time.sleep(0)

        with mock.patch.object(seobject.semanageRecords, "finish", finish_and_signal):
            seen = self.do_import("fcontext -D\nlogin -D\n" + SRV_DATA, self.specs)
        self.assertEqual(seen, [[], ["/srv/pg-data(/.*)?"]])
        self.assertEqual(signal.getsignal(signal.SIGINT), signal.SIG_IGN)

    def test_termination_puts_back(self):
        # SIGTERM or SIGHUP for an import that has made its deletions: it
        # would end semanage with them made. What the import has deleted
        # is put back as for an interrupt, and semanage then ends by the
        # signal. Once the second commit is made there is nothing to put
        # back.
        exported = self.customize()
        args = types.SimpleNamespace(noreload=True)
        finish = seobject.semanageRecords.finish
        add = seobject.fcontextRecords.add
        for sig in (signal.SIGTERM, signal.SIGHUP):
            self.addCleanup(signal.signal, sig, signal.getsignal(sig))
            signal.signal(sig, signal.SIG_DFL)

        def terminated(sig, at, fails=None):
            # The signal arrives as the commit at is made, or with 0 as a
            # line is applied between the two. fails is what that commit
            # ends with, if it fails for the signal.
            commits = []
            sent = []
            ended = []

            def send():
                # A signal that Python has no handler for here would end
                # the tests: that one is not sent.
                sent.append(signal.getsignal(sig))
                if callable(sent[0]):
                    os.kill(os.getpid(), sig)
                    time.sleep(0)

            def finish_and_signal(records):
                if fails and len(commits) + 1 == at:
                    commits.append(1)
                    send()
                    raise fails
                finish(records)
                commits.append(1)
                if len(commits) == at:
                    send()

            def add_and_signal(records, *rest):
                if at == 0 and len(commits) == 1 and not sent:
                    send()
                return add(records, *rest)

            stderr = io.StringIO()
            with mock.patch.object(sys, "stdin", io.StringIO("fcontext -D\nlogin -D\n" + SRV_DATA)), \
                    mock.patch.object(sys, "stderr", stderr), \
                    mock.patch.object(sys, "stdout", io.StringIO()), \
                    mock.patch.object(seobject.fcontextRecords, "add", add_and_signal), \
                    mock.patch.object(seobject.semanageRecords, "finish", finish_and_signal), \
                    mock.patch.object(command, "endBySignal", ended.append, create=True), \
                    self.assertRaises(type(fails) if fails else getattr(command, "Terminated", ())) as cm:
                command.handleImport(args)
            self.assertEqual(len(sent), 1)
            self.assertTrue(callable(sent[0]))
            if not fails:
                self.assertEqual(cm.exception.signum, sig)
            # where semanage ends by the signal
            self.assertEqual(ended, [sig])
            self.assertEqual(signal.getsignal(sig), signal.SIG_DFL)
            self.assertIsNone(command.terminations)
            self.assertFalse(seobject.semanageRecords.transaction)
            return len(commits), stderr.getvalue()

        deleteall = "".join("%s -D\n" % kind for kind in command.manageditems)
        for sig in (signal.SIGTERM, signal.SIGHUP):
            with self.subTest(sig=sig):
                # as the deletions are committed, and as a line is applied
                # after that: the deletions, and what puts them back
                for at in (1, 0):
                    commits, stderr = terminated(sig, at)
                    self.assertEqual(commits, 2)
                    self.assertIn("restoring the local customizations", stderr)
                    self.assertNotIn("could not be restored", stderr)
                    self.assertEqual(command.customizations(args), exported)
                # The second commit fails, as it does when the signal ends
                # the wait for a program that it runs. The signal was held
                # and is not raised: semanage still ends by it.
                commits, stderr = terminated(sig, 2, OSError("commit failed"))
                self.assertEqual(commits, 3)
                self.assertIn("restoring the local customizations", stderr)
                self.assertEqual(command.customizations(args), exported)
                # as the second commit is made: the import is through
                commits, stderr = terminated(sig, 2)
                self.assertEqual(commits, 2)
                self.assertNotIn("restoring the local customizations", stderr)
                self.assertEqual(self.specs(), ["/srv/pg-data(/.*)?"])
                self.assertEqual(self.logins(), {})
                self.do_import(deleteall + "".join(line + "\n" for line in exported), self.specs)
                self.assertEqual(command.customizations(args), exported)

    def test_ignored_termination_stays_ignored(self):
        # A SIGHUP that is ignored, as under nohup, stays ignored: the
        # import goes on, and semanage does not end by the signal.
        self.customize()
        finish = seobject.semanageRecords.finish
        self.addCleanup(signal.signal, signal.SIGHUP, signal.getsignal(signal.SIGHUP))
        signal.signal(signal.SIGHUP, signal.SIG_IGN)
        ended = []

        def finish_and_signal(records):
            finish(records)
            os.kill(os.getpid(), signal.SIGHUP)
            time.sleep(0)

        with mock.patch.object(seobject.semanageRecords, "finish", finish_and_signal), \
                mock.patch.object(command, "endBySignal", ended.append, create=True):
            seen = self.do_import("fcontext -D\nlogin -D\n" + SRV_DATA, self.specs)
        self.assertEqual(seen, [[], ["/srv/pg-data(/.*)?"]])
        self.assertEqual(ended, [])
        self.assertEqual(signal.getsignal(signal.SIGHUP), signal.SIG_IGN)

    def test_end_by_signal(self):
        # semanage ends by the signal, also where it was ignored: whoever
        # waits for it finds that, and not an exit status.
        sys.stdout.flush()
        sys.stderr.flush()
        pid = os.fork()
        if pid == 0:
            try:
                signal.signal(signal.SIGTERM, signal.SIG_IGN)
                command.endBySignal(signal.SIGTERM)
            finally:
                os._exit(3)
        self.assertEqual(os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]), -signal.SIGTERM)

    def test_failed_load_restores(self):
        # The policy with what the import adds is refused when it is
        # loaded, and libsemanage cannot move its store out of the way:
        # until the next transaction takes it back, the active store has
        # the records of the import, the one that the import deleted and
        # added again among them.
        self.assertEqual(self.do_import(SRV, self.specs), [["/srv(/.*)?"]])
        args = types.SimpleNamespace(noreload=True)
        refuse = os.path.join(self.root, "refuse")
        commits = []
        finish = seobject.semanageRecords.finish

        def finish_and_refuse(records):
            # the second commit of the import is the one that is refused
            if len(commits) == 1:
                open(refuse, "w").close()
            commits.append(1)
            finish(records)

        # libsemanage loads the policy of the store that libselinux has as
        # the one of the system, if seobject does not turn that off
        selinux = seobject.selinux
        system = selinux.selinux_policy_root()
        if system:
            self.addCleanup(selinux.selinux_set_policy_root, system)
        self.assertEqual(selinux.selinux_set_policy_root(
            os.path.join(self.root, "etc", "selinux", STORE)), 0)
        semanage.semanage_set_reload(self.sh, 1)
        self.addCleanup(semanage.semanage_set_reload, self.sh, 0)
        stderr = io.StringIO()
        with mock.patch.object(sys, "stdin", io.StringIO("fcontext -D\n" + SRV + OPT)), \
                mock.patch.object(sys, "stderr", stderr), \
                mock.patch.object(sys, "stdout", io.StringIO()), \
                mock.patch.object(seobject, "semanage_set_reload", lambda sh, load: None), \
                mock.patch.object(seobject.semanageRecords, "finish", finish_and_refuse), \
                self.assertRaises((ValueError, OSError)):
            command.handleImport(args)
        self.assertFalse(os.path.exists(refuse))
        self.assertFalse(seobject.semanageRecords.transaction)
        # the deletion, the commit that was refused, and the one that puts
        # back what the deletion removed
        self.assertEqual(len(commits), 3)
        self.assertIn("restoring the local customizations", stderr.getvalue())
        self.assertNotIn("could not be restored", stderr.getvalue())
        self.assertEqual(self.specs(), ["/srv(/.*)?"])

        # and so it stays with the next transaction
        semanage.semanage_set_reload(self.sh, 0)
        self.assertEqual(self.do_import(OPT, self.specs), [["/srv(/.*)?", "/opt(/.*)?"]])

    def refuse_every_load(self):
        # Every load of a policy is refused from here on, as it is once
        # secure_mode_policyload is set, and the test store is the one
        # whose policy is loaded. Returns a function that counts the loads
        # that were tried, and one that has a commit fail: the policy of
        # before cannot be loaded again either, and libsemanage leaves that
        # to the next transaction, which undoes the commit when it begins.
        loader = os.path.join(self.root, "load.sh")
        with open(loader) as f:
            saved = f.read()

        def put_loader_back():
            with open(loader, "w") as f:
                f.write(saved)

        self.addCleanup(put_loader_back)
        runs = os.path.join(self.root, "runs")
        self.addCleanup(lambda: os.path.exists(runs) and os.unlink(runs))
        with open(loader, "w") as f:
            f.write("echo run >> %s\n" % runs)
            f.write("exit 1\n")

        def loads():
            with open(runs) as f:
                return len(f.readlines())

        selinux = seobject.selinux
        system = selinux.selinux_policy_root()
        if system:
            self.addCleanup(selinux.selinux_set_policy_root, system)
        installed = os.path.join(self.root, "etc", "selinux", STORE)
        self.assertEqual(selinux.selinux_set_policy_root(installed), 0)
        self.addCleanup(semanage.semanage_set_reload, self.sh, 0)
        record = os.path.join(installed, ".semanage-prev", "record")

        def fail_a_commit():
            # without -N
            semanage.semanage_set_reload(self.sh, 1)
            with mock.patch.object(sys, "stderr", io.StringIO()), \
                    mock.patch.object(seobject, "semanage_set_reload", lambda sh, load: None), \
                    self.assertRaises((ValueError, OSError)):
                self.do_import(SRV, self.specs)
            self.assertFalse(seobject.semanageRecords.transaction)
            self.assertTrue(os.path.exists(record))
            return record

        return loads, fail_a_commit

    def test_noreload_while_loads_are_refused(self):
        # A transaction of semanage -N loads no policy to undo a commit
        # that has failed: it does not try, and it is made.
        loads, fail_a_commit = self.refuse_every_load()
        record = fail_a_commit()

        # with -N
        tried = loads()
        self.assertEqual(self.do_import(OPT, self.specs), [["/opt(/.*)?"]])
        self.assertFalse(os.path.exists(record))
        self.assertEqual(loads(), tried)

    def test_noreload_of_modules_while_loads_are_refused(self):
        # The same for semanage module -N and semanage permissive -N that
        # are not part of an import. libsemanage begins the transaction by
        # itself for a change to the modules, and loads the policy of
        # before then, unless the command has begun it without the reload.
        loads, fail_a_commit = self.refuse_every_load()
        extra = os.path.join(self.root, "test_extra.cil")
        with open(extra, "w") as f:
            f.write("(type test_extra_t)\n")
        self.addCleanup(os.unlink, extra)

        def names():
            return [module[0] for module in seobject.moduleRecords().get_all()]

        for change, look, expected in (
                (lambda: seobject.moduleRecords().set_enabled(MODULE, False),
                 self.disabled, [MODULE]),
                (lambda: seobject.permissiveRecords().add("test_t"),
                 seobject.permissiveRecords().get_all, ["test_t"]),
                (lambda: seobject.permissiveRecords().delete("test_t"),
                 seobject.permissiveRecords().get_all, []),
                (lambda: seobject.moduleRecords().add(extra, 400),
                 names, ["base", "test_extra", MODULE]),
                (lambda: seobject.moduleRecords().delete("test_extra", 400),
                 names, ["base", MODULE])):
            record = fail_a_commit()
            tried = loads()
            change()
            self.assertFalse(os.path.exists(record))
            self.assertEqual(loads(), tried)
            self.assertEqual(look(), expected)
            self.assertEqual(self.specs(), [])

    def test_restoring_cannot_start(self):
        # The transaction that puts back cannot begin: the import still
        # ends with its own failure, and says what was not done.
        self.assertEqual(self.do_import(SRV, self.specs), [["/srv(/.*)?"]])
        start = seobject.semanageRecords.start
        starts = []

        def start_twice(records):
            starts.append(1)
            if len(starts) > 2:
                raise ValueError("Could not start semanage transaction")
            start(records)

        with mock.patch.object(seobject.semanageRecords, "start", start_twice):
            commits, code, stderr = self.fail_import(
                "fcontext -D\nport -a -t nosuch_t -r 's0' -p tcp 8090\n")
        self.assertEqual((commits, code, len(starts)), (1, 1, 3))
        self.assertIn("nosuch_t", stderr)
        self.assertIn("Could not start semanage transaction", stderr)
        self.assertIn("could not be restored", stderr)
        self.assertNotIn("restoring the local customizations", stderr)
        self.assertFalse(seobject.semanageRecords.transaction)
        self.assertEqual(self.specs(), [])

    def test_failed_deletion_changes_nothing(self):
        exported = self.customize()
        args = types.SimpleNamespace(noreload=True)
        # The first transaction fails: nothing is committed. That holds
        # for the equivalence as well, whose file is only written with
        # the commit, so there is nothing to put back.
        commits, code, stderr = self.fail_import(
            "fcontext -D\nport -d -p tcp 8089\n" + OPT)
        self.assertEqual((commits, code), (0, 1))
        self.assertNotIn("restoring the local customizations", stderr)
        self.assertEqual(sorted(command.customizations(args)), sorted(exported))
        # The transaction in which that was found is ended: the next
        # import has its own.
        self.assertFalse(seobject.semanageRecords.transaction)
        specs = self.specs()
        self.assertEqual(self.do_import(SRV_DATA, self.specs), [specs + ["/srv/pg-data(/.*)?"]])

    def test_line_that_cannot_be_parsed(self):
        exported = self.customize()
        args = types.SimpleNamespace(noreload=True)
        for line in ("fcontext --nosuchoption\n", "nosuchobject -a x\n",
                     "port -a -t test_t -p tcp 8089 -S other\n"):
            with self.subTest(line=line):
                commits, code, stderr = self.fail_import(
                    "fcontext -D\nlogin -D\n" + OPT + line + SRV)
                self.assertEqual((commits, code), (0, 2))
                self.assertNotIn("restoring", stderr)
                self.assertEqual(sorted(command.customizations(args)), sorted(exported))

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

    def fcontext(self, *arguments):
        # Run "semanage fcontext" with these arguments
        args = command.createCommandParser().parse_args(("fcontext", "-N") + arguments)
        with mock.patch.object(sys, "stdout", io.StringIO()), \
                mock.patch.object(sys, "stderr", io.StringIO()):
            args.func(args)

    def equivalences(self):
        return dict(seobject.fcontextRecords().equiv)

    def test_delete_rule_or_equivalence(self):
        # A path with two file contexts and an equivalence
        equiv = {"/mnt/srv": "/srv"}

        def start():
            self.fcontext("-a", "-t", "test_data_t", "/mnt/srv")
            self.fcontext("-a", "-f", "d", "-t", "test_data_t", "/mnt/srv")
            self.fcontext("-a", "-e", "/srv", "/mnt/srv")
            self.assertEqual((self.specs(), self.equivalences()), (["/mnt/srv", "/mnt/srv"], equiv))

        # A file type or a type names a file context: the equivalence is
        # kept, also where no such file context is left
        start()
        self.fcontext("-d", "-f", "d", "-t", "test_data_t", "/mnt/srv")
        self.assertEqual((self.specs(), self.equivalences()), (["/mnt/srv"], equiv))
        self.fcontext("-d", "-t", "test_data_t", "/mnt/srv")
        self.assertEqual((self.specs(), self.equivalences()), ([], equiv))
        for arguments in (("-f", "d"), ("-f", "a"), ("-t", "test_data_t"), ("-f", "d", "-t", "test_data_t")):
            with self.subTest(arguments=arguments):
                with self.assertRaises(ValueError) as cm:
                    self.fcontext("-d", *arguments, "/mnt/srv")
                self.assertIn("is not defined", str(cm.exception))
                self.assertEqual((self.specs(), self.equivalences()), ([], equiv))

        # The equivalent path names the equivalence
        self.fcontext("-d", "-e", "/srv", "/mnt/srv")
        self.assertEqual(self.equivalences(), {})
        with self.assertRaises(ValueError) as cm:
            self.fcontext("-d", "-e", "/srv", "/mnt/srv")
        self.assertIn("does not exist", str(cm.exception))

        start()
        self.fcontext("-d", "-e", "/srv", "/mnt/srv")
        self.assertEqual((self.specs(), self.equivalences()), (["/mnt/srv", "/mnt/srv"], {}))
        self.fcontext("-a", "-e", "/srv", "/mnt/srv")

        # Neither: nothing is deleted while there are both
        with self.assertRaises(ValueError) as cm:
            self.fcontext("-d", "/mnt/srv")
        self.assertIn("has an equivalence and a file context", str(cm.exception))
        self.assertEqual((self.specs(), self.equivalences()), (["/mnt/srv", "/mnt/srv"], equiv))

        # ... and what there is otherwise, as before
        self.fcontext("-d", "-f", "a", "/mnt/srv")
        self.fcontext("-d", "/mnt/srv")
        self.assertEqual((self.specs(), self.equivalences()), (["/mnt/srv"], {}))
        self.fcontext("-d", "-f", "d", "/mnt/srv")
        self.fcontext("-a", "-t", "test_data_t", "/mnt/srv")
        self.fcontext("-d", "/mnt/srv")
        self.assertEqual((self.specs(), self.equivalences()), ([], {}))

    def customized(self):
        # The local records of the kinds that are modified below, as
        # "semanage export" writes them
        return {kind: records().customized() for kind, records in (
            ("login", seobject.loginRecords), ("user", seobject.seluserRecords),
            ("port", seobject.portRecords), ("ibpkey", seobject.ibpkeyRecords),
            ("ibendport", seobject.ibendportRecords), ("node", seobject.nodeRecords),
            ("interface", seobject.interfaceRecords), ("fcontext", seobject.fcontextRecords))}

    def test_modify_twice(self):
        # Two changes of one record in one import: the second one is made
        # to the record as the first one left it, not as it was before.
        self.do_import(
            "user -a -L s0 -r s0-s0:c0 -R 'user_r staff_r' test_u\n"
            "login -a -s system_u -r 's0-s0:c0' alice\n"
            "port -a -t test_t -r 's0' -p tcp 8089\n"
            "ibpkey -a -t test_t -r 's0' -x fe80:: 0x10\n"
            "ibendport -a -t test_t -r 's0' -z mlx5_0 2\n"
            "node -a -M 255.255.255.0 -p ipv4 -t test_t -r 's0' 10.0.0.0\n"
            "interface -a -t test_t -r 's0' eth9\n"
            "fcontext -a -f a -t test_t -r 's0' '/opt(/.*)?'\n", lambda: None)
        self.do_import(
            "user -m -R 'staff_r' test_u\n"
            "user -m -r s0 test_u\n"
            "login -m -s test_u alice\n"
            "login -m -r 's0' alice\n"
            "port -m -t test_data_t -p tcp 8089\n"
            "port -m -r 's0:c0' -p tcp 8089\n"
            "ibpkey -m -t test_data_t -x fe80:: 0x10\n"
            "ibpkey -m -r 's0:c0' -x fe80:: 0x10\n"
            "ibendport -m -t test_data_t -z mlx5_0 2\n"
            "ibendport -m -r 's0:c0' -z mlx5_0 2\n"
            "node -m -M 255.255.255.0 -p ipv4 -t test_data_t 10.0.0.0\n"
            "node -m -M 255.255.255.0 -p ipv4 -r 's0:c0' 10.0.0.0\n"
            "interface -m -t test_t -r 's0:c0' eth9\n"
            "interface -m -t test_data_t eth9\n"
            "fcontext -m -f a -t test_t -r 's0:c0' '/opt(/.*)?'\n"
            "fcontext -m -f a -t test_data_t '/opt(/.*)?'\n", lambda: None)
        self.assertEqual(self.customized(), {
            "user": ["-a -L s0 -r s0 -R 'staff_r' -P user test_u"],
            "login": ["-a -s test_u -r 's0' alice"],
            "port": ["-a -t test_data_t -r 's0:c0' -p tcp 8089"],
            "ibpkey": ["-a -t test_data_t -r 's0:c0' -x fe80:: 16"],
            "ibendport": ["-a -t test_data_t -r 's0:c0' -z mlx5_0 2"],
            "node": ["-a -M 255.255.255.0 -p ipv4 -t test_data_t -r 's0:c0' 10.0.0.0"],
            "interface": ["-a -t test_data_t -r 's0:c0' eth9"],
            "fcontext": ["-a -f a -t test_data_t -s system_u -r 's0:c0' '/opt(/.*)?'"]})

    def test_add_and_modify(self):
        # A record that is added by an import can be modified by it
        self.do_import(
            "port -a -t test_t -r 's0' -p tcp 8090\n"
            "port -m -r 's0:c0' -p tcp 8090\n", lambda: None)
        self.assertEqual(seobject.portRecords().customized(),
                         ["-a -t test_t -r 's0:c0' -p tcp 8090"])

    def test_modify_fcontext_of_policy(self):
        # The policy has a rule for this path, with the range s0:c0. A
        # local rule for it keeps what is not modified ...
        tenants = "/srv/tenants(/.*)?"
        local = seobject.fcontextRecords().customized
        self.fcontext("-a", "-f", "a", "-t", "test_t", "-r", "s0", tenants)
        self.assertEqual(local(), ["-a -f a -t test_t -s system_u -r 's0' '%s'" % tenants])
        self.fcontext("-m", "-f", "a", "-t", "test_data_t", tenants)
        self.assertEqual(local(), ["-a -f a -t test_data_t -s system_u -r 's0' '%s'" % tenants])

        # ... also when it is modified twice by one import
        self.do_import(
            "fcontext -m -f a -t test_t -r 's0-s0:c0' '%s'\n"
            "fcontext -m -f a -t test_data_t '%s'\n" % (tenants, tenants), lambda: None)
        self.assertEqual(local(), ["-a -f a -t test_data_t -s system_u -r 's0-s0:c0' '%s'" % tenants])

        # A local <<none>> has no context to keep: the one of the policy
        # is what is modified then
        self.fcontext("-m", "-f", "a", "-t", "<<none>>", tenants)
        self.assertEqual(local(), ["-a -f a -t '<<none>>' '%s'" % tenants])
        self.fcontext("-m", "-f", "a", "-t", "test_data_t", tenants)
        self.assertEqual(local(), ["-a -f a -t test_data_t -s system_u -r 's0:c0' '%s'" % tenants])

        # Without a local rule the one of the policy is modified
        self.fcontext("-d", "-f", "a", tenants)
        self.assertEqual(local(), [])
        self.fcontext("-m", "-f", "a", "-t", "test_data_t", tenants)
        self.assertEqual(local(), ["-a -f a -t test_data_t -s system_u -r 's0:c0' '%s'" % tenants])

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
