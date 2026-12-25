#!/usr/bin/python3
#
# Check that the login mappings written by semanage export come back from
# semanage import with the same name, SELinux user and range. This needs
# neither root nor an SELinux enabled system, only seobject importable.

import importlib.machinery
import importlib.util
import os
import sys
import types
import unittest

SRCDIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, SRCDIR)

# seobject imports sepolicy and setools at module level, but the code
# exercised here never uses them. Provide empty placeholders when setools
# is not available, e.g. in CI.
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

import seobject  # noqa: E402

# "semanage" as a module name already belongs to the libsemanage bindings.
loader = importlib.machinery.SourceFileLoader("semanage_cli", os.path.join(SRCDIR, "semanage"))
cli = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
loader.exec_module(cli)


def export(name, serange):
    # Skip semanageRecords.__init__(): it would connect to the policy store.
    records = object.__new__(seobject.loginRecords)
    records.get_all = lambda locallist: {name: ("staff_u", serange, "*")}
    return ["login %s\n" % line for line in records.customized()]


class ExportLoginTests(unittest.TestCase):

    def test_round_trip(self):
        for name in ["alice", "%users", "EXAMPLE\\alice", "%domain users",
                     "%EXAMPLE\\domain users", "%a b c"]:
            for serange in ["s0", None]:
                with self.subTest(name=name, serange=serange):
                    line, = export(name, serange)
                    args = cli.createCommandParser(importing=True).parse_args(cli.mkargv(line))
                    self.assertEqual(args.login, name)
                    self.assertEqual(args.seuser, "staff_u")
                    self.assertEqual(args.range, serange or "")

    def test_single_word_is_not_quoted(self):
        for name in ["alice", "%users", "EXAMPLE\\alice"]:
            self.assertEqual(export(name, "s0"), ["login -a -s staff_u -r 's0' %s\n" % name])
            self.assertEqual(export(name, None), ["login -a -s staff_u %s\n" % name])


if __name__ == "__main__":
    unittest.main()
