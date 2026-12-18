"""Check that m4 leaves the paths of a generated .fc file as they are.

The policy module is built with the refpolicy Makefile, which runs m4 over
NAME.fc. A path is written there as a regular expression, and its words are
names of files that others may have chosen: "shift", "dnl" or the name of a
refpolicy macro must not be expanded, and no character of a path may end the
entry or start another one.
"""
import os
import re
import shutil
import subprocess
import sys
import types
import unittest

# generate.py of this tree, without setools and without a policy
sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
sepolicy = types.ModuleType("sepolicy")
sepolicy.__path__ = [os.path.join(HERE, "..", "sepolicy")]
sepolicy.get_all_types = sepolicy.get_all_attributes = list
sepolicy.get_all_roles = list
sepolicy.PORT = None
sepolicy.info = lambda *args: []
sys.modules["sepolicy"] = sepolicy

from sepolicy import generate  # noqa: E402

# What the entries need of the support macros of refpolicy, and two macros
# that a path can do harm with.
SUPPORT = """\
define(`gen_context',`$1:$2')dnl
define(`BLANK',` ')dnl
define(`NL',`
')dnl
"""

NAMES = ("shift", "dnl", "include", "esyscmd", "changecom", "gen_context",
         "NL", "a#b", "a`b", "a'b", "`a'", "'a`", "a\\'b", "'dnl",
         'a"b', "a b", "a ", "a\tb", "a\nb", "a\rb", "a\vb", "a\fb",
         "a(b)c", "a,b", "a$1b",
         "a`'BLANK`'system_u:object_r:bin_t:s0`'NL`'/etc/shadow")


@unittest.skipUnless(shutil.which("m4"), "m4 is required")
class GenerateFcTests(unittest.TestCase):
    def entries(self, policy):
        "Return the fields of the entries of the .fc file after m4"
        m4 = subprocess.run(["m4"], input=SUPPORT + policy.generate_fc(),
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            universal_newlines=True)
        self.assertEqual((m4.returncode, m4.stderr), (0, ""))
        return [line.split() for line in m4.stdout.split("\n") if line]

    def check(self, entry, path, *fields):
        "Verify that entry has these fields after a pattern for path alone"
        self.assertEqual(entry[1:], list(fields))
        self.assertTrue(re.fullmatch(entry[0], path),
                        "%r does not match %r" % (entry[0], path))
        self.assertNotIn('"', entry[0])

    def test_plain_path(self):
        "Verify that the entry of an ordinary path is what it was"
        policy = generate.policy("demo", generate.DAEMON)
        policy.set_program("/usr/bin/demo.d")
        self.assertEqual(self.entries(policy),
                         [[r"/usr/bin/demo\.d", "--",
                           "system_u:object_r:demo_exec_t:s0"]])

    def test_names(self):
        "Verify that each path has one entry of each kind, for itself"
        for name in NAMES:
            path = "/nonexistent/" + name
            with self.subTest(path=path):
                policy = generate.policy("demo", generate.DAEMON)
                policy.set_program(path)
                policy.set_init_script(path)
                policy.add_file(path)
                policy.add_dir(path)
                entries = sorted(self.entries(policy), key=lambda e: e[1:])
                self.assertEqual(len(entries), 4)
                self.check(entries[0], path, "--",
                           "system_u:object_r:demo_exec_t:s0")
                self.check(entries[1], path, "--",
                           "system_u:object_r:demo_initrc_exec_t:s0")
                self.check(entries[2], path, "--",
                           "system_u:object_r:demo_rw_t:s0")
                self.check(entries[3], path + "/below",
                           "system_u:object_r:demo_rw_t:s0")
                self.check(entries[3], path,
                           "system_u:object_r:demo_rw_t:s0")


if __name__ == "__main__":
    unittest.main()
