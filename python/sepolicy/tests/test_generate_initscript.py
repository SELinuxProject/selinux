"""Check what sepolicy generate writes for an init script that it finds.

gen_writeable() looks for the files of the daemon by its name. The path of
its init script goes to the .fc file as a regular expression and to the
setup script and the spec file as a name on the standard input of restorecon.
"""
import os
import re
import sys
import types
import unittest
from unittest import mock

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

INIT_SCRIPT = "/etc/rc.d/init.d/demo"


class InitScriptTests(unittest.TestCase):
    def setUp(self):
        self.policy = generate.policy("demo", generate.DAEMON)
        self.policy.set_program("/usr/sbin/demo")
        # Of the files that are looked for, only the init script exists,
        # and no package owns the program.
        with mock.patch.object(self.policy, "_policy__extract_rpms"), \
                mock.patch.object(os.path, "isdir", return_value=False), \
                mock.patch.object(os.path, "isfile",
                                  lambda path: path == INIT_SCRIPT):
            self.policy.gen_writeable()

    def test_fc(self):
        entries = [line.split() for line in
                   self.policy.generate_fc().split("\n")
                   if "demo_initrc_exec_t" in line]
        self.assertEqual(len(entries), 1)
        # without the quotes for m4
        pattern = entries[0][0].strip("`'")
        self.assertTrue(re.fullmatch(pattern, INIT_SCRIPT),
                        "%r does not match %r" % (pattern, INIT_SCRIPT))

    def test_sh(self):
        self.assertIn("printf '%%s\\0' %s | /sbin/restorecon -F -R -v -0 -f -\n" % INIT_SCRIPT,
                      self.policy.generate_sh())

    def test_spec(self):
        with mock.patch.object(generate, "get_rpm_nvr_list", return_value=None):
            spec = self.policy.generate_spec()
        self.assertIn("printf %%%%s %s | restorecon -R -0 -f -;" % INIT_SCRIPT, spec)


if __name__ == "__main__":
    unittest.main()
