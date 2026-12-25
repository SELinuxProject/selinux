"""Check what sepolicy generate makes of the symbols that a program imports.

gen_symbols() runs the entry of the symbol table for each symbol in the
output of nm that matches, as a statement on the policy object.
"""
import os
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


class GenSymbolsTests(unittest.TestCase):
    def policy(self, poltype, *symbols):
        "Return a policy for a program that imports these symbols"
        policy = generate.policy("mydaemon", poltype)
        # The program only has to exist: the output of nm is made up.
        policy.set_program(__file__)
        out = "".join("%16s U %s\n" % ("", symbol) for symbol in symbols)
        with mock.patch.object(generate, "Popen") as popen:
            popen.return_value.communicate.return_value = (out, None)
            policy.gen_symbols()
        return policy

    def test_pam(self):
        for poltype in generate.APPLICATIONS:
            with self.subTest(poltype=poltype):
                policy = self.policy(poltype, "pam_start@LIBPAM_1.0")
                self.assertTrue(policy.use_pam)
                self.assertTrue(policy.use_audit)

    def test_no_pam(self):
        policy = self.policy(generate.DAEMON, "openlog@GLIBC_2.17")
        self.assertTrue(policy.use_syslog)
        self.assertFalse(policy.use_pam)
        self.assertFalse(policy.use_audit)

    def test_every_entry(self):
        "Each entry of the symbol table is a statement that can be run"
        for symbol in generate.policy("mydaemon", generate.DAEMON).symbols:
            with self.subTest(symbol=symbol):
                self.policy(generate.DAEMON, symbol)


if __name__ == "__main__":
    unittest.main()
