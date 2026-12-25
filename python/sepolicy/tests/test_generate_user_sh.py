"""Check which contexts/users/NAME_u file sepolicy generate installs for a login role."""
import os
import sys
import unittest
from unittest import mock

# Test the sepolicy package of this tree, not an installed one
# Leave no __pycache__ directory behind in the sepolicy package
sys.dont_write_bytecode = True
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

try:
    from sepolicy import generate
    skip_reason = None
except ImportError as e:
    generate = None
    skip_reason = "sepolicy can not be imported: %s" % e


@unittest.skipIf(skip_reason, skip_reason)
class GenerateUserShTests(unittest.TestCase):

    def user_sh(self, type):
        # The default contexts do not depend on the installed policy
        with mock.patch.object(generate, "get_all_roles", return_value=[]), \
             mock.patch.object(generate, "get_all_ports", return_value={}):
            return generate.policy("testrole", type).generate_user_sh()

    def test_terminal_user_default_context(self):
        "Verify a terminal login role gets no default context for the display manager"
        sh = self.user_sh(generate.TUSER)
        self.assertIn("system_r:sshd_t", sh)
        self.assertIn("system_r:local_login_t", sh)
        self.assertNotIn("system_r:xdm_t", sh)

    def test_x_user_default_context(self):
        "Verify X and desktop login roles get a default context for the display manager"
        for type in (generate.XUSER, generate.LUSER, generate.AUSER):
            sh = self.user_sh(type)
            self.assertIn("system_r:sshd_t", sh, generate.poltype[type])
            self.assertIn("system_r:xdm_t", sh, generate.poltype[type])


if __name__ == "__main__":
    unittest.main()
