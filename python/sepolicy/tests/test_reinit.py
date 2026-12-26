#!/usr/bin/python3
#
# Check that sepolicy.reinit() reads the policy again instead of refilling the
# caches it empties from the policy that was opened earlier, which may have
# been rebuilt in the meantime (e.g. by sepolicy gui applying a change).
#
# The setools classes used on the way are replaced by stand-ins, so this
# needs neither setools, nor root, nor an SELinux enabled system.

import os
import sys
import tempfile
import types
import unittest
from unittest import mock

# Test the sepolicy module of the source tree, without leaving files there
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
sys.dont_write_bytecode = True

# sepolicy imports setools at module level. Provide placeholders when setools
# is not available, e.g. in CI; the tests replace the classes they go through.
try:
    import setools  # noqa: F401
except ImportError:
    sys.modules["setools"] = types.ModuleType("setools")
    for module_name, class_name in (("boolquery", "BoolQuery"),
                                    ("objclassquery", "ObjClassQuery"),
                                    ("policyrep", "SELinuxPolicy"),
                                    ("portconquery", "PortconQuery"),
                                    ("rbacrulequery", "RBACRuleQuery"),
                                    ("rolequery", "RoleQuery"),
                                    ("terulequery", "TERuleQuery"),
                                    ("typeattrquery", "TypeAttributeQuery"),
                                    ("typequery", "TypeQuery"),
                                    ("userquery", "UserQuery")):
        module = types.ModuleType("setools." + module_name)
        setattr(module, class_name, type(class_name, (), {}))
        sys.modules["setools." + module_name] = module

import sepolicy


class Policy:
    """Like the setools one, reads the policy file once, when it is opened.
    The "policy file" holds nothing but the MLS range of staff_u."""

    mls = True

    def __init__(self, policy_file):
        with open(policy_file) as f:
            self.staff_range = f.read()


class User(str):
    roles = ["staff_r"]
    mls_level = "s0"


class UserQuery:

    def __init__(self, policy):
        self.policy = policy

    def results(self):
        user = User("staff_u")
        user.mls_range = self.policy.staff_range
        return [user]


class ReinitTests(unittest.TestCase):

    def setUp(self):
        self.stand_ins = mock.patch.multiple(sepolicy, SELinuxPolicy=Policy, UserQuery=UserQuery, _pol=None)
        self.stand_ins.start()
        fd, self.policy_file = tempfile.mkstemp(prefix="sepolicy-reinit-test-")
        os.close(fd)

    def tearDown(self):
        os.unlink(self.policy_file)
        # Leave neither the stand-in policy nor anything read from it behind.
        self.stand_ins.stop()
        sepolicy.reinit()

    def install_policy(self, staff_range):
        with open(self.policy_file, "w") as f:
            f.write(staff_range)

    def staff_range(self):
        users = sepolicy.get_selinux_users()
        self.assertEqual([u["name"] for u in users], ["staff_u"])
        return users[0]["range"]

    def test_reinit_reads_rebuilt_policy(self):
        self.install_policy("s0 - s0:c0.c1023")
        sepolicy.policy(self.policy_file)
        self.assertEqual(self.staff_range(), "s0-s0:c0.c1023")

        # The range of the user is reduced and the policy rebuilt.
        self.install_policy("s0")
        sepolicy.reinit()
        self.assertEqual(self.staff_range(), "s0")

    def test_reinit_empties_rule_caches(self):
        caches = ("all_allow_rules", "all_bool_rules", "all_transitions", "all_types_info")
        self.install_policy("s0")
        sepolicy.policy(self.policy_file)
        for cache in caches:
            setattr(sepolicy, cache, ["read from the policy opened above"])

        sepolicy.reinit()
        for cache in caches:
            self.assertIsNone(getattr(sepolicy, cache), cache)

    def test_reinit_policy_file_gone(self):
        "Verify that a policy file that was removed is not an error of reinit()"
        self.install_policy("s0")
        sepolicy.policy(self.policy_file)
        gone = self.policy_file + ".gone"
        os.rename(self.policy_file, gone)
        try:
            sepolicy.reinit()
        finally:
            os.rename(gone, self.policy_file)
        # the installed policy is opened at the next use
        self.assertIsNone(sepolicy._pol)

    def test_reinit_without_policy(self):
        # No policy has been opened yet: nothing to read again.
        with mock.patch.object(sepolicy, "SELinuxPolicy") as opened:
            sepolicy.reinit()
        opened.assert_not_called()
        self.assertIsNone(sepolicy._pol)


if __name__ == "__main__":
    unittest.main()
