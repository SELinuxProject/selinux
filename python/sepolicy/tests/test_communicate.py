#!/usr/bin/python3
#
# Run sepolicy.communicate on a tiny policy that is compiled on the fly. No
# root and no SELinux enabled host are required, just secilc and setools.

import os
import shutil
import subprocess
import sys
import tempfile
import unittest

# Leave no __pycache__ directory behind in the sepolicy package
sys.dont_write_bytecode = True
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

# sepolicy depends on setools, which some environments (e.g. CI) do not have.
try:
    import sepolicy
except ImportError as e:
    print("sepolicy must be importable for this test: %s" % e)
    sys.exit(0)

from sepolicy.communicate import get_types

POLICY = """
(handleunknown deny)
(mls false)
(sensitivity s0)
(sensitivityorder (s0))
(class file (read write append open))
(class dir (read write append open))
(classorder (file dir))
(sid kernel)
(sidorder (kernel))
(user system_u)
(role system_r)
(userrole system_u system_r)
(userlevel system_u (s0))
(userrange system_u ((s0) (s0)))
(type app_t)
(type other_t)
(roletype system_r app_t)
(sidcontext kernel (system_u system_r app_t ((s0) (s0))))

(typeattribute domain)
(typeattributeset domain (app_t other_t))
(typeattribute readable)
(typeattributeset readable (target_attr_t open_only_t cond_on_t cond_off_t never_t))
(allow app_t readable (file (open read)))

(boolean on true)
(boolean on2 true)
(boolean off false)
(boolean off2 false)

; everything in a single rule
(type single_t)
(allow app_t single_t (file (open write)))
(type single_off_t)
(booleanif off (true (allow app_t single_off_t (file (open write)))))

; spread over a rule on a type and a rule on an attribute
(type target_attr_t)
(allow app_t target_attr_t (file (write)))
(type source_attr_t)
(allow domain source_attr_t (file (open)))
(allow app_t source_attr_t (file (write)))

; spread over an unconditional rule and a conditional one
(type cond_on_t)
(booleanif on (true (allow app_t cond_on_t (file (write)))))
(type cond_off_t)
(booleanif on (false (allow app_t cond_off_t (file (write)))))

; spread over two rules of the same branch
(type same_branch_t)
(booleanif off (true
    (allow domain same_branch_t (file (open)))
    (allow app_t same_branch_t (file (write)))))

; spread over conditionals that can be active at the same time
(type unrelated_t)
(booleanif off (true (allow app_t unrelated_t (file (open)))))
(booleanif on (false (allow app_t unrelated_t (file (write)))))
(type shared_t)
(booleanif (xor on off) (true (allow app_t shared_t (file (open)))))
(booleanif (and off off2) (true (allow app_t shared_t (file (write)))))
(type grouping_t)
(booleanif (and (xor on off2) (not on2)) (true (allow app_t grouping_t (file (open)))))
(booleanif (xor on (and off2 (not on2))) (true (allow app_t grouping_t (file (write)))))
(type detour_t)
(booleanif on
    (true (allow app_t detour_t (file (open))))
    (false (allow app_t detour_t (file (write)))))
(booleanif off (true (allow app_t detour_t (file (open)))))

; open and write are never held together
(type open_only_t)
(type write_only_t)
(allow app_t write_only_t (file (write)))
(allow other_t write_only_t (file (open)))
(type classes_t)
(allow app_t classes_t (file (open)))
(allow app_t classes_t (dir (write)))
(type opposite_t)
(booleanif on
    (true (allow app_t opposite_t (file (open))))
    (false (allow app_t opposite_t (file (write)))))
(type exclusive_t)
(booleanif (or on off) (false (allow app_t exclusive_t (file (write)))))
(booleanif (and off on2) (true (allow app_t exclusive_t (file (open)))))
(type never_t)
(booleanif (neq off2 off2) (true (allow app_t never_t (file (write)))))

; each pair out of open, write and append is possible, all three are not
(type pairs_t)
(booleanif on (true (allow app_t pairs_t (file (open)))))
(booleanif on2 (true (allow app_t pairs_t (file (write)))))
(booleanif (and on on2) (false (allow app_t pairs_t (file (append)))))
"""


class CommunicateTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        with tempfile.TemporaryDirectory() as tmpdir:
            cil = os.path.join(tmpdir, "policy.cil")
            binary = os.path.join(tmpdir, "policy.31")
            with open(cil, "w") as f:
                f.write(POLICY)
            subprocess.check_call(["secilc", "-c", "31", "-o", binary, "-f", os.devnull, cil])
            sepolicy.policy(binary)
        cls.writable = get_types("app_t", "file", ["open", "write"])

    def test_single_rule(self):
        "Verify one rule holding every permission counts, enabled or not"
        for t in ("single_t", "single_off_t"):
            self.assertIn(t, self.writable)

    def test_split_over_attributes(self):
        "Verify rules on a type and rules on its attributes are added up"
        for t in ("target_attr_t", "source_attr_t"):
            self.assertIn(t, self.writable)

    def test_split_over_conditionals(self):
        "Verify rules that one boolean setting enables together are added up"
        for t in ("cond_on_t", "cond_off_t", "same_branch_t", "unrelated_t",
                  "shared_t", "grouping_t", "detour_t"):
            self.assertIn(t, self.writable)

    def test_missing_permission(self):
        "Verify a type without one of the permissions is left out"
        for t in ("open_only_t", "write_only_t"):
            self.assertNotIn(t, self.writable)

    def test_classes(self):
        "Verify rules on different classes are not added up"
        self.assertNotIn("classes_t", get_types("app_t", "file,dir", ["open", "write"]))

    def test_exclusive_conditionals(self):
        "Verify rules that no boolean setting enables together are not added up"
        for t in ("opposite_t", "exclusive_t", "never_t"):
            self.assertNotIn(t, self.writable)

    def test_one_setting_for_all_permissions(self):
        "Verify one and the same boolean setting has to grant all permissions"
        for perm in (["open", "write"], ["open", "append"], ["write", "append"]):
            self.assertIn("pairs_t", get_types("app_t", "file", perm))
        self.assertNotIn("pairs_t", get_types("app_t", "file", ["open", "write", "append"]))

    def test_no_rule(self):
        "Verify a domain that has none of the permissions raises an error"
        self.assertRaises(ValueError, get_types, "other_t", "dir", ["open", "write"])


if __name__ == "__main__":
    if shutil.which("secilc"):
        unittest.main()
    else:
        print("secilc must be in PATH for this test")
