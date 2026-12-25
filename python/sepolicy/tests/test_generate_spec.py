"""Check the scriptlets of the RPM spec file that sepolicy generate writes.

%post and %postun have to be valid shell for every policy type, and only the
lines about the SELinux user may be missing when the policy defines none.
"""
import os
import re
import subprocess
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

NAME = "myapp"

SPEC_TYPES = [t for t in sorted(generate.poltype) if t != generate.NEWTYPE]
USER_TYPES = (generate.TUSER, generate.XUSER, generate.AUSER, generate.LUSER, generate.RUSER)


class GenerateSpecTests(unittest.TestCase):

    def setUp(self):
        # generate_spec() asks the rpm database for the version of the policy
        patcher = mock.patch.object(generate, "get_rpm_nvr_list", return_value=None)
        patcher.start()
        self.addCleanup(patcher.stop)

    def scriptlets(self, spec):
        "Return the %post and %postun scriptlets of a spec file"
        m = re.search(r"^%post\n(.*?)^%postun\n(.*?)^%files\n", spec, re.M | re.S)
        self.assertIsNotNone(m, spec)
        return m.group(1), m.group(2)

    def test_scriptlets_syntax(self):
        "Verify the scriptlets of every policy type are valid shell"
        for policy_type in SPEC_TYPES:
            spec = generate.policy(NAME, policy_type).generate_spec()
            for section, scriptlet in zip(("%post", "%postun"), self.scriptlets(spec)):
                with self.subTest(type=generate.poltype[policy_type], section=section):
                    # rpm macros are plain words for the shell
                    p = subprocess.run(["sh", "-n"], input=scriptlet, stdout=subprocess.PIPE,
                                       stderr=subprocess.STDOUT, universal_newlines=True)
                    self.assertEqual(p.returncode, 0, "%s\n%s" % (p.stdout, scriptlet))
                    self.assertIn("/usr/sbin/load_policy\n", scriptlet)

    def test_user(self):
        "Verify the SELinux user is only handled in the spec files of login user roles"
        add_user = "/usr/sbin/semanage user -a -R %s_r %s_u" % (NAME, NAME)
        del_user = "/usr/sbin/semanage user -d %s_u\n" % NAME
        context_file = "/etc/selinux/targeted/contexts/users/%s_u\n" % NAME
        for policy_type in SPEC_TYPES:
            spec = generate.policy(NAME, policy_type).generate_spec()
            post, postun = self.scriptlets(spec)
            with self.subTest(type=generate.poltype[policy_type]):
                if policy_type in USER_TYPES:
                    self.assertIn(add_user, post)
                    self.assertIn(del_user, postun)
                    self.assertIn(context_file, spec)
                else:
                    self.assertNotIn("semanage user", spec)
                    self.assertNotIn(context_file, spec)


if __name__ == "__main__":
    unittest.main()
