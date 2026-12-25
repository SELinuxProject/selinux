import os
import subprocess
import sys
import tempfile
import unittest

# setools is optional, so a small module takes its place. Every query it
# answers yields one type whose name says which policy was opened.
SETOOLS = """
from unittest.mock import Mock

TERuletype = Mock()

class exception:
    SEToolsException = RuntimeError

def SELinuxPolicy(path=None):
    policy = Mock(hint="from_%s" % (path or "system"))
    policy.lookup_typeattr.return_value.expand.return_value = []
    return policy

def TERuleQuery(policy, **kwargs):
    rule = Mock()
    rule.target.expand.return_value = [policy.hint]
    return Mock(results=lambda: [rule])
"""

AVC = ("type=AVC msg=audit(1.000:1): avc:  denied  { open write } for  pid=1 "
       "scontext=system_u:system_r:httpd_t:s0 "
       "tcontext=system_u:object_r:var_t:s0 tclass=file\n")


class PolicyHintTests(unittest.TestCase):

    def test_hint_from_policy_option(self):
        "Verify that the write hint is looked up in the -p policy"
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "setools.py"), "w") as f:
                f.write(SETOOLS)
            env = dict(os.environ)
            env["PYTHONPATH"] = os.pathsep.join(
                filter(None, [tmp, env.get("PYTHONPATH")]))
            out = subprocess.check_output(
                [sys.executable, "./audit2allow", "-p", "test_dummy_policy"],
                input=AVC, env=env, universal_newlines=True)

        self.assertIn("allow httpd_t var_t:file { open write };", out)
        self.assertIn("\n# from_test_dummy_policy\n", out)


if __name__ == "__main__":
    unittest.main()
