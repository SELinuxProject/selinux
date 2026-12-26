import unittest
import sys
from subprocess import Popen, PIPE
try:
    import setools
    setools.SELinuxPolicy('test_dummy_policy')
except (ImportError, ValueError):
    setools = None

COMPUTE_SID = (b'type=SELINUX_ERR msg=audit(1734000000.123:42): op=security_compute_sid '
               b'invalid_context="unconfined_u:unconfined_r:httpd_t:s0" '
               b'scontext=unconfined_u:unconfined_r:nsplugin_t:s0 '
               b'tcontext=system_u:object_r:usr_t:s0 tclass=process\n')
AVC = (b'type=AVC msg=audit(1734000000.456:43): avc:  denied  { read } for  pid=1 '
       b'scontext=system_u:system_r:smbd_t:s0 '
       b'tcontext=system_u:object_r:usr_t:s0 tclass=file\n')
ROLE_TYPES = b'role unconfined_r types httpd_t;'


class ComputeSidTests(unittest.TestCase):

    def audit2allow(self, log, *options):
        p = Popen([sys.executable, './audit2allow', '-p', 'test_dummy_policy'] + list(options),
                  stdin=PIPE, stdout=PIPE, stderr=PIPE)
        out, err = p.communicate(log)
        self.assertEqual(p.returncode, 0, err)
        return out, err

    def test_role_types(self):
        "Verify that an invalid context record gives a role types rule"
        for options in ([], ['-m', 'test'], ['-t', 'httpd_t']):
            out, err = self.audit2allow(COMPUTE_SID, *options)
            self.assertIn(ROLE_TYPES, out)

    def test_dontaudit(self):
        "Verify that no role is authorized for a type with -D"
        out, err = self.audit2allow(COMPUTE_SID + AVC, '-D', '-m', 'test')
        self.assertIn(b'dontaudit smbd_t usr_t:file read;', out)
        self.assertNotIn(b'unconfined_r', out)

    def test_nothing_to_do(self):
        "Verify that a module without any rule is not written"
        for options in (['-D'], ['-w'], ['-t', 'smbd_t']):
            out, err = self.audit2allow(COMPUTE_SID, '-m', 'test', *options)
            self.assertEqual(out, b'')
            self.assertIn(b'Nothing to do', err)

    @unittest.skipUnless(setools, "requires setools that can read the policy")
    def test_undefined(self):
        "Verify that output meant to be loaded names only defined roles and types"
        for name in (b'unconfined_r', b'httpd_t'):
            log = COMPUTE_SID.replace(name, b'undefined') + AVC
            for options in (['-r'], ['-m', 'test'], ['-C']):
                out, err = self.audit2allow(log, *options)
                self.assertIn(b'smbd_t usr_t', out)
                self.assertNotIn(b'undefined', out)
            out, err = self.audit2allow(log)
            self.assertIn(ROLE_TYPES.replace(name, b'undefined'), out)

    def test_undefined_user(self):
        "Verify that the rule does not depend on the user and level being defined"
        log = COMPUTE_SID.replace(b'unconfined_u', b'undefined').replace(b's0', b's1')
        out, err = self.audit2allow(log, '-m', 'test')
        self.assertIn(ROLE_TYPES, out)


if __name__ == "__main__":
    unittest.main()
