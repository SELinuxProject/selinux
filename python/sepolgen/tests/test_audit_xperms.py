# This program is free software; you can redistribute it and/or
# modify it under the terms of the GNU General Public License as
# published by the Free Software Foundation; version 2 only
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program; if not, write to the Free Software
# Foundation, Inc., 59 Temple Place, Suite 330, Boston, MA 02111-1307 USA
#

import unittest
import sepolgen.audit
import sepolgen.policygen
import sepolgen.refpolicy

# ioctl() request 0 is a valid command number, it must not be handled as
# if the AVC message had no ioctlcmd field
xperms_zero = """type=AVC msg=audit(1516626657.910:4461): avc:  denied  { ioctl } for  pid=4310 comm="test" path="/root/test" ino=8619937 ioctlcmd=0x0 scontext=unconfined_u:unconfined_r:unconfined_t:s0-s0:c0.c1023 tcontext=unconfined_u:object_r:test_file_t:s0 tclass=file permissive=0
"""
xperms_zero_mixed = """type=AVC msg=audit(1516626657.910:4461): avc:  denied  { ioctl } for  pid=4310 comm="test" path="/root/test" ino=8619937 ioctlcmd=0x0 scontext=unconfined_u:unconfined_r:unconfined_t:s0-s0:c0.c1023 tcontext=unconfined_u:object_r:test_file_t:s0 tclass=file permissive=0
type=AVC msg=audit(1516626657.910:4461): avc:  denied  { ioctl } for  pid=4310 comm="test" path="/root/test" ino=8619937 ioctlcmd=0x42 scontext=unconfined_u:unconfined_r:unconfined_t:s0-s0:c0.c1023 tcontext=unconfined_u:object_r:test_file_t:s0 tclass=file permissive=0
"""
xperms_none = """type=AVC msg=audit(1516626657.910:4461): avc:  denied  { ioctl } for  pid=4310 comm="test" path="/root/test" ino=8619937 scontext=unconfined_u:unconfined_r:unconfined_t:s0-s0:c0.c1023 tcontext=unconfined_u:object_r:test_file_t:s0 tclass=file permissive=0
"""

xperms_and_read = """type=AVC msg=audit(1516626657.910:4461): avc:  denied  { ioctl } for  pid=4310 comm="test" path="/root/test" ino=8619937 ioctlcmd=0x42 scontext=unconfined_u:unconfined_r:unconfined_t:s0-s0:c0.c1023 tcontext=unconfined_u:object_r:test_file_t:s0 tclass=file permissive=0
type=AVC msg=audit(1516626657.910:4462): avc:  denied  { read } for  pid=4310 comm="test" path="/root/test" ino=8619937 scontext=unconfined_u:unconfined_r:unconfined_t:s0-s0:c0.c1023 tcontext=unconfined_u:object_r:test_file_t:s0 tclass=file permissive=0
"""
xperms_and_none = """type=AVC msg=audit(1516626657.910:4461): avc:  denied  { ioctl } for  pid=4310 comm="test" path="/root/test" ino=8619937 ioctlcmd=0x42 scontext=unconfined_u:unconfined_r:unconfined_t:s0-s0:c0.c1023 tcontext=unconfined_u:object_r:test_file_t:s0 tclass=file permissive=0
type=AVC msg=audit(1516626657.910:4462): avc:  denied  { ioctl } for  pid=4310 comm="test" path="/root/test" ino=8619937 scontext=unconfined_u:unconfined_r:unconfined_t:s0-s0:c0.c1023 tcontext=unconfined_u:object_r:test_file_t:s0 tclass=file permissive=0
"""

class TestAuditParserXpermsZero(unittest.TestCase):
    def test_parse_ioctlcmd_zero(self):
        """ Test that the ioctlcmd field is parsed when its value is 0. """
        a = sepolgen.audit.AuditParser()
        a.parse_string(xperms_zero)
        self.assertEqual(len(a.avc_msgs), 1)
        self.assertEqual(a.avc_msgs[0].ioctlcmd, 0)

    def test_to_access_ioctlcmd_zero(self):
        """ Test that the ioctl command 0 is stored in the extended
            permissions of the generated access vector. """
        a = sepolgen.audit.AuditParser()
        a.parse_string(xperms_zero)
        av_set = a.to_access()

        self.assertEqual(len(av_set), 1)
        av_list = list(av_set)
        self.assertEqual(list(av_list[0].xperms), ["ioctl"])
        self.assertEqual(av_list[0].xperms["ioctl"].ranges, [(0,0)])

    def test_to_access_ioctlcmd_zero_mixed(self):
        """ Test that the ioctl command 0 is merged with the other denied
            ioctl commands. """
        a = sepolgen.audit.AuditParser()
        a.parse_string(xperms_zero_mixed)
        av_set = a.to_access()

        self.assertEqual(len(av_set), 1)
        av_list = list(av_set)
        self.assertEqual(list(av_list[0].xperms), ["ioctl"])
        self.assertEqual(av_list[0].xperms["ioctl"].ranges, [(0,0), (66,66)])

    def test_to_access_without_ioctlcmd(self):
        """ Test that no extended permissions are generated from an AVC
            message without the ioctlcmd field. """
        a = sepolgen.audit.AuditParser()
        a.parse_string(xperms_none)
        av_set = a.to_access()

        self.assertEqual(len(av_set), 1)
        av_list = list(av_set)
        self.assertEqual(av_list[0].xperms, {})

class TestGenerationXpermsZero(unittest.TestCase):
    def test_ext_av_rule_ioctlcmd_zero(self):
        """ Test that the allow rule generated from a denial of the ioctl
            command 0 comes with its extended permission AV rule. """
        a = sepolgen.audit.AuditParser()
        a.parse_string(xperms_zero)

        g = sepolgen.policygen.PolicyGenerator()
        g.set_gen_xperms(True)
        g.add_access(a.to_access())

        self.assertEqual(len(g.module.children), 2)
        av_rule, av_ext_rule = g.module.children
        self.assertIsInstance(av_rule, sepolgen.refpolicy.AVRule)
        self.assertEqual(av_rule.to_string(),
            "allow unconfined_t test_file_t:file ioctl;")
        self.assertIsInstance(av_ext_rule, sepolgen.refpolicy.AVExtRule)
        self.assertEqual(av_ext_rule.to_string(),
            "allowxperm unconfined_t test_file_t:file ioctl 0x0;")

class TestGenerationDontauditXperms(unittest.TestCase):
    """ A dontaudit rule for ioctl stops the audit of every ioctl command,
        whatever dontauditxperm rule stands beside it. """

    def generate(self, log, dontaudit=True, xperms=True, cil=False):
        a = sepolgen.audit.AuditParser()
        a.parse_string(log)

        g = sepolgen.policygen.PolicyGenerator()
        g.set_gen_dontaudit(dontaudit)
        g.set_gen_xperms(xperms)
        g.set_gen_cil(cil)
        g.add_access(a.to_access())
        return g.module.children

    def test_command_only(self):
        """ Test that only the extended permission rule is generated for
            a denied ioctl command. """
        rules = self.generate(xperms_zero_mixed)

        self.assertEqual(len(rules), 1)
        self.assertIsInstance(rules[0], sepolgen.refpolicy.AVExtRule)
        self.assertEqual(rules[0].to_string(),
            "dontauditxperm unconfined_t test_file_t:file ioctl { 0x0 0x42 };")
        self.assertEqual(str(rules[0]).count("\n#!!!! Before Linux 5.11 "), 1)

    def test_command_only_requires(self):
        """ Test that the types and the class of a rule that stands
            alone are required. """
        a = sepolgen.audit.AuditParser()
        a.parse_string(xperms_zero_mixed)

        g = sepolgen.policygen.PolicyGenerator()
        g.set_gen_dontaudit(True)
        g.set_gen_xperms(True)
        g.set_gen_requires(True)
        g.add_access(a.to_access())

        r = list(g.get_module().requires())[0]
        self.assertEqual(r.types, {"unconfined_t", "test_file_t"})
        self.assertEqual(r.obj_classes, {"file": {"ioctl"}})

    def test_command_and_other_permission(self):
        """ Test that the other denied permissions are in a dontaudit
            rule without ioctl. """
        rules = self.generate(xperms_and_read)

        self.assertEqual([r.to_string() for r in rules],
            ["dontaudit unconfined_t test_file_t:file read;",
             "dontauditxperm unconfined_t test_file_t:file ioctl 0x42;"])
        self.assertNotIn("5.11", str(rules[0]))
        self.assertIn("\n#!!!! Before Linux 5.11 ", str(rules[1]))

    def test_command_and_no_command(self):
        """ Test that the dontaudit rule has ioctl when it was also denied
            without a command, which no other rule can express. """
        rules = self.generate(xperms_and_none)

        self.assertEqual([r.to_string() for r in rules],
            ["dontaudit unconfined_t test_file_t:file ioctl;",
             "dontauditxperm unconfined_t test_file_t:file ioctl 0x42;"])
        self.assertNotIn("5.11", str(rules[0]) + str(rules[1]))

    def test_no_command(self):
        rules = self.generate(xperms_none)

        self.assertEqual([r.to_string() for r in rules],
            ["dontaudit unconfined_t test_file_t:file ioctl;"])

    def test_without_xperms(self):
        """ Test that the rule is for ioctl when no extended permission
            rules were asked for. """
        rules = self.generate(xperms_zero_mixed, xperms=False)

        self.assertEqual([r.to_string() for r in rules],
            ["dontaudit unconfined_t test_file_t:file ioctl;"])

    def test_allow(self):
        """ Test that an allowxperm rule comes with its allow rule,
            without which it allows nothing. """
        rules = self.generate(xperms_and_read, dontaudit=False)

        self.assertEqual([r.to_string() for r in rules],
            ["allow unconfined_t test_file_t:file { ioctl read };",
             "allowxperm unconfined_t test_file_t:file ioctl 0x42;"])
        self.assertNotIn("5.11", str(rules[0]) + str(rules[1]))

    def test_cil(self):
        rules = self.generate(xperms_zero, cil=True)

        self.assertEqual(len(rules), 1)
        rules[0].set_gen_cil(True)
        self.assertEqual(rules[0].to_string(),
            "(dontauditx unconfined_t test_file_t (ioctl file (0x0)))")
        self.assertIn("\n;!!!! Before Linux 5.11 ", str(rules[0]))
