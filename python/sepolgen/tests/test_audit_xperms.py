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
