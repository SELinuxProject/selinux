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
import sepolgen.refpolicy

# audit daemon header
audit_header = "type=SELINUX_ERR msg=audit(1163774199.777:11573): "

# syslog headers, with and without the audit time stamp
syslog_header1 = "Sep 12 08:26:43 dhcp83-5 kernel: audit(1158064002.046:4): "
syslog_header2 = "Sep 12 08:26:43 dhcp83-5 kernel: "

# syslog header of a message that a user sent with logger(1)
user_header = "Sep 12 08:26:43 dhcp83-5 user: "

compute_sid1 = """security_compute_sid:  invalid context user_u:user_r:foo_t:s0 for scontext=user_u:user_r:user_t:s0 tcontext=system_u:object_r:foo_exec_t:s0 tclass=process"""

class TestComputeSidSyslog(unittest.TestCase):
    def test_from_split_string(self):
        """Test that the message is parsed after a header of any length"""
        for header in (audit_header, syslog_header1, syslog_header2):
            a = sepolgen.audit.AuditParser()
            a.parse_string(header + compute_sid1)
            self.assertEqual(len(a.invalid_msgs), 0)
            self.assertEqual(len(a.compute_sid_msgs), 1)

            cs = a.compute_sid_msgs[0]
            self.assertEqual(cs.invalid_context.user, "user_u")
            self.assertEqual(cs.invalid_context.role, "user_r")
            self.assertEqual(cs.invalid_context.type, "foo_t")
            self.assertEqual(cs.invalid_context.level, "s0")
            self.assertEqual(cs.scontext.type, "user_t")
            self.assertEqual(cs.tcontext.type, "foo_exec_t")
            self.assertEqual(cs.tclass, "process")

            self.assertEqual([x.to_string() for x in a.to_role()],
                             ["role user_r types foo_t;\n"])

    def test_invalid_identifier(self):
        """Test that only identifiers are accepted as role and type"""
        for bad in (compute_sid1.replace("foo_t", "foo_t;allow{user_r}{system_r}"),
                    compute_sid1.replace("foo_t", "foo_t)(typepermissive\"foo_t\""),
                    compute_sid1.replace("user_r:foo_t", "user_r)(roleallow\"user_r\"\"system_r\":foo_t"),
                    compute_sid1.replace("user_r:foo_t", "user_r;:foo_t"),
                    compute_sid1.replace("user_r:foo_t", ":foo_t"),
                    compute_sid1.replace("user_r:foo_t", "user_r:")):
            for header in (audit_header, user_header):
                a = sepolgen.audit.AuditParser()
                a.parse_string(header + bad)
                self.assertEqual(len(a.compute_sid_msgs), 0)
                self.assertEqual(len(a.invalid_msgs), 1)
                self.assertEqual(len(a.to_role()), 0)

    def test_invalid_format(self):
        """Test that the context is not taken from another place in the line"""
        for bad in ("user_u:user_r:foo_t:s0 for scontext=a:b:c tcontext=a:b:c tclass=process security_compute_sid:",
                    "security_compute_sid: user_u:user_r:foo_t:s0 for scontext=a:b:c tcontext=a:b:c tclass=process",
                    "security_compute_sid: invalid context user_u:user_r:foo_t:s0",
                    "security_compute_sid:"):
            for header in (audit_header, user_header):
                a = sepolgen.audit.AuditParser()
                a.parse_string(header + bad)
                self.assertEqual(len(a.compute_sid_msgs), 0)
                self.assertEqual(len(a.invalid_msgs), 1)
                self.assertEqual(len(a.to_role()), 0)

    def test_generation_cil(self):
        """Test that a forged message adds no statement to a CIL module"""
        a = sepolgen.audit.AuditParser()
        a.parse_string(audit_header + compute_sid1 + "\n" +
                       user_header + "user_u:user_r:user_t)(typepermissive\"user_t\" for scontext=a:b:c tcontext=a:b:c tclass=process security_compute_sid:")

        role_types = list(a.to_role())
        self.assertEqual(len(role_types), 1)
        role_types[0].set_gen_cil(True)
        self.assertEqual(role_types[0].to_string(),
                         "(roletype user_r foo_t)\n")
