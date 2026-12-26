# This program is free software; you can redistribute it and/or
# modify it under the terms of the GNU General Public License as
# published by the Free Software Foundation; version 2 only
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#

import unittest
import sepolgen.audit as audit
import sepolgen.policygen as policygen

class TestComputeSid(unittest.TestCase):
    header = "audit(1734000000.123:42):"
    prefixes = ["type=SELINUX_ERR msg=",
                "node=example type=SELINUX_ERR msg=",
                "[   12.345678] audit: type=1401 ",
                "Dec 12 10:40:00 example kernel: audit: type=1401 "]
    context = "user_u:user_r:ping_t:s0-s0:c0.c1023"
    operands = ("scontext=user_u:user_r:user_t:s0 "
                "tcontext=system_u:object_r:ping_exec_t:s0 tclass=process")
    rule = "role user_r types ping_t;\n"

    def old(self):
        return "security_compute_sid:  invalid context %s for %s" % (self.context, self.operands)

    def op(self, value):
        return "op=security_compute_sid invalid_context=%s %s" % (value, self.operands)

    def parse(self, record, prefix=prefixes[0]):
        a = audit.AuditParser()
        a.parse_string("%s%s %s" % (prefix, self.header, record))
        return a

    def assertRule(self, a):
        self.assertEqual(len(a.invalid_msgs), 0)
        self.assertEqual([r.to_string() for r in a.to_role()], [self.rule])

    def assertInvalid(self, a):
        self.assertEqual(len(a.invalid_msgs), 1)
        self.assertEqual(len(a.to_role()), 0)

    def test_old_format(self):
        self.assertRule(self.parse(self.old()))
        self.assertInvalid(self.parse(self.old().rsplit(" ", 1)[0]))

    def test_op_format(self):
        for prefix in self.prefixes:
            for value in (self.context, '"%s"' % self.context,
                          self.context.encode().hex().upper()):
                with self.subTest(prefix=prefix, value=value):
                    a = self.parse(self.op(value), prefix)
                    self.assertRule(a)
                    msg = a.compute_sid_msgs[0]
                    self.assertEqual(msg.header, self.header)
                    self.assertEqual(msg.invalid_context.to_string(), self.context)
                    self.assertEqual(msg.scontext.type, "user_t")
                    self.assertEqual(msg.tcontext.type, "ping_exec_t")
                    self.assertEqual(msg.tclass, "process")

    def test_op_format_hex_user(self):
        """ Test contexts the kernel logs in hex because of the user name. """
        for user in (b"m\xc3\xbcller", b"m\xfcller\xe4", b'quo"te'):
            with self.subTest(user=user):
                value = (user + b":user_r:ping_t").hex().upper()
                self.assertRule(self.parse(self.op(value)))

    def test_op_format_invalid(self):
        for value in ("", "ABC", "user_r", '"u:r"', '"u:r:t;allow"',
                      b"u:r".hex(), b"u:r:t;\nallow".hex(), b"u:r\xe4:t".hex()):
            with self.subTest(value=value):
                self.assertInvalid(self.parse(self.op(value)))

    def test_op_format_missing_field(self):
        recs = self.op(self.context).split()
        for i in range(1, len(recs)):
            with self.subTest(missing=recs[i]):
                self.assertInvalid(self.parse(" ".join(recs[:i] + recs[i + 1:])))

    def test_other_op(self):
        a = self.parse('op=setxattr invalid_context="%s"' % self.context)
        self.assertFalse(a.check_input_file)

    def test_dontaudit(self):
        """ Test that generating dontaudit rules does not authorize a
            role for a type. """
        for record in (self.old(), self.op(self.context)):
            for dontaudit, rules in ((False, [self.rule]), (True, [])):
                with self.subTest(record=record, dontaudit=dontaudit):
                    g = policygen.PolicyGenerator()
                    g.set_gen_dontaudit(dontaudit)
                    g.add_role_types(self.parse(record).to_role())
                    self.assertEqual([r.to_string() for r in g.get_module().role_types()], rules)
