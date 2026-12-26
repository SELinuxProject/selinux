import unittest
import selinux.audit2why as audit2why
import sepolgen.policygen as policygen
import sepolgen.access as access

# A constraint denial is explained with a line, newline included, per violated constraint
constraints = [
    "mlsconstrain file { write } ((h1 domby h2 -Fail-) ); Constraint DENIED",
    "mlsconstrain file { read } ((h1 dom h2 -Fail-) ); Constraint DENIED",
    "constrain file { create } ((u1 == u2 -Fail-) ); Constraint DENIED",
]

class TestPolicyGeneratorConstraint(unittest.TestCase):
    def check_commented(self, gen_cil, comment_start):
        for count in range(1, len(constraints) + 1):
            av = access.AccessVector(["test_src_t", "test_tgt_t", "file", "read"])
            av.type = audit2why.CONSTRAINT
            av.data = ["".join(c + "\n" for c in constraints[:count]),
                       ("level (s0:c0)", "level (s0:c1)")]
            avs = access.AccessVectorSet()
            avs.add_av(av)

            g = policygen.PolicyGenerator()
            g.set_gen_cil(gen_cil)
            g.add_access(avs)

            self.assertEqual(len(g.module.children), 1)
            lines = g.module.children[0].comment.split("\n")
            for line in lines:
                if line:
                    self.assertTrue(line.startswith(comment_start), line)
            for c in constraints[:count]:
                self.assertIn(comment_start + "\t" + c, lines)

    def test_constraints_commented(self):
        """ Test that every violated constraint is printed as a comment. """
        self.check_commented(False, "#")

    def test_constraints_commented_cil(self):
        """ Test that every violated constraint is printed as a CIL
            comment. """
        self.check_commented(True, ";")
