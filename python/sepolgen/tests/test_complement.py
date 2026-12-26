# Check that an interface whose allow rules use the complement operator
# ("~ { ... }") is never offered for a denial. An access vector can only
# list permissions, so the access of such an interface, and of the
# interfaces calling it, is not known.

import io
import unittest
import sepolgen.access as access
import sepolgen.interfaces as interfaces
import sepolgen.matching as matching
import sepolgen.refparser as refparser
import sepolgen.refpolicy as refpolicy

complement_interfaces = """
interface(`app_control',`
   allow $1 app_t:process ~{ ptrace dyntransition };
   allow $1 app_t:dir search;
')

interface(`app_admin',`
   app_control($1)
   allow $1 app_t:process ptrace;
')

interface(`app_manage',`
   app_admin($1)
   allow $1 app_t:file read;
')

interface(`app_ptrace',`
   allow $1 app_t:process ptrace;
')
"""

complement_macros = """
define(`signal_perms', `{ signal sigkill }')
define(`not_debug_perms', `~{ ptrace dyntransition }')
define(`control_perms', `not_debug_perms')
"""

complement_macro_interfaces = """
interface(`app_control',`
   allow $1 app_t:process not_debug_perms;
')

interface(`app_control_nested',`
   allow $1 app_t:process control_perms;
')

interface(`app_signal',`
   allow $1 app_t:process signal_perms;
')

interface(`app_ptrace',`
   allow $1 app_t:process ptrace;
')
"""

class TestComplement(unittest.TestCase):
    def matches(self, ifset, obj_class, perm):
        av = access.AccessVector(["foo_t", "app_t", obj_class, perm])
        ml = matching.MatchList()
        matching.AccessMatcher().search_ifs(ifset, av, ml)
        return sorted(m.interface.name for m in ml)

    def check(self, ifset):
        # The only permissions app_control() does not allow are not a match ...
        self.assertEqual(self.matches(ifset, "process", "ptrace"), ["app_ptrace"])
        # ... and what app_control() allows in addition cannot be weighed.
        self.assertEqual(self.matches(ifset, "process", "signal"), [])
        self.assertEqual(self.matches(ifset, "dir", "search"), [])
        self.assertEqual(self.matches(ifset, "file", "read"), [])

    def test_disabled(self):
        i = interfaces.InterfaceSet()
        i.add_headers(refparser.parse(complement_interfaces))

        for name in ("app_control", "app_admin", "app_manage"):
            self.assertFalse(i.interfaces[name].enabled)
        self.assertTrue(i.interfaces["app_ptrace"].enabled)
        self.check(i)

    def test_export(self):
        i = interfaces.InterfaceSet()
        i.add_headers(refparser.parse(complement_interfaces))
        f = io.StringIO()
        i.to_file(f)

        # The interfaces are still listed, with their parameters
        for name in ("app_control", "app_admin", "app_manage", "app_ptrace"):
            self.assertIn("[InterfaceVector %s $1:source ]\n" % name, f.getvalue())
        self.assertEqual([l for l in f.getvalue().splitlines() if l[0] != "["],
                         ["$1,app_t,process,ptrace"])

        f.seek(0)
        i2 = interfaces.InterfaceSet()
        i2.from_file(f)
        self.assertEqual(sorted(i2.interfaces), sorted(i.interfaces))
        self.check(i2)

    def test_macro(self):
        # The complement may come from obj_perm_sets.spt
        spt = refpolicy.SupportMacros()
        refparser.parse(complement_macros, spt)
        self.assertTrue(spt.by_name("not_debug_perms").compliment)
        self.assertTrue(spt.by_name("control_perms").compliment)
        self.assertFalse(spt.by_name("signal_perms").compliment)

        i = interfaces.InterfaceSet()
        i.add_headers(refparser.parse(complement_macro_interfaces, support=spt))

        self.assertFalse(i.interfaces["app_control"].enabled)
        self.assertFalse(i.interfaces["app_control_nested"].enabled)
        self.assertTrue(i.interfaces["app_signal"].enabled)
        self.assertEqual(self.matches(i, "process", "ptrace"), ["app_ptrace"])
        self.assertEqual(self.matches(i, "process", "signal"), ["app_signal"])
