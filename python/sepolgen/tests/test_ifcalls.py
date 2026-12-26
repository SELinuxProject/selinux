# Expansion of interface calls that are nested more than one level
# deep. The args of a call made from within an interface refer to the
# params of that interface, whatever the order in which the interfaces
# are defined.

import unittest
import sepolgen.interfaces as interfaces
import sepolgen.refparser as refparser

# Each interface only calls interfaces that are below it in this list.
nested_interfaces = ["""
interface(`deep_map', `
   gen_require(`
      type baz_t, const_t;
   ')
   allow $1 baz_t:file getattr;

   fixed_map($1, const_t)
')
""", """
interface(`fixed_map', `
   gen_require(`
      type fixed_t;
   ')
   map(fixed_t, { $1 $2 })
')
""", """
interface(`short_map', `
   map($1)
')
""", """
interface(`map', `
   gen_require(`
       type bar_t;
   ')
   allow $1 bar_t:file read;
   allow $2 bar_t:file write;

   foo($2)
')
""", """
interface(`foo',`
   gen_require(`
       type usr_t;
   ')
   allow $1 usr_t:dir { create add_name };
   allow $1 usr_t:file { read write };
')
"""]

nested_access = {
    "foo": [["$1", "usr_t", "dir", "add_name", "create"],
            ["$1", "usr_t", "file", "read", "write"]],

    "map": [["$1", "bar_t", "file", "read"],
            ["$2", "bar_t", "file", "write"],
            ["$2", "usr_t", "dir", "add_name", "create"],
            ["$2", "usr_t", "file", "read", "write"]],

    # $2 of map is not passed, so nothing is passed on to foo
    "short_map": [["$1", "bar_t", "file", "read"]],

    # The access of foo goes to $1 and $2, not to fixed_t
    "fixed_map": [["fixed_t", "bar_t", "file", "read"],
                  ["$1", "bar_t", "file", "write"],
                  ["$2", "bar_t", "file", "write"],
                  ["$1", "usr_t", "dir", "add_name", "create"],
                  ["$1", "usr_t", "file", "read", "write"],
                  ["$2", "usr_t", "dir", "add_name", "create"],
                  ["$2", "usr_t", "file", "read", "write"]],

    "deep_map": [["$1", "baz_t", "file", "getattr"],
                 ["fixed_t", "bar_t", "file", "read"],
                 ["$1", "bar_t", "file", "write"],
                 ["const_t", "bar_t", "file", "write"],
                 ["$1", "usr_t", "dir", "add_name", "create"],
                 ["$1", "usr_t", "file", "read", "write"],
                 ["const_t", "usr_t", "dir", "add_name", "create"],
                 ["const_t", "usr_t", "file", "read", "write"]],
}

class TestNestedIfcalls(unittest.TestCase):
    def check_expansion(self, text):
        h = refparser.parse(text)
        i = interfaces.InterfaceSet()
        i.add_headers(h)

        self.assertEqual(sorted(i.interfaces), sorted(nested_access))
        for name, comp_avs in nested_access.items():
            self.assertEqual(sorted(i.interfaces[name].access.to_list()),
                             sorted(comp_avs), name)

    def test_callees_first(self):
        # Every called interface is already expanded when it is reached
        self.check_expansion("".join(reversed(nested_interfaces)))

    def test_callers_first(self):
        # Nothing is expanded yet, the whole call tree has to be walked
        self.check_expansion("".join(nested_interfaces))
