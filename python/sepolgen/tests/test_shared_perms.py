# SPDX-License-Identifier: GPL-2.0-only
#
# Regression tests: an AccessVectorSet merges later additions into the
# access vectors it stores, so a stored access vector must never share
# its permission set with the caller or with another access vector.

import unittest
import sepolgen.access as access
import sepolgen.interfaces as interfaces
import sepolgen.refparser as refparser
import sepolgen.refpolicy as refpolicy

set_arg_example = """
interface(`read_pattern',`
	allow $1 $2:file read;
')

interface(`write_pattern',`
	allow $1 $2:file write;
')

interface(`client',`
	gen_require(`
		type conf_t, spool_t;
	')
	read_pattern($1, { conf_t spool_t })
	write_pattern($1, spool_t)
')

interface(`client_no_set',`
	gen_require(`
		type conf_t, spool_t;
	')
	read_pattern($1, conf_t)
	read_pattern($1, spool_t)
	write_pattern($1, spool_t)
')
"""

attribute_example = """
interface(`write_bar',`
	gen_require(`
		type bar_t;
	')
	allow $1 bar_t:file write;
')

interface(`attr_only',`
	gen_require(`
		attribute foo_attr;
	')
	typeattribute $1 foo_attr;
')

interface(`attr_write',`
	gen_require(`
		attribute foo_attr;
	')
	typeattribute $1 foo_attr;
	write_bar($1)
')
"""

class TestAccessVectorSetSharedPerms(unittest.TestCase):
    def test_add(self):
        """Permissions passed to add() are not shared between access vectors"""
        perms = refpolicy.IdSet(["read"])
        avs = access.AccessVectorSet()
        avs.add("$1", "conf_t", "file", perms)
        avs.add("$1", "spool_t", "file", perms)
        avs.add("$1", "spool_t", "file", refpolicy.IdSet(["write"]))

        self.assertEqual(sorted(avs.to_list()),
                         [["$1", "conf_t", "file", "read"],
                          ["$1", "spool_t", "file", "read", "write"]])
        self.assertEqual(perms, refpolicy.IdSet(["read"]))

    def test_add_av(self):
        """Permissions of an access vector passed to add_av() are not shared"""
        perms = refpolicy.IdSet(["read"])
        avs = access.AccessVectorSet()
        for tgt_type in ("conf_t", "spool_t"):
            av = access.AccessVector()
            av.src_type = "$1"
            av.tgt_type = tgt_type
            av.obj_class = "file"
            av.perms = perms
            avs.add_av(av)
        avs.add_av(access.AccessVector(["$1", "spool_t", "file", "write"]))

        self.assertEqual(sorted(avs.to_list()),
                         [["$1", "conf_t", "file", "read"],
                          ["$1", "spool_t", "file", "read", "write"]])
        self.assertEqual(perms, refpolicy.IdSet(["read"]))

class TestInterfaceSetSharedPerms(unittest.TestCase):
    def test_expansion_set_arg(self):
        """Access added for one type of a set argument stays with that type"""
        h = refparser.parse(set_arg_example)
        i = interfaces.InterfaceSet()
        i.add_headers(h)

        expected = [["$1", "conf_t", "file", "read"],
                    ["$1", "spool_t", "file", "read", "write"]]
        self.assertEqual(sorted(i.interfaces["client_no_set"].access.to_list()),
                         expected)
        self.assertEqual(sorted(i.interfaces["client"].access.to_list()),
                         expected)

    def test_expansion_attribute(self):
        """Access added to an interface stays out of the attributes it uses"""
        attrs = interfaces.AttributeSet()
        attrs.from_file(["[Attribute foo_attr]\n",
                         "foo_attr,bar_t,file,read\n"])
        h = refparser.parse(attribute_example)
        i = interfaces.InterfaceSet()
        i.add_headers(h, attributes=attrs)

        self.assertEqual(i.interfaces["attr_write"].access.to_list(),
                         [["$1", "bar_t", "file", "read", "write"]])
        self.assertEqual(i.interfaces["attr_only"].access.to_list(),
                         [["$1", "bar_t", "file", "read"]])
        self.assertEqual(attrs.attributes["foo_attr"].access.to_list(),
                         [["foo_attr", "bar_t", "file", "read"]])
