# SPDX-License-Identifier: GPL-2.0-only

import io
import unittest
import sepolgen.interfaces as interfaces
import sepolgen.refparser as refparser

# In the format written by sepolgen-ifgen-attr-helper
attribute_info = """[Attribute attr]
attr,bar_t,file,read
"""

attribute_interfaces = """
interface(`foo',`
    gen_require(`
        attribute attr;
    ')
    typeattribute $1 attr;
    bar($1)
')

interface(`bar',`
    gen_require(`
        type bar_t;
    ')
    allow $1 bar_t:file write;
')

interface(`baz',`
    gen_require(`
        attribute attr;
    ')
    typeattribute $1 attr;
')
"""

def access_list(avs):
    return sorted(av.to_list() for av in avs)

class TestAttributeSet(unittest.TestCase):
    def test_from_file(self):
        attrs = interfaces.AttributeSet()
        attrs.from_file(io.StringIO(attribute_info))

        self.assertEqual(list(attrs.attributes), ["attr"])
        self.assertEqual(access_list(attrs.attributes["attr"].access),
                         [["attr", "bar_t", "file", "read"]])

    def test_typeattribute(self):
        attrs = interfaces.AttributeSet()
        attrs.from_file(io.StringIO(attribute_info))

        h = refparser.parse(attribute_interfaces)
        i = interfaces.InterfaceSet()
        i.add_headers(h, attributes=attrs)

        # The access of the attribute is part of the interface ...
        self.assertEqual(access_list(i.interfaces["foo"].access),
                         [["$1", "bar_t", "file", "read", "write"]])
        # ... and what the interface adds to it stays in that interface
        self.assertEqual(access_list(i.interfaces["baz"].access),
                         [["$1", "bar_t", "file", "read"]])
        self.assertEqual(access_list(attrs.attributes["attr"].access),
                         [["attr", "bar_t", "file", "read"]])
