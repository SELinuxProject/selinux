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
import sepolgen.access as access
import sepolgen.interfaces as interfaces
import sepolgen.refparser as refparser
import sepolgen.refpolicy as refpolicy

ifdef_interface = """
interface(`foo',`
	gen_require(`
		type usr_t;
	')

	allow $1 usr_t:file read;

	ifdef(`init_systemd',`
		gen_require(`
			type shadow_t;
		')

		allow $1 shadow_t:file read;
	')
')
"""

conditional_interfaces = """
interface(`foo',`
	allow $1 usr_t:file read;

	ifdef(`distro_redhat',`
		allow $1 shadow_t:file read;
		bar($1)
	',`
		allow $1 etc_t:file read;
	')

	ifndef(`distro_debian',`
		allow $1 var_t:file read;
	')

	optional_policy(`
		allow $1 tmp_t:file read;
	')

	tunable_policy(`allow_foo',`
		allow $1 home_t:file read;
	')
')

ifndef(`bar',`
	interface(`bar',`
		allow $1 bin_t:file execute;
	')
')
"""

def interface_access(text):
    h = refparser.parse(text)
    i = interfaces.InterfaceSet()
    i.add_headers(h)
    return dict((name, sorted(ifv.access.to_list())) for name, ifv in i.interfaces.items())

class TestConditional(unittest.TestCase):
    def test_ifdef_parsing(self):
        # The statements of an ifdef in an interface belong to the
        # ifdef, and with it to the interface, not to the module.
        h = refparser.parse(ifdef_interface)
        self.assertEqual(len(h.children), 1)
        foo = h.children[0]
        self.assertTrue(isinstance(foo, refpolicy.Interface))

        ifdefs = [x for x in foo.children if isinstance(x, refpolicy.IfDef)]
        self.assertEqual(len(ifdefs), 1)
        self.assertEqual(len(ifdefs[0].children), 1)
        branch, rule = ifdefs[0].children[0]
        self.assertEqual(branch, True)
        self.assertTrue(isinstance(rule, refpolicy.AVRule))
        self.assertEqual(rule.parent, ifdefs[0])

        targets = sorted(access.avrule_to_access_vectors(x)[0].tgt_type for x in foo.avrules())
        self.assertEqual(targets, ["shadow_t", "usr_t"])

    def test_ifdef_access(self):
        # Access that an interface allows within an ifdef is access
        # of the interface.
        self.assertEqual(interface_access(ifdef_interface),
                         {"foo": [["$1", "shadow_t", "file", "read"],
                                  ["$1", "usr_t", "file", "read"]]})

    def test_conditional_access(self):
        # Both branches of ifdef, ifndef, optional_policy and
        # tunable_policy are recorded, interface calls in them are
        # expanded and interfaces can be defined within an ifdef.
        self.assertEqual(interface_access(conditional_interfaces),
                         {"foo": [["$1", "bin_t", "file", "execute"],
                                  ["$1", "etc_t", "file", "read"],
                                  ["$1", "home_t", "file", "read"],
                                  ["$1", "shadow_t", "file", "read"],
                                  ["$1", "tmp_t", "file", "read"],
                                  ["$1", "usr_t", "file", "read"],
                                  ["$1", "var_t", "file", "read"]],
                          "bar": [["$1", "bin_t", "file", "execute"]]})
