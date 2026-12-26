# see file 'COPYING' for use and warranty information
#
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
import sepolgen.policygen as policygen
import sepolgen.access as access
import sepolgen.interfaces as interfaces
import sepolgen.refparser as refparser
import sepolgen.refpolicy as refpolicy

test_interface = """
interface(`test_rw_files',`
	gen_require(`
		type test_tgt_t;
	')

	allow $1 test_tgt_t:file { ioctl read write };
')
"""

class TestPolicyGeneratorXperms(unittest.TestCase):
    """ Test generating of extended permission AV rules together
        with reference policy interface calls. """
    def setUp(self):
        ifs = interfaces.InterfaceSet()
        ifs.add_headers(refparser.parse(test_interface))

        self.g = policygen.PolicyGenerator()
        self.g.set_gen_refpol(ifs)

        # matches test_rw_files
        av1 = access.AccessVector(["test_src_t", "test_tgt_t", "file", "ioctl", "read"])
        av1.xperms['ioctl'] = refpolicy.XpermSet()
        av1.xperms['ioctl'].add(42)

        # matches no interface
        av2 = access.AccessVector(["test_src_t", "test_other_t", "file", "ioctl"])
        av2.xperms['ioctl'] = refpolicy.XpermSet()
        av2.xperms['ioctl'].add(1234)

        self.avs = access.AccessVectorSet()
        self.avs.add_av(av1)
        self.avs.add_av(av2)

    def test_ext_av_rules_ifcall(self):
        """ Test that extended permission AV rules are generated for
            access that is allowed with an interface call. """
        self.g.set_gen_xperms(True)
        self.g.add_access(self.avs)
        m = self.g.get_module()

        self.assertEqual([x.to_string() for x in m.interface_calls()],
                         ["test_rw_files(test_src_t)"])
        self.assertEqual([x.to_string() for x in m.avrules()],
                         ["allow test_src_t test_other_t:file ioctl;"])
        self.assertEqual(sorted(x.to_string() for x in m.avextrules()),
                         ["allowxperm test_src_t test_other_t:file ioctl 0x4d2;",
                          "allowxperm test_src_t test_tgt_t:file ioctl 0x2a;"])

        # the rules need their types and the class to be required
        r = list(m.requires())[0]
        self.assertEqual(r.types, {"test_src_t", "test_tgt_t", "test_other_t"})
        self.assertEqual(r.obj_classes, {"file": {"ioctl"}})

    def test_no_ext_av_rules_ifcall(self):
        """ Test that extended permission AV rules are not generated
            next to an interface call by default. """
        self.g.add_access(self.avs)
        m = self.g.get_module()

        self.assertEqual([x.to_string() for x in m.interface_calls()],
                         ["test_rw_files(test_src_t)"])
        self.assertEqual([x.to_string() for x in m.avrules()],
                         ["allow test_src_t test_other_t:file ioctl;"])
        self.assertEqual(list(m.avextrules()), [])

        r = list(m.requires())[0]
        self.assertEqual(r.types, {"test_src_t", "test_other_t"})
