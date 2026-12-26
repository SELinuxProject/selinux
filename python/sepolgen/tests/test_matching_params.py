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
import sepolgen.access as access
import sepolgen.interfaces as interfaces
import sepolgen.matching as matching
import sepolgen.policygen as policygen
import sepolgen.refparser as refparser

# $1 is the source of one rule and the target of another. It is
# recorded as a source type, so a generated call passes the source
# type of the requested access for it.
test_param_position = """
interface(`bind_configure',`
   gen_require(`
       type named_t, named_conf_t;
   ')
   allow $1 named_conf_t:file { read write };
   allow named_t $1:process sigchld;
')
"""

class TestParamPosition(unittest.TestCase):
    def setUp(self):
        h = refparser.parse(test_param_position)
        self.ifs = interfaces.InterfaceSet()
        self.ifs.add_headers(h)

    def search(self, av):
        m = matching.AccessMatcher()
        ml = matching.MatchList()
        m.search_ifs(self.ifs, access.AccessVector(av), ml)
        return ml

    def gen(self, av):
        avs = access.AccessVectorSet()
        avs.add_av(access.AccessVector(av))
        g = policygen.InterfaceGenerator(self.ifs)
        raw_av, ifcalls = g.gen(avs, 0)
        return ([x.to_list() for x in raw_av],
                [x.to_string() for x in ifcalls])

    def test_param_as_source(self):
        """ Test that access from the parameter is matched. """
        av = ["crond_t", "named_conf_t", "file", "read"]
        self.assertEqual(len(self.search(av)), 1)
        self.assertEqual(self.gen(av), ([], ["bind_configure(crond_t)"]))

    def test_param_as_target(self):
        """ Test that access to another type is not matched by a source
            parameter in the target position: bind_configure(named_t)
            does not allow it. """
        av = ["named_t", "crond_t", "process", "sigchld"]
        self.assertEqual(len(self.search(av)), 0)
        self.assertEqual(self.gen(av), ([av], []))

    def test_param_as_source_and_target(self):
        """ Test that access that the call does allow is still matched
            when the parameter is in the target position. """
        av = ["named_t", "named_t", "process", "sigchld"]
        self.assertEqual(len(self.search(av)), 1)
        self.assertEqual(self.gen(av), ([], ["bind_configure(named_t)"]))
