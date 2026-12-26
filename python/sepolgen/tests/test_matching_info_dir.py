# SPDX-License-Identifier: GPL-2.0-only

import unittest
import sepolgen.matching as matching
import sepolgen.refparser as refparser
import sepolgen.interfaces as interfaces
import sepolgen.access as access
import sepolgen.objectmodel as objectmodel

# With the perm_map used by the tests, a request for conf_t:file read
# is closer to conf_edit (110, including the information flow penalty)
# than to conf_read (115), and both are within the default threshold.
test_info_dir = """
interface(`conf_edit',`
   gen_require(`
       type conf_t;
   ')
   allow $1 conf_t:file { read write };
')

interface(`conf_read',`
   gen_require(`
       type conf_t, etc_t, usr_t, var_t, tmp_t;
   ')
   allow $1 conf_t:file { getattr read };
   allow $1 etc_t:file { getattr read };
   allow $1 usr_t:file { getattr read };
   allow $1 var_t:file { getattr read };
   allow $1 tmp_t:file { getattr read };
')
"""

test_info_dir_write_only = """
interface(`log_edit',`
   gen_require(`
       type log_t;
   ')
   allow $1 log_t:file { read write };
')
"""

class TestSearchInfoDirChange(unittest.TestCase):
    def search(self, headers, tgt_type, perm, allow_info_dir_change=False):
        h = refparser.parse(headers)
        i = interfaces.InterfaceSet()
        i.add_headers(h)

        perm_maps = objectmodel.PermMappings()
        fd = open("perm_map")
        perm_maps.from_file(fd)
        fd.close()

        a = access.AccessVector(["foo_t", tgt_type, "file", perm])
        m = matching.AccessMatcher(perm_maps)
        ml = matching.MatchList()
        ml.allow_info_dir_change = allow_info_dir_change
        m.search_ifs(i, a, ml)

        return ml

    def test_read(self):
        # An interface adding a write to a requested read must not be
        # preferred over one that does not, even if it is closer.
        ml = self.search(test_info_dir, "conf_t", "read")

        self.assertEqual([x.interface.name for x in ml.children], ["conf_read"])
        self.assertFalse(ml.children[0].info_dir_change)
        self.assertEqual([x.interface.name for x in ml.bastards], ["conf_edit"])
        self.assertTrue(ml.bastards[0].info_dir_change)

        self.assertTrue(ml.bastards[0].dist < ml.children[0].dist)
        self.assertTrue(ml.children[0].dist <= ml.threshold)
        self.assertEqual(ml.best().interface.name, "conf_read")

    def test_read_allowed(self):
        # The caller can still ask for the closest match regardless
        # of the information flow.
        ml = self.search(test_info_dir, "conf_t", "read", True)

        self.assertEqual([x.interface.name for x in ml.children],
                         ["conf_edit", "conf_read"])
        self.assertEqual(len(ml.bastards), 0)
        self.assertEqual(ml.best().interface.name, "conf_edit")

    def test_read_no_alternative(self):
        # An interface adding a write is still offered when it is
        # the only match.
        ml = self.search(test_info_dir_write_only, "log_t", "read")

        self.assertEqual(len(ml.children), 0)
        self.assertEqual(len(ml), 1)
        self.assertTrue(ml.best().info_dir_change)
        self.assertEqual(ml.best().interface.name, "log_edit")

    def test_write(self):
        # Nothing is flagged when a write was requested.
        ml = self.search(test_info_dir, "conf_t", "write")

        self.assertEqual([x.interface.name for x in ml.children], ["conf_edit"])
        self.assertEqual(len(ml.bastards), 0)
        self.assertFalse(ml.best().info_dir_change)
