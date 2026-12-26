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
import sepolgen.access as access
import sepolgen.interfaces as interfaces
import sepolgen.matching as matching
import sepolgen.objectmodel as objectmodel
import sepolgen.refparser as refparser

# The permission map that is installed as /var/lib/sepolgen/perm_map,
# not the copy in this directory that the other tests read.
shipped_perm_map = "../src/share/perm_map"

file_classes = ["file", "dir", "lnk_file", "chr_file", "blk_file",
                "sock_file", "fifo_file"]

# Permissions that the kernel added to all of the file classes after
# the permission map was written.
added_file_perms = ["map", "audit_access", "watch", "watch_mount",
                    "watch_sb", "watch_with_perm", "watch_reads"]

map_interfaces = """
interface(`svc_rw_db',`
    gen_require(`
        type svc_db_t;
    ')
    allow $1 svc_db_t:file { getattr ioctl map open read write };
')

interface(`svc_read_db',`
    gen_require(`
        type svc_db_t;
    ')
    allow $1 svc_db_t:dir { getattr open search };
    allow $1 svc_db_t:file { getattr ioctl map open read };
')
"""

class TestShippedPermMap(unittest.TestCase):
    def setUp(self):
        self.perm_maps = objectmodel.PermMappings()
        with open(shipped_perm_map) as fd:
            self.perm_maps.from_file(fd)

    def test_file_perms_defined(self):
        """A permission that is missing from the permission map gets
        the default direction, FLOW_BOTH, and so counts as a write."""
        for obj_class in file_classes:
            for perm in added_file_perms:
                # Raises KeyError if the permission is not defined
                pm = self.perm_maps.get(obj_class, perm)
                self.assertEqual(pm.perm, perm)

    def test_map_direction(self):
        """Reading and writing a mapping are checked as read and
        write: map on its own is not a write."""
        for obj_class in file_classes:
            flow = self.perm_maps.getdefault_direction(obj_class, ["map"])
            self.assertEqual(flow & objectmodel.FLOW_WRITE, 0)

    def test_map_denial_match(self):
        """A map denial must not be matched by an interface that adds
        write access when there is one that does not."""
        h = refparser.parse(map_interfaces)
        i = interfaces.InterfaceSet()
        i.add_headers(h)

        a = access.AccessVector(["user_t", "svc_db_t", "file", "map"])
        m = matching.AccessMatcher(self.perm_maps)
        ml = matching.MatchList()
        m.search_ifs(i, a, ml)

        self.assertEqual(len(ml), 2)
        self.assertEqual(ml.best().interface.name, "svc_read_db")
