#!/usr/bin/python3
#
# Releases up to 3.11 stored a local port record for port 0 or for a range
# from port 0. Check, on a private policy store that holds such records,
# that semanage can still delete them, and that it takes no new one. This
# needs neither root nor an SELinux enabled system, only the semanage
# bindings.

import os
import shutil
import sys
import tempfile
import types
import unittest

import semanage

# seobject imports sepolicy (which requires setools) at module level, but
# the port operations exercised here never use it. Provide an
# empty placeholder when setools is not available, e.g. in CI.
try:
    import sepolicy  # noqa: F401
except ImportError:
    sys.modules["sepolicy"] = types.ModuleType("sepolicy")

try:
    import setools  # noqa: F401
except ImportError:
    setools = types.ModuleType("setools")
    setools.policyrep = types.ModuleType("setools.policyrep")
    setools.policyrep.SELinuxPolicy = type("SELinuxPolicy", (), {})
    setools.typequery = types.ModuleType("setools.typequery")
    setools.typequery.TypeQuery = type("TypeQuery", (), {})
    sys.modules["setools"] = setools
    sys.modules["setools.policyrep"] = setools.policyrep
    sys.modules["setools.typequery"] = setools.typequery

import seobject

BASE_CIL = b"""
(typeattribute cil_gen_require)
(roleattribute cil_gen_require)
(handleunknown allow)
(mls true)
(sid security)
(sidorder (security))
(sensitivity s0)
(sensitivityorder (s0))
(user system_u)
(userrole system_u object_r)
(userlevel system_u (s0))
(userrange system_u ((s0) (s0)))
(role object_r)
(roletype object_r test_t)
(type test_t)
(sidcontext security (system_u object_r test_t ((s0) (s0))))
(class test_class (test_perm))
(classorder (test_class))
(allow test_t self (test_class (test_perm)))
(portcon tcp 80 (system_u object_r test_t ((s0) (s0))))
"""

STORE = "store"

PORTS_LOCAL = """\
portcon tcp 0 - 999 system_u:object_r:test_t:s0
portcon udp 0 system_u:object_r:test_t:s0
portcon tcp 8080 system_u:object_r:test_t:s0
"""


class PortZeroTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        # libsemanage works out the paths of the store once in a process,
        # so all tests have to use the same root.
        cls.root = tempfile.mkdtemp(prefix="semanage-port-test-")
        semanage.semanage_set_root(cls.root)

    @classmethod
    def tearDownClass(cls):
        semanage.semanage_set_root("/")
        shutil.rmtree(cls.root)

    def setUp(self):
        # a new store for each test
        for name in os.listdir(self.root):
            shutil.rmtree(os.path.join(self.root, name))
        os.makedirs(os.path.join(self.root, "etc", "selinux"))
        with open(os.path.join(self.root, "etc", "selinux", "semanage.conf"), "w") as f:
            f.write("disable-genhomedircon = true\n")
            f.write("[sefcontext_compile]\n")
            f.write("path = /bin/true\n")
            f.write("args = $@\n")
            f.write("[end]\n")
        active = os.path.join(self.root, STORE, "active")
        base = os.path.join(active, "modules", "100", "base")
        os.makedirs(base)
        with open(os.path.join(base, "cil"), "wb") as f:
            f.write(BASE_CIL)
        with open(os.path.join(base, "lang_ext"), "w") as f:
            f.write("cil")
        with open(os.path.join(active, "ports.local"), "w") as f:
            f.write(PORTS_LOCAL)

        self.sh = semanage.semanage_handle_create()
        self.assertIsNotNone(self.sh)
        semanage.semanage_set_create_store(self.sh, 1)
        semanage.semanage_set_reload(self.sh, 0)
        semanage.semanage_set_check_contexts(self.sh, 0)
        semanage.semanage_set_store_root(self.sh, "")
        semanage.semanage_select_store(self.sh, STORE, semanage.SEMANAGE_CON_DIRECT)
        self.assertGreaterEqual(semanage.semanage_connect(self.sh), 0)

        # the store as the first commit of this release leaves it
        self.assertGreaterEqual(semanage.semanage_begin_transaction(self.sh), 0)
        semanage.semanage_set_rebuild(self.sh, 1)
        self.assertGreaterEqual(semanage.semanage_commit(self.sh), 0)

        # Bypass portRecords.__init__(), which consults the policy
        # configuration of the running system.
        self.records = object.__new__(seobject.portRecords)
        self.records.sh = self.sh
        self.records.noreload = True
        self.records.mylog = seobject.nulllogger()

    def tearDown(self):
        semanage.semanage_disconnect(self.sh)
        semanage.semanage_handle_destroy(self.sh)

    def local_ports(self):
        rc, ports = semanage.semanage_port_list_local(self.sh)
        self.assertGreaterEqual(rc, 0)
        return sorted((semanage.semanage_port_get_proto_str(semanage.semanage_port_get_proto(p)),
                       semanage.semanage_port_get_low(p), semanage.semanage_port_get_high(p))
                      for p in ports)

    def test_delete(self):
        self.assertEqual(self.local_ports(), [("tcp", 0, 999), ("tcp", 8080, 8080), ("udp", 0, 0)])
        self.records.delete("0-999", "tcp")
        self.assertEqual(self.local_ports(), [("tcp", 8080, 8080), ("udp", 0, 0)])
        self.records.delete("0", "udp")
        self.assertEqual(self.local_ports(), [("tcp", 8080, 8080)])
        self.records.delete("8080", "tcp")
        self.assertEqual(self.local_ports(), [])

    def test_deleteall(self):
        self.records.deleteall()
        self.assertEqual(self.local_ports(), [])

    def test_delete_other(self):
        # The answers for a port that has no local record are as before.
        with self.assertRaises(ValueError) as cm:
            self.records.delete("80", "tcp")
        self.assertIn("is defined in policy, cannot be deleted", str(cm.exception))
        with self.assertRaises(ValueError) as cm:
            self.records.delete("81", "tcp")
        self.assertIn("is not defined", str(cm.exception))
        with self.assertRaises(ValueError) as cm:
            self.records.delete("0-80", "tcp")
        self.assertIn("is not defined", str(cm.exception))

    def test_no_new_record(self):
        genkey = self.records._portRecords__genkey
        for port in ("0", "0-999", "999-1", "65536", "1-65536"):
            with self.assertRaises(ValueError, msg=port) as cm:
                genkey(port, "tcp")
            self.assertEqual(str(cm.exception), "Invalid Port")
        for port in ("999-1", "65536", "0-65536"):
            with self.assertRaises(ValueError, msg=port):
                self.records.delete(port, "tcp")
        self.assertEqual(len(self.local_ports()), 3)


if __name__ == "__main__":
    unittest.main()
