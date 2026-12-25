#!/usr/bin/python3
#
# Run "semanage port|node|ibpkey|ibendport -m" without -t against a private,
# throw-away policy store. These commands may change only the MLS/MCS range
# of a record, in which case no type must be handed down to libsemanage.
# This needs neither root nor an SELinux enabled system, only the semanage
# bindings importable.

import importlib.machinery
import importlib.util
import os
import shutil
import sys
import tempfile
import types
import unittest
from unittest import mock

import semanage

# seobject imports sepolicy (which requires setools) at module level. Provide
# empty placeholders when they are not available, e.g. in CI; the few
# attributes seobject uses here are replaced for each test anyway.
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

# Test the seobject.py and the semanage command next to this directory.
SRCDIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, SRCDIR)

import seobject

# The semanage command has no .py suffix, so name its loader explicitly.
loader = importlib.machinery.SourceFileLoader("semanage_command", os.path.join(SRCDIR, "semanage"))
semanage_command = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
loader.exec_module(semanage_command)

BASE_CIL = b"""
(typeattribute cil_gen_require)
(roleattribute cil_gen_require)
(handleunknown allow)
(mls true)
(sid security)
(sidorder (security))
(sensitivity s0)
(sensitivityorder (s0))
(category c0)
(category c1)
(categoryorder (c0 c1))
(sensitivitycategory s0 (c0 c1))
(user system_u)
(userrole system_u object_r)
(userlevel system_u (s0))
(userrange system_u ((s0) (s0 (c0 c1))))
(role object_r)
(roletype object_r test_t)
(roletype object_r test_port_t)
(roletype object_r test_node_t)
(roletype object_r test_ibpkey_t)
(roletype object_r test_ibendport_t)
(type test_t)
(type test_port_t)
(type test_node_t)
(type test_ibpkey_t)
(type test_ibendport_t)
(sidcontext security (system_u object_r test_t ((s0) (s0))))
(class test_class (test_perm))
(classorder (test_class))
(allow test_t self (test_class (test_perm)))
"""

STORE = "store"

# What the policy queries of seobject are answered with: the types that
# carry each of these attributes.
TYPES = {"port_type": ["test_port_t"],
         "node_type": ["test_node_t"],
         "ibpkey_type": ["test_ibpkey_t"],
         "ibendport_type": ["test_ibendport_t"]}


class FakeTypeQuery:

    def __init__(self, policy, attrs):
        self.attrs = attrs

    def results(self):
        return TYPES[self.attrs[0]]


fake_sepolicy = types.SimpleNamespace(
    ATTRIBUTE="attribute",
    info=lambda setype, name: iter([{"name": name, "types": TYPES[name]}]),
    get_real_type_name=lambda name: name,
    get_store_policy=lambda store: None)

# For each kind of record: the options of -a, the options selecting the
# record for -m, and how "semanage <kind> -E" shows it with a given range.
RECORDS = {
    "port": (["-t", "test_port_t"], ["-p", "tcp", "8080"],
             "-a -t test_port_t -r '%s' -p tcp 8080"),
    "node": (["-t", "test_node_t"], ["-M", "255.255.255.255", "-p", "ipv4", "192.0.2.1"],
             "-a -M 255.255.255.255 -p ipv4 -t test_node_t -r '%s' 192.0.2.1"),
    "ibpkey": (["-t", "test_ibpkey_t"], ["-x", "fe80::", "100"],
               "-a -t test_ibpkey_t -r '%s' -x fe80:: 100"),
    "ibendport": (["-t", "test_ibendport_t"], ["-z", "mlx5_0", "1"],
                  "-a -t test_ibendport_t -r '%s' -z mlx5_0 1"),
}


class ModifyWithoutTypeTests(unittest.TestCase):

    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="semanage-modify-test-")
        os.makedirs(os.path.join(self.root, "etc", "selinux"))
        with open(os.path.join(self.root, "etc", "selinux", "semanage.conf"), "w") as f:
            f.write("disable-genhomedircon = true\n")
            f.write("[sefcontext_compile]\n")
            f.write("path = /bin/true\n")
            f.write("args = $@\n")
            f.write("[end]\n")
        base = os.path.join(self.root, STORE, "active", "modules", "100", "base")
        os.makedirs(base)
        with open(os.path.join(base, "cil"), "wb") as f:
            f.write(BASE_CIL)
        with open(os.path.join(base, "lang_ext"), "w") as f:
            f.write("cil")

        semanage.semanage_set_root(self.root)
        self.sh = semanage.semanage_handle_create()
        self.assertIsNotNone(self.sh)
        semanage.semanage_set_create_store(self.sh, 1)
        semanage.semanage_set_reload(self.sh, 0)
        # Do not spawn setfiles to validate file contexts: the test policy
        # defines none, and the host setfiles may not match the libsepol
        # this test was built against (or may not exist at all).
        semanage.semanage_set_check_contexts(self.sh, 0)
        semanage.semanage_set_store_root(self.sh, "")
        semanage.semanage_select_store(self.sh, STORE, semanage.SEMANAGE_CON_DIRECT)
        self.assertGreaterEqual(semanage.semanage_connect(self.sh), 0)

        # Build the policy of the store once, as the record operations are
        # checked against it.
        self.assertGreaterEqual(semanage.semanage_begin_transaction(self.sh), 0)
        semanage.semanage_set_rebuild(self.sh, 1)
        self.assertGreaterEqual(semanage.semanage_commit(self.sh), 0)

        # Make every record class use this handle instead of connecting to
        # the policy store of the running system, answer their questions
        # about the policy from TYPES, and keep them from logging the changes.
        for target, name, value in ((seobject.semanageRecords, "handle", self.sh),
                                    (seobject, "is_mls_enabled", semanage.semanage_mls_enabled(self.sh)),
                                    (seobject, "sepolicy", fake_sepolicy),
                                    (seobject, "SELinuxPolicy", lambda path: None),
                                    (seobject, "TypeQuery", FakeTypeQuery),
                                    (seobject, "logger", seobject.nulllogger)):
            # seobject defines is_mls_enabled only once it has connected
            patcher = mock.patch.object(target, name, value, create=True)
            patcher.start()
            self.addCleanup(patcher.stop)

        self.parser = semanage_command.createCommandParser()

    def tearDown(self):
        semanage.semanage_disconnect(self.sh)
        semanage.semanage_handle_destroy(self.sh)
        semanage.semanage_set_root("/")
        shutil.rmtree(self.root)

    def semanage(self, *argv):
        args = self.parser.parse_args(argv)
        args.func(args)

    def customized(self, kind):
        return semanage_command.object_dict[kind]().customized()

    def test_modify_without_type(self):
        self.assertEqual(seobject.is_mls_enabled, 1)
        for kind, (settype, key, extract) in RECORDS.items():
            with self.subTest(kind=kind):
                self.semanage(kind, "-a", "-N", *settype, "-r", "s0:c0", *key)
                self.assertEqual(self.customized(kind), [extract % "s0:c0"])

                # With -r alone, only the range changes.
                self.semanage(kind, "-m", "-N", "-r", "s0:c1", *key)
                self.assertEqual(self.customized(kind), [extract % "s0:c1"])

                # With neither -t nor -r, there is nothing to change.
                with self.assertRaises(ValueError):
                    self.semanage(kind, "-m", "-N", *key)
                self.assertEqual(self.customized(kind), [extract % "s0:c1"])


if __name__ == "__main__":
    unittest.main()
