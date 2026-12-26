#!/usr/bin/python3
#
# Verify that the audit records emitted by seobject when a record is added
# or modified describe what ends up in the policy store rather than what the
# caller passed in. Everything runs against a private, temporary policy
# store: no root, no auditd and no SELinux enabled system are required.

import os
import shutil
import sys
import tempfile
import types
import unittest
from unittest import mock

import semanage

# seobject imports sepolicy and setools when it is loaded. Install empty
# stand-ins for them where they are missing, as is the case in CI.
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

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import seobject

BASE_CIL = """
(typeattribute cil_gen_require)
(roleattribute cil_gen_require)
(handleunknown allow)
(mls %s)
(sid security)
(sidorder (security))
(sensitivity s0)
(sensitivityorder (s0))
(category c0)
(category c1)
(categoryorder (c0 c1))
(sensitivitycategory s0 (range c0 c1))
(role object_r)
(role a_r)
(role b_r)
(type old_t)
(type new_t)
(roletype object_r old_t)
(roletype object_r new_t)
(user system_u)
(userrole system_u object_r)
(userlevel system_u (s0))
(userrange system_u ((s0) (s0 (range c0 c1))))
(user staff_u)
(userrole staff_u object_r)
(userlevel staff_u (s0))
(userrange staff_u ((s0) (s0 (range c0 c1))))
(sidcontext security (system_u object_r old_t ((s0) (s0))))
(class test_class (test_perm))
(classorder (test_class))
(allow old_t self (test_class (test_perm)))
(context staff_ctx (staff_u object_r old_t ((s0 (c1)) (s0 (c1)))))
(portcon tcp 9000 staff_ctx)
(nodecon (10.0.0.0) (255.0.0.0) staff_ctx)
(netifcon eth0 staff_ctx staff_ctx)
(filecon "/old" any staff_ctx)
"""

STORE = "store"


# libsemanage works out the store paths only once in the lifetime of a
# process, hence every test rebuilds its store at the same location.
def setUpModule():
    global tmpdir
    tmpdir = tempfile.mkdtemp(prefix="semanage-audit-test-")


def tearDownModule():
    shutil.rmtree(tmpdir)


class RecordingLogger(seobject.nulllogger):

    def __init__(self):
        self.changes = []
        self.users = []

    def log(self, msg, **fields):
        self.users.append(fields)

    def log_change(self, msg):
        self.changes.append(msg)


class AuditRecordTests(unittest.TestCase):
    mls = True

    def setUp(self):
        self.root = os.path.join(tmpdir, "root")
        os.makedirs(os.path.join(self.root, "etc", "selinux"))
        with open(os.path.join(self.root, "etc", "selinux", "semanage.conf"), "w") as f:
            f.write("disable-genhomedircon = true\n")
            f.write("[sefcontext_compile]\n")
            f.write("path = /bin/true\n")
            f.write("args = $@\n")
            f.write("[end]\n")
        base = os.path.join(self.root, STORE, "active", "modules", "100", "base")
        os.makedirs(base)
        with open(os.path.join(base, "cil"), "w") as f:
            f.write(BASE_CIL % ("true" if self.mls else "false"))
        with open(os.path.join(base, "lang_ext"), "w") as f:
            f.write("cil")

        semanage.semanage_set_root(self.root)
        self.sh = semanage.semanage_handle_create()
        self.assertIsNotNone(self.sh)
        semanage.semanage_set_create_store(self.sh, 1)
        semanage.semanage_set_reload(self.sh, 0)
        semanage.semanage_set_check_contexts(self.sh, 0)
        semanage.semanage_set_store_root(self.sh, "")
        semanage.semanage_select_store(self.sh, STORE, semanage.SEMANAGE_CON_DIRECT)
        self.assertGreaterEqual(semanage.semanage_connect(self.sh), 0)

        semanage.semanage_set_rebuild(self.sh, 1)
        semanage.semanage_begin_transaction(self.sh)
        semanage.semanage_commit(self.sh)
        semanage.semanage_set_rebuild(self.sh, 0)

        # Do not depend on the host's policy, on mcstransd or on libaudit.
        self.patch("is_mls_enabled", semanage.semanage_mls_enabled(self.sh))
        self.patch("sepolicy", types.SimpleNamespace(get_real_type_name=lambda name: name))
        self.patch("untranslate", lambda trans: {"SystemLow": "s0"}.get(trans, trans))
        self.patch("audit", types.SimpleNamespace(
            audit_encode_nv_string=lambda name, value, vlen: '%s="%s"' % (name, value)))

        self.log = RecordingLogger()

    def tearDown(self):
        semanage.semanage_disconnect(self.sh)
        semanage.semanage_handle_destroy(self.sh)
        semanage.semanage_set_root("/")
        shutil.rmtree(self.root)

    def patch(self, name, value):
        patcher = mock.patch.object(seobject, name, value, create=True)
        patcher.start()
        self.addCleanup(patcher.stop)

    def records(self, cls, **attrs):
        # __init__() looks at the policy configuration of the host, so skip
        # it and set the attributes it would have provided.
        records = object.__new__(cls)
        records.sh = self.sh
        records.noreload = True
        records.mylog = self.log
        records.valid_types = ["old_t", "new_t"]
        vars(records).update(attrs)
        return records

    def mls_only(self, serange):
        return serange if self.mls else None

    def assertAudited(self, stored, user, setype, serange):
        expected = (user, "object_r", setype, self.mls_only(serange))
        self.assertEqual(stored, expected)
        self.assertEqual(self.log.changes.pop().split(" tcontext=")[1],
                         ":".join(filter(None, expected)))

    # For one kind of record: add(key, serange, setype), modify() with the
    # same arguments, and stored(key) returning the context in the store.
    def check_context_records(self, add, modify, stored, old, new):
        modify(old, "", "new_t")
        self.assertAudited(stored(old), "staff_u", "new_t", "s0:c1")
        modify(old, "SystemLow", "")
        self.assertAudited(stored(old), "staff_u", "new_t", "s0")
        add(old, "s0:c0", "old_t")
        self.assertAudited(stored(old), "staff_u", "old_t", "s0:c0")
        add(old, "", "new_t")
        self.assertAudited(stored(old), "staff_u", "new_t", "s0:c0")
        add(new[0], "", "new_t")
        self.assertAudited(stored(new[0]), "system_u", "new_t", "s0")
        add(new[1], "s0:c1", "new_t")
        self.assertAudited(stored(new[1]), "system_u", "new_t", "s0:c1")

    def test_port(self):
        ports = self.records(seobject.portRecords)

        def stored(port):
            (rc, k) = semanage.semanage_port_key_create(self.sh, port, port, semanage.SEMANAGE_PROTO_TCP)
            (rc, p) = semanage.semanage_port_query_local(self.sh, k)
            con = semanage.semanage_port_get_con(p)
            fields = (semanage.semanage_context_get_user(con), semanage.semanage_context_get_role(con),
                      semanage.semanage_context_get_type(con), semanage.semanage_context_get_mls(con))
            semanage.semanage_port_free(p)
            semanage.semanage_port_key_free(k)
            return fields

        self.check_context_records(
            lambda port, serange, setype: ports.add(port, "tcp", serange, setype),
            lambda port, serange, setype: ports.modify(port, "tcp", serange, setype),
            stored, 9000, (9001, 9002))

    def test_node(self):
        nodes = self.records(seobject.nodeRecords, protocol=["ipv4", "ipv6"])
        self.check_context_records(
            lambda addr, serange, setype: nodes.add(addr, "255.0.0.0", "ipv4", serange, setype),
            lambda addr, serange, setype: nodes.modify(addr, "255.0.0.0", "ipv4", serange, setype),
            lambda addr: nodes.get_all(True)[(addr, "255.0.0.0", "ipv4")],
            "10.0.0.0", ("11.0.0.0", "12.0.0.0"))

    def test_interface(self):
        interfaces = self.records(seobject.interfaceRecords)
        self.check_context_records(
            interfaces.add, interfaces.modify,
            lambda interface: interfaces.get_all(True)[interface],
            "eth0", ("eth1", "eth2"))

    def test_fcontext(self):
        fcontexts = self.records(seobject.fcontextRecords, equiv={}, equiv_dist={}, equal_ind=False)

        def stored(target):
            return fcontexts.get_all(True)[(target, "all files")]

        fcontexts.modify("/old", "new_t", "a", "", "")
        self.assertAudited(stored("/old"), "staff_u", "new_t", "s0:c1")
        fcontexts.add("/new", "new_t", "a", "", "")
        self.assertAudited(stored("/new"), "system_u", "new_t", "s0")
        fcontexts.add("/new", "old_t", "a", "s0:c1", "staff_u")
        self.assertAudited(stored("/new"), "staff_u", "old_t", "s0:c1")
        fcontexts.add("/new", "new_t", "a", "", "")
        self.assertAudited(stored("/new"), "staff_u", "new_t", "s0:c1")
        fcontexts.modify("/new", "", "a", "SystemLow", "")
        self.assertAudited(stored("/new"), "staff_u", "new_t", "s0")
        fcontexts.add("/new2", "new_t", "a", "s0:c1", "staff_u")
        self.assertAudited(stored("/new2"), "staff_u", "new_t", "s0:c1")

        fcontexts.modify("/new", "<<none>>", "a", "", "")
        fcontexts.add("/none", "<<none>>", "a", "", "")
        for target in ("/none", "/new"):
            self.assertIsNone(stored(target))
            self.assertTrue(self.log.changes.pop().endswith(" tcontext=<<none>>"))

    def test_user(self):
        users = self.records(seobject.seluserRecords)

        users.add("new_u", ["a_r", "a_r"], "s0", "s0-s0:c0", "user")
        logged = self.log.users.pop()
        self.assertEqual(logged["serole"], "a_r")
        self.assertEqual(logged["serange"], self.mls_only("s0-s0:c0") or "")

        users.modify("new_u", [], "s0", "SystemLow")
        logged = self.log.users.pop()
        self.assertEqual((logged["oldserole"], logged["serole"]), ("a_r", "a_r"))
        self.assertEqual((logged["oldserange"], logged["serange"]),
                         (self.mls_only("s0-s0:c0"), self.mls_only("s0")))

        users.modify("new_u", ["a_r", "b_r"])
        logged = self.log.users.pop()
        self.assertEqual((logged["oldserole"], logged["serole"]), ("a_r", "a_r,b_r"))
        self.assertEqual((logged["oldserange"], logged["serange"]),
                         (self.mls_only("s0"), self.mls_only("s0")))

        # Listing the roles the user already has in a different order must
        # not be recorded as a change of roles.
        users.modify("new_u", ["b_r", "a_r"])
        logged = self.log.users.pop()
        self.assertEqual(logged["serole"], logged["oldserole"])


class NonMlsAuditRecordTests(AuditRecordTests):
    mls = False


if __name__ == "__main__":
    unittest.main()
