# Regression tests for the access list and the verdict of AVC messages:
# only the ones that open the message count. A userspace object manager
# adds text of its own behind them, and systemd for one logs the command
# line of the D-Bus caller there.

import unittest
import sepolgen.audit

# USER_AVC message from systemd, ordinary caller
user_avc1 = """type=USER_AVC msg=audit(1700000000.100:412): pid=1 uid=0 auid=4294967295 ses=4294967295 subj=system_u:system_r:init_t:s0 msg='avc:  denied  { status } for auid=1000 uid=1000 gid=1000 path="/usr/lib/systemd/system/sshd.service" cmdline="systemctl status sshd" function="mac_selinux_filter" scontext=user_u:user_r:user_t:s0 tcontext=system_u:object_r:sshd_unit_file_t:s0 tclass=service permissive=0 exe="/usr/lib/systemd/systemd" sauid=0 hostname=? addr=? terminal=?'"""

# the same denial, the caller's command line contains an access list
user_avc_braces = """type=USER_AVC msg=audit(1700000000.100:413): pid=1 uid=0 auid=4294967295 ses=4294967295 subj=system_u:system_r:init_t:s0 msg='avc:  denied  { status } for auid=1000 uid=1000 gid=1000 path="/usr/lib/systemd/system/sshd.service" cmdline="myclient { start stop reload enable disable } end" function="mac_selinux_filter" scontext=user_u:user_r:user_t:s0 tcontext=system_u:object_r:sshd_unit_file_t:s0 tclass=service permissive=0 exe="/usr/lib/systemd/systemd" sauid=0 hostname=? addr=? terminal=?'"""

# the same denial, the caller's command line contains an open brace only
user_avc_open_brace = """type=USER_AVC msg=audit(1700000000.100:414): pid=1 uid=0 auid=4294967295 ses=4294967295 subj=system_u:system_r:init_t:s0 msg='avc:  denied  { status } for auid=1000 uid=1000 gid=1000 path="/usr/lib/systemd/system/sshd.service" cmdline="myclient { start" function="mac_selinux_filter" scontext=user_u:user_r:user_t:s0 tcontext=system_u:object_r:sshd_unit_file_t:s0 tclass=service permissive=0 exe="/usr/lib/systemd/systemd" sauid=0 hostname=? addr=? terminal=?'"""

# the same denial, the caller's command line contains the word granted
user_avc_granted = """type=USER_AVC msg=audit(1700000000.100:415): pid=1 uid=0 auid=4294967295 ses=4294967295 subj=system_u:system_r:init_t:s0 msg='avc:  denied  { status } for auid=1000 uid=1000 gid=1000 path="/usr/lib/systemd/system/sshd.service" cmdline="myclient granted end" function="mac_selinux_filter" scontext=user_u:user_r:user_t:s0 tcontext=system_u:object_r:sshd_unit_file_t:s0 tclass=service permissive=0 exe="/usr/lib/systemd/systemd" sauid=0 hostname=? addr=? terminal=?'"""

# granted access, the caller's command line contains an access list
user_avc_granted_braces = """type=USER_AVC msg=audit(1700000000.100:416): pid=1 uid=0 auid=4294967295 ses=4294967295 subj=system_u:system_r:init_t:s0 msg='avc:  granted  { status } for auid=1000 uid=1000 gid=1000 path="/usr/lib/systemd/system/sshd.service" cmdline="myclient { start stop } end" function="mac_selinux_filter" scontext=user_u:user_r:user_t:s0 tcontext=system_u:object_r:sshd_unit_file_t:s0 tclass=service permissive=0 exe="/usr/lib/systemd/systemd" sauid=0 hostname=? addr=? terminal=?'"""

# kernel message with more than one permission
kernel_avc_multi = """type=AVC msg=audit(1158584779.745:708): avc:  denied  { read write } for  pid=8132 comm="sh" name="foo" dev=dm-0 ino=13716388 scontext=user_u:system_r:vpnc_t:s0 tcontext=user_u:object_r:user_home_t:s0 tclass=file"""


class TestAVCMessageAccessList(unittest.TestCase):
    def parse(self, message):
        avc = sepolgen.audit.AVCMessage(message)
        avc.from_split_string(message.split())
        return avc

    def test_user_avc(self):
        avc = self.parse(user_avc1)
        self.assertEqual(avc.scontext.type, "user_t")
        self.assertEqual(avc.tcontext.type, "sshd_unit_file_t")
        self.assertEqual(avc.tclass, "service")
        self.assertEqual(avc.accesses, ["status"])
        self.assertEqual(avc.denial, True)

    def test_multiple_accesses(self):
        avc = self.parse(kernel_avc_multi)
        self.assertEqual(avc.accesses, ["read", "write"])
        self.assertEqual(avc.denial, True)

    def test_second_access_list_ignored(self):
        avc = self.parse(user_avc_braces)
        self.assertEqual(avc.scontext.type, "user_t")
        self.assertEqual(avc.tcontext.type, "sshd_unit_file_t")
        self.assertEqual(avc.tclass, "service")
        self.assertEqual(avc.accesses, ["status"])
        self.assertEqual(avc.denial, True)

    def test_open_brace_after_access_list(self):
        avc = self.parse(user_avc_open_brace)
        self.assertEqual(avc.accesses, ["status"])
        self.assertEqual(avc.denial, True)

    def test_granted_after_access_list_ignored(self):
        avc = self.parse(user_avc_granted)
        self.assertEqual(avc.accesses, ["status"])
        self.assertEqual(avc.denial, True)

    def test_granted_with_second_access_list(self):
        avc = self.parse(user_avc_granted_braces)
        self.assertEqual(avc.accesses, ["status"])
        self.assertEqual(avc.denial, False)


class TestAuditParserAccessList(unittest.TestCase):
    def access_vectors(self, log):
        parser = sepolgen.audit.AuditParser()
        parser.parse_string(log)
        self.assertEqual(len(parser.invalid_msgs), 0)
        return parser.to_access()

    def test_second_access_list_ignored(self):
        avs = self.access_vectors(user_avc_braces)
        self.assertEqual(len(avs), 1)
        av = list(avs)[0]
        self.assertEqual(av.src_type, "user_t")
        self.assertEqual(av.tgt_type, "sshd_unit_file_t")
        self.assertEqual(av.obj_class, "service")
        self.assertEqual(av.perms.to_space_str(), "status")

    def test_same_access_as_ordinary_caller(self):
        avs = self.access_vectors("\n".join([user_avc1, user_avc_braces, user_avc_open_brace]))
        self.assertEqual(len(avs), 1)
        self.assertEqual(list(avs)[0].perms.to_space_str(), "status")

    def test_granted_after_access_list_ignored(self):
        avs = self.access_vectors(user_avc_granted)
        self.assertEqual(len(avs), 1)
        self.assertEqual(list(avs)[0].perms.to_space_str(), "status")
