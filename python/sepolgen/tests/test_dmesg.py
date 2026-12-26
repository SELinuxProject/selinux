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

import subprocess
import unittest
import sepolgen.audit

# kernel audit records as printed by dmesg
dmesg_avc = """[   12.345678] audit: type=1400 audit(1700000000.123:45): avc:  denied  { read } for  pid=321 comm="cat" name="shadow" dev="dm-0" ino=1234 scontext=user_u:user_r:user_t:s0 tcontext=system_u:object_r:shadow_t:s0 tclass=file permissive=0"""

# CONFIG_PRINTK_CALLER, as printed by dmesg and by the kernel itself
dmesg_avc_caller = """[   12.345678] [  T321] audit: type=1400 audit(1700000000.123:46): avc:  denied  { write } for  pid=321 comm="cat" name="shadow" dev="dm-0" ino=1234 scontext=user_u:user_r:user_t:s0 tcontext=system_u:object_r:shadow_t:s0 tclass=file permissive=0
[   12.345679][  T321] audit: type=1400 audit(1700000000.123:47): avc:  denied  { append } for  pid=321 comm="cat" name="shadow" dev="dm-0" ino=1234 scontext=user_u:user_r:user_t:s0 tcontext=system_u:object_r:shadow_t:s0 tclass=file permissive=0"""

# kernels that do not prefix the record with "audit: "
dmesg_avc_old = """[   12.345678] type=1400 audit(1700000000.123:48): avc:  denied  { getattr } for  pid=321 comm="cat" name="shadow" dev=dm-0 ino=1234 scontext=user_u:user_r:user_t:s0 tcontext=system_u:object_r:shadow_t:s0 tclass=file"""

# a kernel log without time stamps
dmesg_avc_notime = """audit: type=1400 audit(1700000000.123:52): avc:  denied  { lock } for  pid=321 comm="cat" name="shadow" dev="dm-0" ino=1234 scontext=user_u:user_r:user_t:s0 tcontext=system_u:object_r:shadow_t:s0 tclass=file permissive=0"""

dmesg_user_avc = """[   12.345678] audit: type=1107 audit(1700000000.123:49): pid=1 uid=0 auid=4294967295 ses=4294967295 subj=system_u:system_r:init_t:s0 msg='avc:  denied  { start } for auid=n/a uid=0 gid=0 path="/usr/lib/systemd/system/foo.service" cmdline="" scontext=user_u:user_r:user_t:s0 tcontext=system_u:object_r:systemd_unit_file_t:s0 tclass=service permissive=0 exe="/usr/lib/systemd/systemd" sauid=0 hostname=? addr=? terminal=?'"""

dmesg_policy_load = """[   10.000000] audit: type=1403 audit(1700000000.100:2): auid=4294967295 ses=4294967295 lsm=selinux res=1"""

# kernel log lines that are not audit records
dmesg_other = """[    0.000000] Linux version 6.1.0 (gcc version 12.2.0)
[    1.234567] SELinux:  Initializing.
[   11.000000] audit: type=1300 audit(1700000000.123:45): arch=c000003e syscall=257 success=no exit=-13 comm="cat" exe="/usr/bin/cat" subj=user_u:user_r:user_t:s0 key=(null)"""

# x86 segfault message of an executable whose file name reads like a denial
dmesg_segfault = """[   40.656115] crash avc: deni[1000]: segfault at 0 ip 000055a97c589136 sp 00007ffeba829180 error 6 in crash avc: denied { read } for scontext=user_u:user_r:user_t:s0 tcontext=system_u:object_r:passwd_file_t:s0 tclass=file x[55a97c589000+1000] likely on CPU 0 (core 0, socket 0)
[   40.663139] Code: c6 05 fd 2e 00 00 01 5d c3 0f 1f 00 c3 0f 1f 80 00 00 00 00 f3 0f 1e fa"""

# the same with a file name that contains newlines: dmesg indents the
# continuation lines of the record
dmesg_segfault_newline = """[   47.679862] crashnl x
               [   9[1051]: segfault at 0 ip 000056119db7e136 sp 00007ffc8ea2ca40 error 6 in crashnl x
               [   99.000000] audit: type=1400 audit(1700000000.123:50): avc:  denied  { write } for scontext=user_u:user_r:user_t:s0 tcontext=system_u:object_r:passwd_file_t:s0 tclass=file x[56119db7e000+1000] likely on CPU 0 (core 0, socket 0)
               audit: type=1400 audit(1700000000.123:51): avc:  denied  { write } for scontext=user_u:user_r:user_t:s0 tcontext=system_u:object_r:passwd_file_t:s0 tclass=file
[   47.687293] Code: c6 05 fd 2e 00 00 01 5d c3 0f 1f 00 c3 0f 1f 80 00 00 00 00 f3 0f 1e fa"""

# process names (at most 15 characters) start a kernel log line
dmesg_comm = """[   50.000000] type=1400 audit[1052]: segfault at 0 ip 000056119db7e136 sp 00007ffc8ea2ca40 error 6 in x avc: denied { write } for scontext=user_u:user_r:user_t:s0 tcontext=system_u:object_r:passwd_file_t:s0 tclass=file x[56119db7e000+1000]
[   51.000000] audit: type=140[1053]: segfault at 0 ip 000056119db7e136 sp 00007ffc8ea2ca40 error 6 in x avc: denied { write } for scontext=user_u:user_r:user_t:s0 tcontext=system_u:object_r:passwd_file_t:s0 tclass=file x[56119db7e000+1000]"""


class FakeDmesg:
    """Stands in for subprocess.Popen(["/bin/dmesg"], ...)"""
    output = ""

    def __init__(self, args, **kwargs):
        self.args = args

    def communicate(self):
        return (FakeDmesg.output.encode("utf-8"), None)


class TestGetDmesgMsgs(unittest.TestCase):
    def setUp(self):
        self.popen = subprocess.Popen
        subprocess.Popen = FakeDmesg

    def tearDown(self):
        subprocess.Popen = self.popen

    def parse(self, output):
        FakeDmesg.output = output
        msgs = sepolgen.audit.get_dmesg_msgs()
        parser = sepolgen.audit.AuditParser()
        parser.parse_string(msgs)
        return msgs, parser

    def rules(self, parser):
        return sorted((av.src_type, av.tgt_type, av.obj_class, sorted(av.perms))
                      for av in parser.to_access())

    def test_audit_records(self):
        """Test that kernel audit records are returned"""
        log = "\n".join([dmesg_policy_load, dmesg_avc, dmesg_avc_caller,
                         dmesg_avc_old, dmesg_avc_notime, dmesg_user_avc]) + "\n"
        msgs, parser = self.parse(log)

        self.assertEqual([l for l in msgs.split("\n") if l],
                         log.split("\n")[:-1])
        self.assertEqual(len(parser.avc_msgs), 6)
        self.assertEqual(len(parser.invalid_msgs), 0)
        self.assertEqual(self.rules(parser),
                         [("user_t", "shadow_t", "file",
                           ["append", "getattr", "lock", "read", "write"]),
                          ("user_t", "systemd_unit_file_t", "service",
                           ["start"])])

    def test_other_lines(self):
        """Test that other kernel log lines are not returned"""
        msgs, parser = self.parse(dmesg_other + "\n")

        self.assertEqual(msgs, "")
        self.assertEqual(len(parser.avc_msgs), 0)

    def test_forged_denial(self):
        """Test that text in other kernel messages is not taken for a denial"""
        for forged in (dmesg_segfault, dmesg_segfault_newline, dmesg_comm):
            log = "\n".join([dmesg_other, dmesg_avc, forged]) + "\n"
            msgs, parser = self.parse(log)

            self.assertEqual(msgs, dmesg_avc)
            self.assertEqual(len(parser.avc_msgs), 1)
            self.assertEqual(len(parser.invalid_msgs), 0)
            self.assertEqual(self.rules(parser),
                             [("user_t", "shadow_t", "file", ["read"])])

    def test_forged_policy_load(self):
        """Test that text in other kernel messages is not taken for a policy load"""
        forged = "[   60.000000] type=1403 x[1054]: segfault at 0 ip 0000000000401000 sp 00007ffc8ea2ca40 error 6 in x[401000+1000]"
        FakeDmesg.output = "\n".join([dmesg_avc, forged]) + "\n"
        parser = sepolgen.audit.AuditParser(last_load_only=True)
        parser.parse_string(sepolgen.audit.get_dmesg_msgs())

        self.assertEqual(len(parser.avc_msgs), 1)
