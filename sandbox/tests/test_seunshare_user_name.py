"""Check where seunshare -t creates the directory that it mounts on /tmp.

seunshare put the name of its caller into the name of that directory.  The
name comes from the name service and need not be a single path component:
with a "/" in it, the directory was created wherever the name pointed.

seunshare has to be run by root, so everything here runs as uid 0 of a user
namespace, with a mount namespace of its own, where /etc/passwd is replaced
by one that gives uid 0 such a name.
"""
import os
import pwd
import re
import subprocess
import sys
import unittest

UNSHARE = ["unshare", "--user", "--map-root-user", "--mount",
           "--pid", "--fork", "--kill-child"]
HOME = pwd.getpwuid(0).pw_dir
TOP = "/tmp/seunshare-test"
TMPDIR = TOP + "/tmp"
ELSEWHERE = TOP + "/elsewhere"
PASSWD = TOP + "/passwd"
RSYNC = TOP + "/rsync"
# Once the caller has made /tmp/.sandbox-, "/tmp/.sandbox-" followed by this
# name is a path into ELSEWHERE.
NAME = "/../seunshare-test/elsewhere/user"


def replace_rsync():
    """Put a program that does nothing in the place of rsync.

    seunshare calls /usr/bin/rsync, which may not be installed.  Return
    whether the program is in place.
    """
    with open(RSYNC, "w") as f:
        f.write("#!/bin/sh\nexit 0\n")
    os.chmod(RSYNC, 0o755)
    if os.path.exists("/usr/bin/rsync"):
        return subprocess.call(["mount", "--bind", RSYNC,
                                "/usr/bin/rsync"]) == 0
    # A /usr/bin with the same programs and this one.  They have to be
    # outside the directories that the sandbox replaces.
    if not os.path.isdir("/mnt") or \
       subprocess.call(["mount", "--rbind", "/usr/bin", "/mnt"]) or \
       subprocess.call(["mount", "-t", "tmpfs", "-o", "mode=755", "tmpfs",
                        "/usr/bin"]):
        return False
    for name in os.listdir("/mnt"):
        os.symlink("/mnt/" + name, "/usr/bin/" + name)
    with open(RSYNC) as f, open("/usr/bin/rsync", "w") as g:
        g.write(f.read())
    os.chmod("/usr/bin/rsync", 0o755)
    return True


def seunshare():
    """Run a command in the sandbox and look at the directories meanwhile.

    Return the exit status, and the entries of /tmp and of ELSEWHERE while
    the command was running, or None if it did not run.
    """
    p = subprocess.Popen(["./seunshare", "-h", HOME, "-t", TMPDIR, "--",
                          "/bin/sh", "-c", "echo ready; read line"],
                         stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                         stderr=subprocess.PIPE, universal_newlines=True)
    entries = None
    if p.stdout.readline() == "ready\n":
        entries = (sorted(os.listdir("/tmp")), os.listdir(ELSEWHERE))
    p.communicate("\n", timeout=60)
    return p.returncode, entries


class SeunshareUserNameTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # seunshare refuses directories that its caller does not own
        if os.stat(HOME).st_uid != 0:
            subprocess.call(["mount", "-t", "tmpfs", "tmpfs", HOME])
        if subprocess.call(["mount", "-t", "tmpfs", "-o", "mode=1777",
                            "tmpfs", "/tmp"]):
            raise unittest.SkipTest("mount does not work here")
        os.makedirs(TMPDIR)
        os.makedirs(ELSEWHERE)
        if not replace_rsync():
            raise unittest.SkipTest("mount does not work here")
        if seunshare()[0]:
            raise unittest.SkipTest("seunshare does not work here")
        with open("/etc/passwd") as f:
            entries = [line.split(":") for line in f]
        for entry in entries:
            if len(entry) > 2 and entry[2] == "0":
                entry[0] = NAME
        with open(PASSWD, "w") as f:
            f.write("".join(":".join(entry) for entry in entries))
        if subprocess.call(["mount", "--bind", PASSWD, "/etc/passwd"]):
            raise unittest.SkipTest("mount does not work here")
        if pwd.getpwuid(0).pw_name != NAME:
            raise unittest.SkipTest("user names are not read from /etc/passwd")
        # what the caller does to make the name a path
        os.mkdir("/tmp/.sandbox-")

    def test_directory_in_tmp(self):
        "Verify that the directory is in /tmp, whatever the user name is"
        status, entries = seunshare()
        self.assertIsNotNone(entries)
        in_tmp, elsewhere = entries
        self.assertEqual(elsewhere, [])
        created = [name for name in in_tmp
                   if name not in (".sandbox-", os.path.basename(TOP))]
        self.assertEqual(len(created), 1)
        self.assertTrue(re.match(r"\.sandbox-0-\w{6}$", created[0]), created)
        self.assertEqual(status, 0)
        # and it is removed when the sandbox ends
        self.assertEqual(sorted(os.listdir("/tmp")),
                         [".sandbox-", os.path.basename(TOP)])
        self.assertEqual(os.listdir(ELSEWHERE), [])


if __name__ == "__main__":
    if os.getpid() == 1:
        os.chdir(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
        unittest.main()
    elif subprocess.call(UNSHARE + ["true"]) == 0:
        os.execvp(UNSHARE[0], UNSHARE + [sys.executable] + sys.argv)
    else:
        print("User namespaces are required for this test")
