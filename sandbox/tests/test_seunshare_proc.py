"""Check which /proc the command of seunshare gets.

seunshare runs the command in a new PID namespace and left it the /proc of
its caller: /proc/PID was not the process that has this number for getpid()
and kill(), and ps, pgrep and pkill worked on the processes of the caller.

seunshare has to be run by root, so everything here runs as uid 0 of a user
namespace. It is also a PID namespace, so that a process which a failing test
lets escape is killed when the test run ends. Each test changes /proc in a
mount namespace of its own.
"""
import json
import os
import pwd
import subprocess
import sys
import unittest

UNSHARE = ["unshare", "--user", "--map-root-user", "--mount",
           "--pid", "--fork", "--kill-child"]
HOME = pwd.getpwuid(0).pw_dir
EMPTY = "/proc/fs/nfsd"

# What the command reports about its /proc.
COMMAND = """
import errno, json, os, subprocess, sys
pid = os.getpid()
report = {"self": os.readlink("/proc/self") == str(pid),
          "pids": sorted(int(name) for name in os.listdir("/proc")
                         if name.isdigit())}
try:
    with open("/proc/%d/cmdline" % pid, "rb") as f:
        report["own"] = f.read().split(b"\\0")[:3] == [
            os.fsencode(arg) for arg in [sys.executable, "-c", sys.argv[1]]]
except OSError:
    report["own"] = False
helper = subprocess.Popen([sys.executable, "-c", "import time; "
                           "print(flush=True); time.sleep(60)", "helper"],
                          stdout=subprocess.PIPE)
# not before its execve() is over
helper.stdout.readline()
try:
    with open("/proc/%d/cmdline" % helper.pid, "rb") as f:
        report["helper"] = f.read().split(b"\\0")[3:4] == [b"helper"]
except OSError:
    report["helper"] = False
helper.kill()
helper.wait()
for key, name in ("version", "/proc/version"), ("sys", "/proc/sys/kernel/ostype"):
    try:
        with open(name) as f:
            report[key] = f.read()
    except OSError:
        report[key] = None
try:
    with open("/proc/self/comm", "w") as f:
        f.write("renamed")
    report["read-only"] = False
except OSError as e:
    report["read-only"] = e.errno == errno.EROFS
try:
    report["sys read-only"] = bool(os.statvfs("/proc/sys").f_flag
                                   & os.ST_RDONLY)
except OSError:
    report["sys read-only"] = None
with open("/proc/self/mountinfo") as f:
    report["options"] = [line.split()[-1] for line in f
                         if line.split()[4] == "/proc"][-1].split(",")
print(json.dumps(report))
"""


def seunshare(setup="true", nested=False, env=None):
    """Return what the command reports when seunshare is run after the setup
    has changed /proc, in one more user namespace if so requested."""
    cmd = ["unshare", "--mount"]
    if nested:
        cmd += ["unshare", "--user", "--map-root-user", "--mount"]
    cmd += ["./seunshare", "-h", HOME, "--", sys.executable, "-c", COMMAND,
            COMMAND]
    p = subprocess.run(["unshare", "--mount", "sh", "-c",
                        setup + ' || exit 77; exec "$@"', "sh"] + cmd,
                       stdout=subprocess.PIPE, timeout=60, env=env)
    if p.returncode == 77:
        raise unittest.SkipTest("cannot run %r" % setup)
    if p.returncode != 0:
        raise AssertionError("seunshare exited with %d" % p.returncode)
    return json.loads(p.stdout)


# The exit status of the probe below when the capabilities cannot be dropped:
# not one that Python ends with for an error of the probe itself.
NO_CAPABILITY_DROP = 77

# What seunshare does first, see drop_caps() there.
CAPABILITY_DROP = """
import ctypes, sys
NO_CAPABILITY_DROP = %d
capng = ctypes.CDLL("libcap-ng.so.0")
CAPS = 16    # CAPNG_SELECT_CAPS
if capng.capng_have_capabilities(CAPS) != 0:    # CAPNG_NONE
    capng.capng_clear(CAPS)
    if capng.capng_lock() == -1 or capng.capng_apply(CAPS) == -1:
        sys.exit(NO_CAPABILITY_DROP)
""" % NO_CAPABILITY_DROP


def require_capability_drop():
    """Skip where a process cannot drop its capabilities the way seunshare
    does, as in the user namespace of some containers: the mounts work
    there, and seunshare still cannot run."""
    status = subprocess.call([sys.executable, "-c", CAPABILITY_DROP])
    if status == NO_CAPABILITY_DROP:
        raise unittest.SkipTest("capabilities cannot be dropped here")
    if status != 0:
        raise RuntimeError("the probe of the capability drop failed")


class SeunshareProcTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        require_capability_drop()
        # seunshare refuses a home directory that its caller does not own
        if os.stat(HOME).st_uid != 0:
            if subprocess.call(["mount", "-t", "tmpfs", "tmpfs", HOME]):
                raise unittest.SkipTest("mount does not work here")
        # What seunshare does: the kernel refuses it where a part of /proc
        # is covered and cannot be uncovered, as in many containers.
        cls.mountable = subprocess.call(
            ["unshare", "--mount", "--pid", "--fork",
             "mount", "-t", "proc", "proc", "/proc"],
            stderr=subprocess.DEVNULL) == 0
        with open("/proc/version") as f:
            cls.version = f.read()

    def assertOwn(self, report):
        """The /proc is the one of the PID namespace of the sandbox."""
        self.assertTrue(report["self"])
        self.assertTrue(report["own"])
        self.assertTrue(report["helper"])
        # the init of seunshare, the command and its helper, and no process
        # from outside: the test alone has more than these
        self.assertEqual(report["pids"][0], 1)
        self.assertLess(len(report["pids"]), 5)

    def assertKept(self, report):
        """The /proc is still the one of the caller."""
        self.assertFalse(report["self"])
        self.assertGreater(len(report["pids"]), 5)

    def own_proc(self, setup="true"):
        if not self.mountable:
            self.skipTest("a procfs cannot be mounted here")
        report = seunshare(setup)
        self.assertOwn(report)
        return report

    def test_own_proc(self):
        "Verify that /proc has the processes of the sandbox under their PIDs"
        report = self.own_proc()
        self.assertEqual(report["version"], self.version)
        self.assertFalse(report["read-only"])
        self.assertFalse(report["sys read-only"])

    def test_read_only(self):
        "Verify that /proc is read-only when the one of the caller is"
        report = self.own_proc("mount -t proc -o ro proc /proc")
        self.assertTrue(report["read-only"])

    def test_remounted_read_only(self):
        "Verify that /proc is read-only when the caller sees its own so"
        report = self.own_proc("mount -t proc proc /proc && "
                               "mount -o remount,bind,ro /proc")
        self.assertTrue(report["read-only"])

    def test_options(self):
        "Verify that /proc has the hidepid and subset options of the caller"
        report = self.own_proc(
            "mount -t proc -o hidepid=invisible,subset=pid proc /proc")
        self.assertIn("hidepid=invisible", report["options"])
        self.assertIn("subset=pid", report["options"])
        self.assertIsNone(report["version"])
        self.assertIsNone(report["sys"])

    def test_empty_directory_covered(self):
        "Verify that a mount on an empty directory of /proc does not matter"
        if not os.path.isdir(EMPTY) or os.listdir(EMPTY):
            self.skipTest("%s is not an empty directory" % EMPTY)
        self.own_proc("mount -t tmpfs tmpfs %s" % EMPTY)

    def test_file_covered(self):
        "Verify that what the caller has covered in /proc stays covered"
        report = seunshare("mount --bind /proc/sys/kernel/ostype "
                           "/proc/version")
        self.assertKept(report)
        self.assertEqual(report["version"], report["sys"])

    def test_directory_read_only(self):
        "Verify that what the caller has made read-only in /proc stays so"
        report = seunshare("mount --bind /proc/sys /proc/sys && "
                           "mount -o remount,bind,ro /proc/sys")
        self.assertKept(report)
        self.assertTrue(report["sys read-only"])

    def test_directory_unreadable(self):
        "Verify that a mount on a directory that cannot be read counts"
        shim = "tests/fail_readdir.so"
        if not os.path.exists(shim):
            self.skipTest("%s is not built" % shim)
        # seunshare gets an error where the first entry of the directory
        # would be: that is not the end of an empty directory
        report = seunshare("mount --bind /proc/sys /proc/sys && "
                           "mount -o remount,bind,ro /proc/sys",
                           env=dict(os.environ, LD_PRELOAD=shim,
                                    FAIL_READDIR="/proc/sys"))
        self.assertKept(report)
        self.assertTrue(report["sys read-only"])

    def test_mounts_unreadable(self):
        "Verify that mounts which cannot be read are not taken for none"
        shim = "tests/fail_getline.so"
        if not os.path.exists(shim):
            self.skipTest("%s is not built" % shim)
        # seunshare reads the mounts once to see how /proc is mounted, and
        # again for what its own /proc uncovers: there getline() fails, and
        # the stream has neither an error nor its end
        report = seunshare("mount --bind /proc/sys/kernel/ostype "
                           "/proc/version",
                           env=dict(os.environ, LD_PRELOAD=shim,
                                    FAIL_GETLINE="2"))
        self.assertKept(report)
        self.assertEqual(report["version"], report["sys"])

    def test_mount_refused(self):
        "Verify that the command runs where the kernel refuses a new /proc"
        # in one more user namespace, this mount cannot be taken away
        report = seunshare("mount --bind /proc/sys/kernel/ostype "
                           "/proc/version", nested=True)
        self.assertKept(report)
        self.assertEqual(report["version"], report["sys"])


if __name__ == "__main__":
    if os.getpid() == 1:
        os.chdir(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
        unittest.main()
    elif subprocess.call(UNSHARE + ["true"]) == 0:
        os.execvp(UNSHARE[0], UNSHARE + [sys.executable] + sys.argv)
    else:
        print("User namespaces are required for this test")
