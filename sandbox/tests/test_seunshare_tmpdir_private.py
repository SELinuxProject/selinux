"""Check who reaches the runtime copy of the -t directory of seunshare.

seunshare has to be run by root, so everything here runs as uid 0 of a user
namespace. It is also a PID namespace, so that a process which a failing test
lets escape is killed when the test run ends.

Where the user namespace can have more users than root, a user other than the
caller tries to reach the copy as well, and seunshare is also run set-user-ID
by a caller who is not root.

The mount namespace alone still has the directories of the system, so the
tests only put something into, or change, a directory that they have mounted
a tmpfs on. They do not remove what they put there: it goes away with the
namespace.
"""
import glob
import os
import pwd
import shutil
import signal
import stat
import subprocess
import sys
import unittest

UNSHARE = ["unshare", "--user", "--map-root-user", "--mount",
           "--pid", "--fork", "--kill-child"]
MORE_USERS = UNSHARE + ["--map-auto"]
OTHER = 2
BECOME_OTHER = "import os; os.setgroups([]); os.setgid(%d); os.setuid(%d)" % (
    OTHER, OTHER)
HOME = pwd.getpwuid(0).pw_dir
KILLED = 128 + signal.SIGKILL

# The command opens its /tmp to everybody, if it may, and leaves a file there.
COMMAND = """
import os, time
try:
    os.chmod("/tmp", 0o777)
except PermissionError:
    pass
with open("/tmp/made", "w"):
    pass
os.chmod("/tmp/made", 0o4755)
print("ready", flush=True)
while True:
    time.sleep(60)
"""


def mount_tmpfs(where, *options):
    """Mount an empty tmpfs on the directory, or skip what needs it."""
    if subprocess.call(["mount", "-t", "tmpfs"] + list(options) +
                       ["tmpfs", where]) != 0:
        raise unittest.SkipTest("cannot mount a tmpfs on %s" % where)


def as_user(uid, gid):
    return dict(user=uid, group=gid, extra_groups=[])


def can(uid, code, *args):
    """Tell whether the user can do what the code does."""
    try:
        return subprocess.call([sys.executable, "-c",
                                "import os, sys\n" + code] + list(args),
                               stderr=subprocess.DEVNULL,
                               **as_user(uid, uid)) == 0
    except (OSError, subprocess.SubprocessError):
        # there is no such user in this user namespace
        return False


def caller():
    """Return a user other than root whom seunshare accepts as its caller."""
    with open("/etc/shells") as fd:
        shells = fd.read().split()
    for user in pwd.getpwall():
        if user.pw_uid not in (0, OTHER) and user.pw_shell in shells and \
           os.path.isdir(user.pw_dir) and can(user.pw_uid, ""):
            return user
    return None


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


class SeunsharePrivateTmpdirTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        require_capability_drop()
        # seunshare refuses directories that its caller does not own
        if os.stat(HOME).st_uid != 0:
            mount_tmpfs(HOME)
        cls.more_users = can(OTHER, "")

    def setUp(self):
        # Each test has a /tmp of its own, and so does not find what a
        # seunshare that had to be killed has left behind in another one.
        # It is not nosuid: a copy of seunshare here can be set-user-ID.
        mount_tmpfs("/tmp", "-o", "mode=1777")

    def sandbox(self, seunshare, tmpdir, **user):
        box = subprocess.Popen([seunshare, "-t", tmpdir, "--",
                                sys.executable, "-c", COMMAND],
                               stdout=subprocess.PIPE, **user)
        self.addCleanup(box.wait)
        self.addCleanup(box.kill)
        self.addCleanup(box.stdout.close)
        # The mounts worked and capabilities can be dropped, so nothing
        # that seunshare needs is missing here.
        self.assertEqual(box.stdout.readline(), b"ready\n",
                         "seunshare did not start the command")
        return box

    def check(self, box, tmpdir, uid, opened):
        """Verify that only the caller reaches the copy, whatever its mode,
        and that it is copied back and removed in the end."""
        tops = glob.glob("/tmp/.sandbox-*")
        self.assertEqual(len(tops), 1)
        top = tops[0]
        made = [os.path.join(where, "made")
                for where, _, files in os.walk(top) if "made" in files]
        self.assertEqual(len(made), 1)
        copy = os.path.dirname(made[0])
        self.assertEqual(stat.S_IMODE(os.stat(copy).st_mode) & 0o007,
                         0o007 if opened else 0)

        # What is in /tmp itself is not open, though.
        self.assertEqual(os.stat(top).st_uid, 0)
        self.assertEqual(stat.S_IMODE(os.stat(top).st_mode) & 0o007, 0)
        if self.more_users:
            self.assertFalse(can(OTHER, "os.stat(sys.argv[1])", made[0]))
        if uid != 0:
            self.assertTrue(can(uid, "os.stat(sys.argv[1])", made[0]))
            # The caller cannot put something else in the place of the copy.
            self.assertFalse(can(uid, "os.rename(sys.argv[1], sys.argv[2])",
                                 copy, copy + ".moved"))

        box.send_signal(signal.SIGTERM)
        self.assertEqual(box.wait(timeout=30), KILLED)
        self.assertTrue(os.path.exists(os.path.join(tmpdir, "made")))
        self.assertEqual(glob.glob("/tmp/.sandbox-*"), [])

    def test_root(self):
        "Verify that the /tmp of root's sandbox stays closed when the command opens it"
        tmpdir = "/tmp/seunshare-test-root"
        os.mkdir(tmpdir)
        # root owns the copy: nothing keeps the command from the chmod
        self.check(self.sandbox("./seunshare", tmpdir), tmpdir, 0, True)

    def test_user(self):
        "Verify that a caller other than root still gets its /tmp, and nobody else"
        user = caller() if self.more_users else None
        if user is None:
            self.skipTest("no user other than root can be the caller")
        # the home of the caller becomes its own below
        mount_tmpfs(user.pw_dir)
        tmpdir = "/tmp/seunshare-test-user"
        os.mkdir(tmpdir)
        for owned in user.pw_dir, tmpdir:
            os.chown(owned, user.pw_uid, user.pw_gid)
        seunshare = "/tmp/seunshare"
        shutil.copy("./seunshare", seunshare)
        os.chmod(seunshare, 0o4755)
        box = self.sandbox(seunshare, tmpdir, cwd="/",
                           **as_user(user.pw_uid, user.pw_gid))
        self.check(box, tmpdir, user.pw_uid, False)


if __name__ == "__main__":
    if os.getpid() == 1:
        os.chdir(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
        unittest.main()
    elif subprocess.call(MORE_USERS + [sys.executable, "-c", BECOME_OTHER],
                         stderr=subprocess.DEVNULL) == 0:
        os.execvp(MORE_USERS[0], MORE_USERS + [sys.executable] + sys.argv)
    elif subprocess.call(UNSHARE + ["true"]) == 0:
        os.execvp(UNSHARE[0], UNSHARE + [sys.executable] + sys.argv)
    else:
        print("User namespaces are required for this test")
