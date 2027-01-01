"""Check what signals do to seunshare and to the sandbox.

seunshare has to be run by root, so everything here runs as uid 0 of a user
namespace. It is also a PID namespace, so that a process which a failing test
lets escape is killed when the test run ends.

The mount namespace alone still has the directories of the system, so nothing
is put into /tmp before a tmpfs is mounted on it. Nothing is removed in the
end: it goes away with the namespace.
"""
import glob
import os
import pwd
import signal
import subprocess
import sys
import time
import unittest

UNSHARE = ["unshare", "--user", "--map-root-user", "--mount",
           "--pid", "--fork", "--kill-child"]
HOME = pwd.getpwuid(0).pw_dir
TMPDIR = "/tmp/seunshare-test"
KILLED = 128 + signal.SIGKILL
ENDING = (signal.SIGTERM, signal.SIGQUIT, signal.SIGHUP)

PROLOGUE = """
import os, signal, sys, time

ALL = (signal.SIGINT, signal.SIGTERM, signal.SIGQUIT, signal.SIGHUP)

def dispositions(action):
    for sig in ALL:
        signal.signal(sig, action)

def ready():
    # The test sends its signal as soon as it has read this. A handler
    # that Python runs then may not print: the signal can arrive while
    # print() is still in the buffer of sys.stdout, which cannot be
    # entered a second time. So this line and what a handler writes go
    # to the descriptor.
    os.write(1, b"ready\\n")
    while True:
        time.sleep(60)

def interrupted(sig, frame):
    os.write(1, b"interrupted\\n")
    os._exit(5)
"""
DEFAULT = "dispositions(signal.SIG_DFL)"
IGNORE = "dispositions(signal.SIG_IGN)"
# a descendant in a session of its own, which no signal for the process group
# of the sandbox reaches; the command goes on once it is ready
DAEMON = """
r, w = os.pipe()
if os.fork() == 0:
    os.setsid()
    os.close(r)
    print("ready", flush=True)
    os.close(w)
    while True:
        time.sleep(60)
os.close(w)
os.read(r, 1)
"""
# a process whose parent is gone before it ends: only the init of the PID
# namespace can reap it
ORPHAN = """
r, w = os.pipe()
if os.fork() == 0:
    if os.fork() == 0:
        os.write(w, b"%d" % os.getpid())
    os._exit(0)
os.wait()
os.close(w)
orphan = int(os.read(r, 20))
print("ready", flush=True)
for _ in range(100):
    try:
        os.kill(orphan, 0)
    except ProcessLookupError:
        print("reaped", flush=True)
        break
    time.sleep(0.05)
"""


def mount_tmpfs(where, *options):
    """Mount an empty tmpfs on the directory, or skip what needs it."""
    if subprocess.call(["mount", "-t", "tmpfs"] + list(options) +
                       ["tmpfs", where]) != 0:
        raise unittest.SkipTest("cannot mount a tmpfs on %s" % where)


class Seunshare:
    """A command under seunshare which has said that it is ready."""

    def __init__(self, *code, tmpdir=False, wait=True,
                 stdin=subprocess.DEVNULL, env=None):
        cmd = ["./seunshare", "-h", HOME]
        if tmpdir:
            cmd += ["-t", TMPDIR]
        cmd += ["--", sys.executable, "-c", "\n".join((PROLOGUE,) + code)]
        # unbuffered: what readline() read ahead would be lost to
        # communicate()
        self.p = subprocess.Popen(cmd, stdin=stdin, stdout=subprocess.PIPE,
                                  bufsize=0, env=env)
        for _ in range(code.count(DAEMON) + 1 if wait else 0):
            if self.p.stdout.readline() != b"ready\n":
                # the mounts worked and capabilities can be dropped:
                # nothing that seunshare needs is missing
                raise AssertionError("seunshare did not start the command")

    def send(self, sig):
        self.p.send_signal(sig)

    def running(self, seconds):
        try:
            self.p.wait(timeout=seconds)
        except subprocess.TimeoutExpired:
            return True
        return False

    def result(self):
        """Return the exit status of seunshare and what the sandbox still
        wrote, or "left" for it if something in it has outlived seunshare."""
        try:
            status = self.p.wait(timeout=30)
        except subprocess.TimeoutExpired:
            self.p.kill()
            raise
        try:
            return status, self.p.communicate(timeout=5)[0]
        except subprocess.TimeoutExpired:
            return status, "left"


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


class SeunshareSignalTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        require_capability_drop()
        # seunshare refuses directories that its caller does not own
        if os.stat(HOME).st_uid != 0:
            mount_tmpfs(HOME)
        mount_tmpfs("/tmp", "-o", "mode=1777")
        os.mkdir(TMPDIR)

    def test_interrupt_is_forwarded(self):
        "Verify that the command still gets a SIGINT and ends in its own way"
        box = Seunshare("signal.signal(signal.SIGINT, interrupted)", "ready()")
        box.send(signal.SIGINT)
        self.assertEqual(box.result(), (5, b"interrupted\n"))

    def test_interrupt_ends_plain_command(self):
        "Verify that SIGINT ends a command which does not handle it"
        box = Seunshare(DEFAULT, "ready()")
        box.send(signal.SIGINT)
        self.assertEqual(box.result(), (128 + signal.SIGINT, b""))

    def test_exit_reaches_other_sessions(self):
        "Verify that nothing of the sandbox is left once the command has exited"
        box = Seunshare(DAEMON, 'print("ready", flush=True)', "sys.exit(3)")
        self.assertEqual(box.result(), (3, b""))

    def test_signal_for_own_group(self):
        "Verify that a signal which the command sends to its process group does not end seunshare"
        box = Seunshare("signal.signal(signal.SIGUSR1, signal.SIG_IGN)",
                        'print("ready", flush=True)',
                        "os.kill(0, signal.SIGUSR1)",
                        'print(input())', stdin=subprocess.PIPE)
        self.assertTrue(box.running(1))
        box.p.stdin.write(b"typed later\n")
        box.p.stdin.close()
        # communicate() would flush it
        box.p.stdin = None
        self.assertEqual(box.result(), (0, b"typed later\n"))

    def test_kill_for_own_group(self):
        "Verify that nothing is left when the command kills its process group"
        box = Seunshare(DAEMON, 'print("ready", flush=True)',
                        "os.kill(0, signal.SIGKILL)")
        self.assertEqual(box.result(), (KILLED, b""))

    def test_orphans_are_reaped(self):
        "Verify that the command is not left with the orphans of the sandbox"
        box = Seunshare(ORPHAN, "sys.exit(3)")
        self.assertEqual(box.result(), (3, b"reaped\n"))

    def test_setup_failure_after_start(self):
        "Verify that nothing is left of a sandbox whose setup fails after it has started"
        # relative: the mount on /tmp may have hidden the absolute name
        shim = "tests/fail_caps.so"
        if not os.path.exists(shim):
            self.skipTest("%s is not built" % shim)
        with open(os.path.join(TMPDIR, "kept"), "w") as fd:
            fd.write("kept\n")
        # The command would go on, write to stdout and remove the file.
        box = Seunshare(DAEMON, 'os.unlink("/tmp/kept")', "ready()",
                        tmpdir=True, wait=False,
                        env=dict(os.environ, LD_PRELOAD=shim))
        status, left = box.result()
        self.assertEqual(status, 255)
        self.assertNotEqual(left, "left")
        self.assertEqual(glob.glob("/tmp/.sandbox-*"), [])
        # Nothing was copied back, whether the command got that far or not.
        self.assertTrue(os.path.exists(os.path.join(TMPDIR, "kept")))

    def test_setup_failure_before_start(self):
        "Verify that the runtime tmpdir is removed when no sandbox can be started"
        limit = "/proc/sys/user/max_pid_namespaces"
        try:
            with open(limit) as fd:
                saved = fd.read()
            with open(limit, "w") as fd:
                fd.write("0\n")
        except OSError:
            self.skipTest("cannot limit the PID namespaces")
        try:
            box = Seunshare("ready()", tmpdir=True, wait=False)
            self.assertEqual(box.result(), (255, b""))
        finally:
            with open(limit, "w") as fd:
                fd.write(saved)
    def test_ending_signals(self):
        "Verify that SIGTERM, SIGQUIT and SIGHUP end a command which does not handle them"
        for sig in ENDING:
            with self.subTest(sig=sig):
                box = Seunshare(DEFAULT, "ready()")
                box.send(sig)
                self.assertEqual(box.result(), (KILLED, b""))

    def test_ending_signals_ignored(self):
        "Verify that SIGTERM, SIGQUIT and SIGHUP end a command which ignores them"
        for sig in ENDING:
            with self.subTest(sig=sig):
                box = Seunshare(IGNORE, "ready()")
                box.send(sig)
                self.assertEqual(box.result(), (KILLED, b""))

    def test_ending_signals_reach_other_sessions(self):
        "Verify that nothing of the sandbox is left in a session of its own"
        for sig in ENDING:
            with self.subTest(sig=sig):
                box = Seunshare(IGNORE, DAEMON, "ready()")
                box.send(sig)
                self.assertEqual(box.result(), (KILLED, b""))

    def test_interrupt_does_not_end(self):
        "Verify that seunshare waits for a command which ignores SIGINT"
        box = Seunshare(IGNORE, "ready()")
        box.send(signal.SIGINT)
        self.assertTrue(box.running(1))
        box.send(signal.SIGTERM)
        self.assertEqual(box.result(), (KILLED, b""))

    def test_repeated_signal(self):
        "Verify that seunshare still cleans up when the signal comes twice"
        box = Seunshare(IGNORE, "ready()", tmpdir=True)
        box.send(signal.SIGQUIT)
        box.send(signal.SIGQUIT)
        self.assertEqual(box.result(), (KILLED, b""))
        self.assertEqual(glob.glob("/tmp/.sandbox-*"), [])

    def test_early_signal(self):
        "Verify that a signal during the start of seunshare leaves nothing behind"
        for delay in range(0, 60, 2):
            with self.subTest(delay=delay):
                box = Seunshare(IGNORE, "ready()", tmpdir=True, wait=False)
                time.sleep(delay / 1000)
                box.send(signal.SIGTERM)
                status, output = box.result()
                # seunshare dies of the signal until it has its handlers
                self.assertIn(status, (-signal.SIGTERM, KILLED))
                self.assertIn(output, (b"", b"ready\n"))
                self.assertEqual(glob.glob("/tmp/.sandbox-*"), [])

    def test_cleanup(self):
        "Verify that the -t directory is copied back and the runtime copy removed"
        box = Seunshare("open('/tmp/made', 'w').close()", IGNORE, "ready()",
                        tmpdir=True)
        self.assertNotEqual(glob.glob("/tmp/.sandbox-*"), [])
        box.send(signal.SIGTERM)
        self.assertEqual(box.result(), (KILLED, b""))
        self.assertTrue(os.path.exists(os.path.join(TMPDIR, "made")))
        self.assertEqual(glob.glob("/tmp/.sandbox-*"), [])

if __name__ == "__main__":
    if os.getpid() == 1:
        os.chdir(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
        unittest.main()
    elif subprocess.call(UNSHARE + ["true"]) == 0:
        os.execvp(UNSHARE[0], UNSHARE + [sys.executable] + sys.argv)
    else:
        print("User namespaces are required for this test")
