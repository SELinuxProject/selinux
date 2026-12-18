"""Check that seunshare does not return before a PTRACE_TRACEME command is gone.

seunshare has to be run by root, so everything here runs as uid 0 of a user
namespace. It is also a PID namespace, so that a process which a failing test
lets escape is killed when the test run ends.
"""
import os
import pwd
import signal
import subprocess
import sys
import unittest

UNSHARE = ["unshare", "--user", "--map-root-user", "--mount",
           "--pid", "--fork", "--kill-child"]
HOME = pwd.getpwuid(0).pw_dir
NO_PTRACE = 77

PROLOGUE = """
import ctypes, os, signal, sys, threading

def traceme():
    if ctypes.CDLL(None).ptrace(0, 0, 0, 0) != 0:
        os._exit(%d)

def traceme_in_thread():
    thread = threading.Thread(target=traceme)
    thread.start()
    thread.join()
""" % NO_PTRACE
# SIGURG does nothing to an untraced process, yet it stops a traced one
STOP = "signal.raise_signal(signal.SIGURG)"
ECHO = "print(input())"


def seunshare(*code):
    """Return the exit status and what the command echoed once seunshare was gone."""
    p = subprocess.Popen(["./seunshare", "-h", HOME, "--", sys.executable,
                          "-c", "\n".join((PROLOGUE,) + code)],
                         stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    status = p.wait(timeout=30)
    if status == NO_PTRACE:
        raise unittest.SkipTest("PTRACE_TRACEME is not permitted")
    return status, p.communicate(b"typed later\n", timeout=30)[0]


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


class SeunsharePtraceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        require_capability_drop()
        # seunshare refuses a home directory that its caller does not own
        if os.stat(HOME).st_uid != 0:
            if subprocess.call(["mount", "-t", "tmpfs", "tmpfs", HOME]):
                raise unittest.SkipTest("mount does not work here")

    def assertKilled(self, result):
        self.assertEqual(result, (128 + signal.SIGKILL, b""))

    def test_untraced(self):
        "Verify that a command which is not traced keeps its exit status"
        self.assertEqual(seunshare("sys.exit(3)"), (3, b""))

    def test_exit(self):
        "Verify that a traced command which never stops keeps its exit status"
        self.assertEqual(seunshare("traceme()", "sys.exit(3)"), (3, b""))

    def test_signal_stop(self):
        "Verify that a signal stop does not pass for the exit of the command"
        self.assertKilled(seunshare("traceme()", STOP, ECHO))

    def test_exec_stop(self):
        "Verify that the stop on execve() does not pass for the exit of the command"
        self.assertKilled(seunshare(
            "traceme()",
            "os.execl(sys.executable, sys.executable, '-c', %r)" % ECHO))

    def test_thread_exit(self):
        "Verify that the exit is still seen when a traced thread has ended"
        self.assertEqual(seunshare("traceme_in_thread()", "sys.exit(3)"),
                         (3, b""))

    def test_thread_and_signal_stop(self):
        "Verify that the kill is still seen when a traced thread has ended"
        self.assertKilled(seunshare("traceme_in_thread()", "traceme()",
                                    STOP, ECHO))


if __name__ == "__main__":
    if os.getpid() == 1:
        os.chdir(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
        unittest.main()
    elif subprocess.call(UNSHARE + ["true"]) == 0:
        os.execvp(UNSHARE[0], UNSHARE + [sys.executable] + sys.argv)
    else:
        print("User namespaces are required for this test")
