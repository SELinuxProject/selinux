"""Check that an interrupted sandbox ends the sandbox and waits for seunshare.

A stand-in takes the place of seunshare. Like seunshare, it does not end on
SIGINT, and on SIGTERM it takes a moment to end the sandbox before it exits.
"""
import importlib.machinery
import importlib.util
import os
import shutil
import signal
import sys
import tempfile
import time
import unittest

import selinux

HERE = os.path.dirname(os.path.abspath(__file__))

STAND_IN = """#!%s
import os, signal, sys, time

log = %r
homedir = sys.argv[sys.argv.index("-h") + 1]

def end(sig, frame):
    time.sleep(1)
    with open(log, "a") as f:
        f.write("ended %%s\\n" %% os.path.isdir(homedir))
    os._exit(137)

signal.signal(signal.SIGINT, lambda sig, frame: None)
for sig in (signal.SIGTERM, signal.SIGQUIT, signal.SIGHUP):
    signal.signal(sig, end)
# sandbox starts seunshare with its signals blocked
signal.pthread_sigmask(signal.SIG_SETMASK, [])
with open(log, "a") as f:
    f.write("started %%s\\n" %% homedir)
while True:
    time.sleep(60)
"""


def load_sandbox():
    path = os.path.join(HERE, "..", "sandbox")
    loader = importlib.machinery.SourceFileLoader("sandbox_script", path)
    spec = importlib.util.spec_from_loader("sandbox_script", loader)
    module = importlib.util.module_from_spec(spec)
    sys.dont_write_bytecode = True
    loader.exec_module(module)
    return module


@unittest.skipUnless(selinux.is_selinux_enabled() == 1, "SELinux is required")
class InterruptTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.log = os.path.join(self.dir, "log")
        self.stand_in = os.path.join(self.dir, "seunshare")
        with open(self.stand_in, "w") as f:
            f.write(STAND_IN % (sys.executable, self.log))
        os.chmod(self.stand_in, 0o755)

    def tearDown(self):
        shutil.rmtree(self.dir)

    def read_log(self):
        try:
            with open(self.log) as f:
                return f.read().splitlines()
        except FileNotFoundError:
            return []

    def interrupt(self, then=None, at_start=False, deaf=False):
        """Run sandbox -M in a process group of its own, send SIGINT to the
        group as a terminal does, and then the signal "then" to sandbox.
        With at_start, the SIGINT comes to sandbox while it starts seunshare
        instead. With deaf, sandbox cannot send a signal to seunshare.
        Return its exit status, what the stand-in logged up to its exit, and
        whether the directories of the sandbox are left."""
        pid = os.fork()
        if pid == 0:
            status = 1
            try:
                os.setpgid(0, 0)
                # Python leaves SIGINT ignored if it is started that way,
                # as the background job of a shell is: the test is about
                # a sandbox that takes the interrupt.
                signal.signal(signal.SIGINT, signal.default_int_handler)
                sandbox = load_sandbox()
                sandbox.SEUNSHARE = self.stand_in
                popen = sandbox.subprocess.Popen

                def interrupted_popen(args, **kwargs):
                    p = popen(args, **kwargs)
                    if args[0] == self.stand_in:
                        while not self.read_log():
                            time.sleep(0.05)
                        os.kill(os.getpid(), signal.SIGINT)
                        # its handler runs before this returns, if at all
                        time.sleep(0.2)
                    return p

                def no_signal(self, sig):
                    raise PermissionError(1, "Operation not permitted")

                if at_start:
                    sandbox.subprocess.Popen = interrupted_popen
                if deaf:
                    popen.send_signal = no_signal
                sys.argv = ["sandbox", "-M", "/bin/true"]
                sandbox.setup_sighandlers()
                try:
                    status = sandbox.Sandbox().main()
                except SystemExit as e:
                    status = e.code
                except KeyboardInterrupt:
                    status = 0
            except BaseException as e:
                sys.stderr.write("%r\n" % e)
            finally:
                os._exit(status)
        group = pid
        try:
            deadline = time.time() + 30
            while not self.read_log():
                if os.waitpid(pid, os.WNOHANG)[0]:
                    pid = 0
                    self.skipTest("sandbox -M does not work here")
                self.assertLess(time.time(), deadline)
                time.sleep(0.05)
            if not at_start:
                os.killpg(pid, signal.SIGINT)
            if then:
                time.sleep(0.5)
                os.kill(pid, then)
            # the stand-in takes a second to end
            deadline = time.time() + 30
            while True:
                ended, status = os.waitpid(pid, os.WNOHANG)
                if ended:
                    break
                self.assertLess(time.time(), deadline,
                                "sandbox did not end")
                time.sleep(0.05)
            pid = 0
        finally:
            if pid:
                os.killpg(pid, signal.SIGKILL)
                os.waitpid(pid, 0)
        log = self.read_log()
        try:
            # a stand-in that sandbox has not waited for
            os.killpg(group, signal.SIGKILL)
        except OSError:
            pass
        os.unlink(self.log)
        homedir = log[0].split(" ", 1)[1]
        left = os.path.exists(homedir)
        if left:
            # the directories of a run may be in one made for the run
            top = os.path.dirname(homedir)
            if os.path.basename(top).startswith(".sandbox_"):
                shutil.rmtree(top)
            else:
                shutil.rmtree(homedir)
        return status, log[1:], left

    def test_interrupt(self):
        "Verify that sandbox has seunshare end the sandbox, waits, and then cleans up"
        self.assertEqual(self.interrupt(), (0, ["ended True"], False))

    def test_second_signal(self):
        "Verify that another signal does not cut the wait short"
        for sig in (signal.SIGTERM, signal.SIGHUP, signal.SIGQUIT):
            with self.subTest(sig=sig):
                self.assertEqual(self.interrupt(sig),
                                 (0, ["ended True"], False))


    def test_interrupt_at_start(self):
        "Verify that an interrupt while seunshare is started still ends the sandbox"
        self.assertEqual(self.interrupt(at_start=True),
                         (0, ["ended True"], False))

    def test_signal_not_sent(self):
        "Verify that sandbox waits for a seunshare which it cannot signal"
        # The SIGTERM, which sandbox passes on to its process group, ends
        # the stand-in. The directories are there until then.
        self.assertEqual(self.interrupt(signal.SIGTERM, deaf=True),
                         (0, ["ended True"], False))


if __name__ == "__main__":
    unittest.main()
