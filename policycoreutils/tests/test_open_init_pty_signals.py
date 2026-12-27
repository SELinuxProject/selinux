"""A signal that ends open_init_pty must not leave the terminal unusable"""
import fcntl
import os
import pty
import resource
import signal
import subprocess
import termios
import time
import traceback
import unittest

OPEN_INIT_PTY = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                             "..", "run_init", "open_init_pty")
FATAL = (signal.SIGHUP, signal.SIGINT, signal.SIGQUIT, signal.SIGPIPE,
         signal.SIGTERM, signal.SIGUSR1, signal.SIGALRM, signal.SIGXFSZ,
         signal.SIGRTMAX)
LFLAG = 3
TIMEOUT = 20


def nonblocking(fd):
    return bool(fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_NONBLOCK)


def defined(attr):
    "Only the part of the attributes that the kernel fills in"
    return attr[:6] + [attr[6][:19]]


def raw(fd):
    return not termios.tcgetattr(fd)[LFLAG] & termios.ISIG


class OpenInitPtySignals(unittest.TestCase):

    def setUp(self):
        self.master, self.tty = pty.openpty()
        self.addCleanup(os.close, self.master)
        self.addCleanup(os.close, self.tty)
        self.initial = termios.tcgetattr(self.tty)

    def start(self, stdin, stdout, ignore=None, job=None):
        def preexec():
            resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
            if job:
                os.setpgid(0, 0)
            if job == "fg":
                os.tcsetpgrp(self.tty, os.getpgrp())
            for sig in FATAL + (signal.SIGTTOU,):
                signal.signal(sig, signal.SIG_IGN if sig == ignore else signal.SIG_DFL)

        proc = subprocess.Popen([OPEN_INIT_PTY, "sleep", str(3 * TIMEOUT)],
                                stdin=stdin, stdout=stdout, preexec_fn=preexec)
        self.addCleanup(proc.wait)
        self.addCleanup(proc.kill)
        return proc

    def start_relaying(self, **kwargs):
        proc = self.start(self.tty, self.tty, **kwargs)
        self.wait_until(lambda: raw(self.tty) and nonblocking(self.tty))
        return proc

    def wait_until(self, cond):
        deadline = time.monotonic() + TIMEOUT
        while not cond():
            self.assertLess(time.monotonic(), deadline)
            time.sleep(0.01)

    def assertKilled(self, proc, sig, attr, nonblock=False):
        self.assertEqual(proc.wait(TIMEOUT), -sig)
        self.assertEqual(defined(termios.tcgetattr(self.tty)), defined(attr))
        self.assertEqual(nonblocking(self.tty), nonblock)

    def as_shell(self, func):
        "Call func in a session leader whose controlling terminal is self.tty"
        pid = os.fork()
        if pid == 0:
            status = 1
            try:
                os.setsid()
                fcntl.ioctl(self.tty, termios.TIOCSCTTY, 0)
                signal.signal(signal.SIGTTOU, signal.SIG_IGN)
                func()
                status = 0
            except BaseException:
                traceback.print_exc()
            finally:
                self.doCleanups()
                os._exit(status)
        self.assertEqual(os.waitpid(pid, 0)[1], 0)

    def test_fatal_signals(self):
        "The terminal is put back and the parent still sees death by signal"
        for sig in FATAL:
            with self.subTest(signal=sig):
                termios.tcsetattr(self.tty, termios.TCSANOW, self.initial)
                os.set_blocking(self.tty, True)
                proc = self.start_relaying()
                proc.send_signal(sig)
                self.assertKilled(proc, sig, self.initial)

    def test_signal_burst(self):
        "The same signal sent again and again does not cut the clean up short"
        for _ in range(20):
            proc = self.start_relaying()
            while proc.poll() is None:
                for _ in range(100):
                    os.kill(proc.pid, signal.SIGTERM)
            self.assertKilled(proc, signal.SIGTERM, self.initial)

    def test_pipes(self):
        "stdin and stdout that are not terminals are blocking again"
        in_r, in_w = os.pipe()
        out_r, out_w = os.pipe()
        for fd in (in_r, in_w, out_r, out_w):
            self.addCleanup(os.close, fd)
        proc = self.start(in_r, out_w)
        self.wait_until(lambda: nonblocking(in_r) and nonblocking(out_w))
        proc.terminate()
        self.assertEqual(proc.wait(TIMEOUT), -signal.SIGTERM)
        self.assertFalse(nonblocking(in_r))
        self.assertFalse(nonblocking(out_w))

    def test_harmless_signals(self):
        "Signals that do not end open_init_pty do not end raw mode either"
        proc = self.start_relaying(ignore=signal.SIGINT)
        for sig in (signal.SIGINT, signal.SIGCHLD, signal.SIGCONT,
                    signal.SIGURG, signal.SIGWINCH):
            proc.send_signal(sig)
        time.sleep(0.2)
        self.assertIsNone(proc.poll())
        self.assertTrue(raw(self.tty))
        self.assertTrue(nonblocking(self.tty))

    def test_foreground_job(self):
        "In the foreground the terminal is restored from whatever mode it has"
        def shell():
            proc = self.start_relaying(job="fg")
            attr = termios.tcgetattr(self.tty)
            attr[LFLAG] ^= termios.ECHOE
            termios.tcsetattr(self.tty, termios.TCSANOW, attr)
            proc.terminate()
            self.assertKilled(proc, signal.SIGTERM, self.initial)
        self.as_shell(shell)

    def test_moved_to_background(self):
        "Raw mode left behind is undone from the background, without stopping"
        def shell():
            proc = self.start_relaying(job="fg")
            os.tcsetpgrp(self.tty, os.getpgrp())
            proc.terminate()
            self.assertKilled(proc, signal.SIGTERM, self.initial)
        self.as_shell(shell)

    def test_moved_to_background_mode_replaced(self):
        "A mode set by the new owner of the terminal is not overwritten"
        def shell():
            proc = self.start_relaying(job="fg")
            os.tcsetpgrp(self.tty, os.getpgrp())
            attr = termios.tcgetattr(self.tty)
            attr[LFLAG] ^= termios.ECHOE
            termios.tcsetattr(self.tty, termios.TCSANOW, attr)
            proc.terminate()
            self.assertKilled(proc, signal.SIGTERM, attr)
        self.as_shell(shell)

    def test_started_in_background(self):
        "A job stopped before it changed anything has nothing to undo"
        def shell():
            proc = self.start(self.tty, self.tty, job="bg")
            self.assertTrue(os.WIFSTOPPED(os.waitpid(proc.pid, os.WUNTRACED)[1]))
            self.assertEqual(defined(termios.tcgetattr(self.tty)), defined(self.initial))
            self.assertFalse(nonblocking(self.tty))
            other = self.start_relaying(job="fg")
            attr = termios.tcgetattr(self.tty)
            proc.terminate()
            proc.send_signal(signal.SIGCONT)
            self.assertKilled(proc, signal.SIGTERM, attr, nonblock=True)
            other.terminate()
            self.assertKilled(other, signal.SIGTERM, self.initial)
        self.as_shell(shell)

    def test_pid_namespace_init(self):
        "Running as PID 1, unhandled signals are discarded as before"
        unshare = ["unshare", "--user", "--pid", "--fork", "--kill-child"]
        try:
            subprocess.check_call(unshare + ["true"], stderr=subprocess.DEVNULL)
        except (OSError, subprocess.CalledProcessError):
            self.skipTest("cannot create a PID namespace")
        script = "sleep 0.2; kill -TERM 1; sleep 0.2; exit 3"
        proc = subprocess.run(unshare + [OPEN_INIT_PTY, "sh", "-c", script],
                              stdin=self.tty, stdout=self.tty, timeout=TIMEOUT)
        self.assertEqual(proc.returncode, 3)
        self.assertEqual(defined(termios.tcgetattr(self.tty)), defined(self.initial))
        self.assertFalse(nonblocking(self.tty))


if __name__ == "__main__":
    unittest.main()
