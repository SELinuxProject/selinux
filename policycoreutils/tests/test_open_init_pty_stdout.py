import fcntl
import os
import pty
import signal
import struct
import subprocess
import sys
import tempfile
import termios
import unittest

OPEN_INIT_PTY = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                             '..', 'run_init', 'open_init_pty')
ROWS, COLUMNS = 37, 113
INTR = b'\x07'

# Print the window size and the interrupt character of the pty the program runs on
PROGRAM = [sys.executable, '-c',
           'import os, termios; '
           'print(*os.get_terminal_size(0), termios.tcgetattr(0)[6][termios.VINTR])']
EXPECTED = ('%d %d %r' % (COLUMNS, ROWS, INTR)).encode()


class OpenInitPtyStdoutTests(unittest.TestCase):

    def setUp(self):
        self.master, self.terminal = pty.openpty()
        self.addCleanup(os.close, self.master)
        self.addCleanup(os.close, self.terminal)
        fcntl.ioctl(self.terminal, termios.TIOCSWINSZ,
                    struct.pack('HHHH', ROWS, COLUMNS, 0, 0))
        attrs = termios.tcgetattr(self.terminal)
        attrs[6][termios.VINTR] = INTR
        termios.tcsetattr(self.terminal, termios.TCSANOW, attrs)

    def run_from_terminal(self, stdout):
        p = subprocess.run([OPEN_INIT_PTY] + PROGRAM, stdin=self.terminal,
                           stdout=stdout, stderr=subprocess.PIPE, timeout=30)
        self.assertEqual(p.returncode, 0, p.stderr)
        return p.stdout

    def test_stdout_terminal(self):
        "Verify that the program is run when stdin and stdout are the terminal"
        self.run_from_terminal(self.terminal)
        self.assertEqual(os.read(self.master, 4096).strip(), EXPECTED)

    def test_stdout_pipe(self):
        "Verify that the program is run from a terminal with stdout on a pipe"
        out = self.run_from_terminal(subprocess.PIPE)
        self.assertEqual(out.strip(), EXPECTED)

    def test_stdout_file(self):
        "Verify that the program is run from a terminal with stdout on a file"
        with tempfile.TemporaryFile() as f:
            self.run_from_terminal(f)
            f.seek(0)
            self.assertEqual(f.read().strip(), EXPECTED)

    def test_terminal_stays_blocking(self):
        "Verify that the terminal is not made non-blocking for what follows in a pipe"
        p = subprocess.Popen([OPEN_INIT_PTY, 'sh', '-c', 'echo ready; read line; echo "got $line"'],
                             stdin=self.terminal, stdout=subprocess.PIPE)
        self.addCleanup(p.wait)
        self.addCleanup(p.kill)
        self.assertEqual(p.stdout.readline().strip(), b'ready')
        self.assertFalse(fcntl.fcntl(self.terminal, fcntl.F_GETFL) & os.O_NONBLOCK)
        os.write(self.master, b'word\r')
        self.assertEqual(p.stdout.readline().strip(), b'got word')
        self.assertEqual(p.wait(30), 0)
        p.stdout.close()
        self.assertFalse(fcntl.fcntl(self.terminal, fcntl.F_GETFL) & os.O_NONBLOCK)

    def test_killed_by_closed_pipe(self):
        "Verify that the terminal is put back when the reader of the pipe has gone"
        before = termios.tcgetattr(self.terminal)
        p = subprocess.Popen([OPEN_INIT_PTY, 'sh', '-c', 'echo ready; read line; echo more; sleep 30'],
                             stdin=self.terminal, stdout=subprocess.PIPE)
        self.addCleanup(p.wait)
        self.addCleanup(p.kill)
        self.assertEqual(p.stdout.readline().strip(), b'ready')
        p.stdout.close()
        os.write(self.master, b'word\r')
        self.assertEqual(p.wait(30), -signal.SIGPIPE)
        after = termios.tcgetattr(self.terminal)
        self.assertEqual(after[:6] + [after[6][:19]], before[:6] + [before[6][:19]])



if __name__ == "__main__":
    unittest.main()
