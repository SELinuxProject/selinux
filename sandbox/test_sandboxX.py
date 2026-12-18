import os
import shutil
import subprocess
import unittest
from tempfile import mkdtemp

SANDBOXSH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "sandboxX.sh")


class SandboxXWaylandTests(unittest.TestCase):
    """Check which display sandboxX.sh gives the program in a Wayland session"""

    def setUp(self):
        self.dir = mkdtemp(prefix="sandboxX_test")
        self.home = os.path.join(self.dir, "home")
        os.mkdir(self.home)
        with open(os.path.join(self.home, ".sandboxrc"), "w") as f:
            f.write("#! /bin/sh\n#TITLE: test\n")

        # Run a copy of the script that starts stand-ins for the X server,
        # which only reports its display number, and for the start helper.
        stubs = {"/usr/bin/Xwayland": 'echo "$WAYLAND_DISPLAY" "$@" > ~/xwayland; echo 1 >&5',
                 "/usr/share/sandbox/start": 'printf "%s\\n" "$DISPLAY" "$WAYLAND_DISPLAY" "$XDG_SESSION_TYPE" > ~/client'}
        with open(SANDBOXSH) as f:
            script = f.read()
        for path, body in stubs.items():
            stub = os.path.join(self.dir, os.path.basename(path))
            with open(stub, "w") as f:
                f.write("#!/bin/sh\n%s\n" % body)
            os.chmod(stub, 0o755)
            self.assertIn(path, script)
            script = script.replace(path, stub)
        self.script = os.path.join(self.dir, "sandboxX.sh")
        with open(self.script, "w") as f:
            f.write(script)

    def tearDown(self):
        shutil.rmtree(self.dir)

    def run_sandboxX(self, wayland_native):
        env = dict(os.environ, HOME=self.home, WAYLAND_DISPLAY="wayland-0",
                   XDG_SESSION_TYPE="wayland")
        # The script ends with "kill -TERM 0": give it a process group of its own.
        p = subprocess.Popen(["/bin/bash", self.script, wayland_native], env=env,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                             start_new_session=True)
        out, err = p.communicate()
        self.assertEqual(p.returncode, 0, err)

    def client_display(self):
        "Return DISPLAY, WAYLAND_DISPLAY and XDG_SESSION_TYPE of the client"
        with open(os.path.join(self.home, "client")) as f:
            return f.read().splitlines()

    def test_wayland_session(self):
        "Verify that in a Wayland session the clients are sent to Xwayland"
        self.run_sandboxX("no")
        with open(os.path.join(self.home, "xwayland")) as f:
            display, *args = f.read().split()
        self.assertEqual(display, "wayland-0")
        # Xwayland exits when a client sets up DRI3 without access to the GPU
        self.assertIn("-shm", args)
        self.assertEqual(self.client_display(), [":1", "sandbox-x11-only", "x11"])

    def test_wayland_native(self):
        "Verify that with -Y the client gets the compositor and no X server"
        self.run_sandboxX("yes")
        self.assertFalse(os.path.exists(os.path.join(self.home, "xwayland")))
        self.assertEqual(self.client_display()[1:], ["wayland-0", "wayland"])


if __name__ == "__main__":
    unittest.main()
