"""Check that seunshare -W and -P mount sockets only.

The name is looked up in XDG_RUNTIME_DIR, which the caller chooses. A
directory there was mounted in the sandbox without the mounts below it, so
that the command saw what those mounts hide.

seunshare has to be run by root, so everything here runs as uid 0 of a user
namespace, with a mount namespace of its own.
"""
import os
import pwd
import socket
import subprocess
import sys
import unittest

UNSHARE = ["unshare", "--user", "--map-root-user", "--mount",
           "--pid", "--fork", "--kill-child"]
HOME = pwd.getpwuid(0).pw_dir
TOP = "/tmp/seunshare-test"
RUNTIME = TOP + "/runtime"
RUNUSER = TOP + "/runuser"

# what the command finds at a name in its XDG_RUNTIME_DIR
LOOK = """
import os, stat, sys

path = os.path.join(os.environ["XDG_RUNTIME_DIR"], sys.argv[1])
if stat.S_ISSOCK(os.lstat(path).st_mode):
    print("socket")
for top, dirs, files in os.walk(path):
    for name in files:
        with open(os.path.join(top, name)) as f:
            print(f.read())
"""


def seunshare(option, name):
    "Return the exit status and the output of the command, and the messages"
    cmd = ["./seunshare", "-h", HOME, "-r", RUNUSER, option, name,
           "--", sys.executable, "-c", LOOK, name]
    p = subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                       stderr=subprocess.PIPE, universal_newlines=True,
                       env=dict(os.environ, XDG_RUNTIME_DIR=RUNTIME),
                       timeout=60)
    return p.returncode, p.stdout, p.stderr


class SeunshareSocketTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # seunshare refuses directories that its caller does not own
        if os.stat(HOME).st_uid != 0:
            subprocess.call(["mount", "-t", "tmpfs", "tmpfs", HOME])
        subprocess.call(["mount", "-t", "tmpfs", "-o", "mode=1777",
                         "tmpfs", "/tmp"])
        os.makedirs(RUNTIME + "/projects/keys")
        os.makedirs(RUNTIME + "/pipewire-0")
        os.makedirs(RUNUSER + "/projects")
        os.makedirs(RUNUSER + "/pipewire")
        for name in ("file", "projects/keys/key", "pipewire-0/key"):
            with open(os.path.join(RUNTIME, name), "w") as f:
                f.write("hidden")
        # mounts over the keys, as an administrator may have made them
        for name in ("projects/keys", "pipewire-0"):
            if subprocess.call(["mount", "-t", "tmpfs", "tmpfs",
                                os.path.join(RUNTIME, name)]):
                raise unittest.SkipTest("mount does not work here")
        cls.socket = socket.socket(socket.AF_UNIX)
        cls.socket.bind(RUNTIME + "/wayland-9")
        if seunshare("-W", "wayland-9")[0]:
            raise unittest.SkipTest("seunshare does not work here")

    def refused(self, option, name, source=None):
        status, output, messages = seunshare(option, name)
        self.assertEqual((status, output), (255, ""))
        self.assertIn("%s is not a socket" % (source or name), messages)

    def test_socket(self):
        "Verify that a socket is mounted in the sandbox"
        self.assertEqual(seunshare("-W", "wayland-9"), (0, "socket\n", ""))

    def test_directory(self):
        "Verify that a directory is not mounted without the mounts below it"
        self.refused("-W", "projects")

    def test_runtime_directory(self):
        "Verify that XDG_RUNTIME_DIR itself is not mounted"
        self.refused("-W", ".")

    def test_pipewire_directory(self):
        "Verify that a directory in the place of the PipeWire socket is not mounted"
        self.refused("-P", "pipewire", "pipewire-0")

    def test_file(self):
        "Verify that a file is refused before a mount point is made for it"
        self.refused("-W", "file")
        self.assertFalse(os.path.lexists(RUNUSER + "/file"))


if __name__ == "__main__":
    if os.getpid() == 1:
        os.chdir(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
        unittest.main()
    elif subprocess.call(UNSHARE + ["true"]) == 0:
        os.execvp(UNSHARE[0], UNSHARE + [sys.executable] + sys.argv)
    else:
        print("User namespaces are required for this test")
