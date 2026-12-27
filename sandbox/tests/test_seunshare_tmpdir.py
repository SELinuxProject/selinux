"""Check how seunshare -t copies the files of the directory into the sandbox.

seunshare listed the directory itself and gave rsync, which runs as the
caller, one argument for each file, with the name of the directory in it.
The listing was made with the capabilities of seunshare, which show names
that the caller cannot list, and rsync looked up the name of the directory
again, where a program in another sandbox may have put something else by
then.

rsync is replaced here by a program that records what it is asked to copy.
seunshare has to be run by root, so everything here runs as uid 0 of a user
namespace, with a mount namespace of its own.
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
TOP = "/tmp/seunshare-test"
TMPDIR = TOP + "/tmp"
ELSEWHERE = TOP + "/elsewhere"
MANY = TOP + "/many"
RECORD = TOP + "/record"
REPLACE = TOP + "/replace"

RSYNC = """#!%s
import json, os, shutil, sys

args = sys.argv[1:]
if "--delete" in args:
    sys.exit(0)  # the copy back when the sandbox ends
target = args[-1]
if "--files-from=-" in args:
    # the names end with a NUL, and rsync drops the slash they start with
    names = sys.stdin.buffer.read().decode().split("\\0")
    sources = ["." + name for name in names if name]
else:
    sources = args[args.index("--") + 1:-1]
if os.path.exists(%r):
    # what a program in another sandbox does when the directory is listed
    os.rename(%r, %r)
    os.symlink(%r, %r)
copied = {}
for source in sources:
    try:
        if 0 < os.path.getsize(source) < 100:
            with open(source) as f:
                copied[os.path.basename(source)] = f.read()
            shutil.copy(source, target)
    except OSError:
        pass
with open(%r, "w") as f:
    json.dump({"sources": sources, "copied": copied}, f)
""" % (sys.executable, REPLACE, TMPDIR, TMPDIR + ".away", ELSEWHERE, TMPDIR,
       RECORD)

# a process whose mappings only a privileged process may list
HIDDEN = """
import ctypes, sys, time

ctypes.CDLL(None).prctl(4, 0)  # PR_SET_DUMPABLE
print("ready", flush=True)
time.sleep(600)
"""


def seunshare(tmpdir):
    "Return the exit status and the output of the command, and the record"
    if os.path.exists(RECORD):
        os.unlink(RECORD)
    p = subprocess.run(["./seunshare", "-h", HOME, "-t", tmpdir, "--",
                        "/usr/bin/cat", "/tmp/note"],
                       stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                       stderr=subprocess.PIPE, universal_newlines=True,
                       timeout=60)
    record = None
    if os.path.exists(RECORD):
        with open(RECORD) as f:
            record = json.load(f)
    return p.returncode, p.stdout, record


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


class SeunshareTmpdirTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        require_capability_drop()
        # seunshare refuses directories that its caller does not own
        if os.stat(HOME).st_uid != 0:
            if subprocess.call(["mount", "-t", "tmpfs", "tmpfs", HOME]):
                raise unittest.SkipTest("mount does not work here")
        # nothing is made in the /tmp of the system
        if subprocess.call(["mount", "-t", "tmpfs", "-o", "mode=1777",
                            "tmpfs", "/tmp"]):
            raise unittest.SkipTest("mount does not work here")
        os.makedirs(TMPDIR)
        os.makedirs(ELSEWHERE)
        for directory, text in ((TMPDIR, "of the directory"),
                                (ELSEWHERE, "from elsewhere")):
            with open(directory + "/note", "w") as f:
                f.write(text)
        with open(TOP + "/rsync", "w") as f:
            f.write(RSYNC)
        os.chmod(TOP + "/rsync", 0o755)
        if not os.path.exists("/usr/bin/rsync"):
            # rsync is not installed: make a /usr/bin that it can be added to
            os.mkdir(TOP + "/upper")
            os.mkdir(TOP + "/work")
            if subprocess.call(["mount", "-t", "overlay", "-o",
                                "lowerdir=/usr/bin,upperdir=%s/upper,workdir=%s/work"
                                % (TOP, TOP), "overlay", "/usr/bin"]):
                raise unittest.SkipTest("mount does not work here")
            with open("/usr/bin/rsync", "w"):
                pass
        if subprocess.call(["mount", "--bind", TOP + "/rsync",
                            "/usr/bin/rsync"]):
            raise unittest.SkipTest("mount does not work here")

    def tearDown(self):
        if os.path.exists(REPLACE):
            os.unlink(REPLACE)
        if os.path.islink(TMPDIR):
            os.unlink(TMPDIR)
            os.rename(TMPDIR + ".away", TMPDIR)

    def test_copy(self):
        "Verify that the files of the directory are in /tmp of the sandbox"
        status, output, record = seunshare(TMPDIR)
        self.assertEqual((status, output), (0, "of the directory"))
        self.assertEqual(record["copied"], {"note": "of the directory"})

    def test_replaced_directory(self):
        "Verify that the files are copied from the directory that was listed"
        with open(REPLACE, "w"):
            pass
        status, output, record = seunshare(TMPDIR)
        self.assertTrue(os.path.islink(TMPDIR))
        self.assertEqual(record["copied"], {"note": "of the directory"})

    def test_many_files(self):
        "Verify that the directory can hold more than a command line can"
        # 7.5 MiB of names: a command can have 6 MiB of arguments at most
        os.mkdir(MANY)
        self.addCleanup(subprocess.call, ["rm", "-rf", MANY])
        names = ["%05d" % i + "x" * 245 for i in range(30000)]
        names += ["#hash", ";semicolon", "-q", "new\nline", " blank "]
        for name in names:
            with open(os.path.join(MANY, name), "w"):
                pass
        with open(MANY + "/note", "w") as f:
            f.write("one of many")
        status, output, record = seunshare(MANY)
        self.assertEqual((status, output), (0, "one of many"))
        self.assertEqual(sorted(record["sources"]),
                         sorted("./" + name for name in names + ["note"]))

    def test_listing(self):
        "Verify that the directory is listed with the rights of the caller"
        # the processes of this PID namespace
        if subprocess.call(["mount", "-t", "proc", "proc", "/proc"]):
            self.skipTest("mount does not work here")
        hidden = subprocess.Popen([sys.executable, "-c", HIDDEN],
                                  stdout=subprocess.PIPE)
        self.addCleanup(hidden.wait)
        self.addCleanup(hidden.kill)
        self.addCleanup(hidden.stdout.close)
        hidden.stdout.readline()
        directory = "/proc/%d/map_files" % hidden.pid
        self.assertTrue(os.listdir(directory))
        # without capabilities, the mappings are not listed
        listing = subprocess.run(["setpriv", "--bounding-set=-all",
                                  "--inh-caps=-all", "ls", directory],
                                 stdout=subprocess.PIPE,
                                 stderr=subprocess.DEVNULL)
        if listing.returncode == 0:
            self.skipTest("the mappings are listed for anyone here")
        status, output, record = seunshare(directory)
        self.assertNotEqual(status, 0)
        self.assertIsNone(record)


if __name__ == "__main__":
    if os.getpid() == 1:
        os.chdir(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
        unittest.main()
    elif subprocess.call(UNSHARE + ["true"]) == 0:
        os.execvp(UNSHARE[0], UNSHARE + [sys.executable] + sys.argv)
    else:
        print("User namespaces are required for this test")
