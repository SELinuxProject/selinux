import os
import shutil
import stat
import subprocess
import unittest
from tempfile import mkdtemp

SANDBOXSH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "sandboxX.sh")


class SandboxXTests(unittest.TestCase):
    """sandboxX.sh runs in a home directory that the programs of earlier
    sandboxes may have written to (sandbox -H): it must not write its own
    files through the symlinks it finds there."""

    def setUp(self):
        self.dir = mkdtemp(prefix="sandboxX_test")
        self.home = os.path.join(self.dir, "home")
        self.outside = os.path.join(self.dir, "outside")
        os.mkdir(self.home)
        os.mkdir(self.outside)
        self.victim = os.path.join(self.outside, "victim")
        with open(self.victim, "w") as f:
            f.write("victim\n")
        os.chmod(self.victim, 0o600)
        with open(os.path.join(self.home, ".sandboxrc"), "w") as f:
            f.write("#! /bin/sh\n#TITLE: test\n")

        # Run a copy of the script that starts stand-ins for the X server,
        # which only reports its display number, and for the start helper.
        stubs = {"/usr/bin/Xephyr": "echo 1 >&5", "/usr/share/sandbox/start": "exit 0"}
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

    def run_sandboxX(self, wayland_native="no"):
        env = dict(os.environ, HOME=self.home)
        env.pop("WAYLAND_DISPLAY", None)
        # The script ends with "kill -TERM 0": give it a process group of its own.
        p = subprocess.Popen(["/bin/bash", self.script, wayland_native], env=env,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                             start_new_session=True)
        out, err = p.communicate()
        self.assertEqual(p.returncode, 0, err)

    def assertVictimUntouched(self):
        with open(self.victim) as f:
            self.assertEqual(f.read(), "victim\n")
        self.assertEqual(stat.S_IMODE(os.stat(self.victim).st_mode), 0o600)
        self.assertEqual(os.listdir(self.outside), ["victim"])

    def assertInstalled(self, path, text, executable):
        self.assertFalse(os.path.islink(path), "%s is still a symlink" % path)
        with open(path) as f:
            self.assertIn(text, f.read())
        self.assertEqual(os.access(path, os.X_OK), executable)
        self.assertFalse([name for name in os.listdir(os.path.dirname(path))
                          if name.startswith(os.path.basename(path) + ".")],
                         "temporary file left behind")

    def assertSeremoteInstalled(self):
        self.assertInstalled(os.path.join(self.home, "seremote"), "export DISPLAY=:1\n", True)

    def assertRcXmlInstalled(self):
        self.assertInstalled(os.path.join(self.home, ".config", "openbox", "rc.xml"),
                             "</openbox_config>\n", False)

    def test_empty_home(self):
        "Verify that seremote and rc.xml are written to an empty home"
        self.run_sandboxX()
        self.assertSeremoteInstalled()
        self.assertRcXmlInstalled()

    def test_rewrite(self):
        "Verify that seremote and rc.xml of an earlier run are replaced"
        self.run_sandboxX()
        for name in ["seremote", ".config/openbox/rc.xml"]:
            with open(os.path.join(self.home, name), "w") as f:
                f.write("old\n")
        self.run_sandboxX()
        self.assertSeremoteInstalled()
        self.assertRcXmlInstalled()

    def test_seremote_symlink(self):
        "Verify that seremote is not written through a symlink"
        os.symlink(self.victim, os.path.join(self.home, "seremote"))
        self.run_sandboxX()
        self.assertVictimUntouched()
        self.assertSeremoteInstalled()

    def test_seremote_symlink_to_directory(self):
        "Verify that seremote is not created in a symlinked directory"
        os.symlink(self.outside, os.path.join(self.home, "seremote"))
        self.run_sandboxX()
        self.assertVictimUntouched()
        self.assertSeremoteInstalled()

    def test_rc_xml_symlink(self):
        "Verify that rc.xml is not written through a symlink"
        os.makedirs(os.path.join(self.home, ".config", "openbox"))
        os.symlink(self.victim, os.path.join(self.home, ".config", "openbox", "rc.xml"))
        self.run_sandboxX("yes")
        self.assertVictimUntouched()
        self.assertRcXmlInstalled()

    def test_rc_xml_dangling_symlink(self):
        "Verify that rc.xml is not created through a dangling symlink"
        os.makedirs(os.path.join(self.home, ".config", "openbox"))
        os.symlink(os.path.join(self.outside, "new"), os.path.join(self.home, ".config", "openbox", "rc.xml"))
        self.run_sandboxX("yes")
        self.assertVictimUntouched()
        self.assertRcXmlInstalled()

    def test_openbox_symlink(self):
        "Verify that a symlinked ~/.config/openbox is used, but not a symlink in it"
        os.mkdir(os.path.join(self.home, ".config"))
        linked = os.path.join(self.dir, "openbox")
        os.mkdir(linked)
        os.symlink(linked, os.path.join(self.home, ".config", "openbox"))
        os.symlink(self.victim, os.path.join(linked, "rc.xml"))
        self.run_sandboxX("yes")
        self.assertVictimUntouched()
        self.assertTrue(os.path.islink(os.path.join(self.home, ".config", "openbox")))
        self.assertRcXmlInstalled()
        self.assertEqual(os.listdir(linked), ["rc.xml"])

    def test_config_symlink(self):
        "Verify that a symlinked ~/.config is used"
        linked = os.path.join(self.dir, "config")
        os.mkdir(linked)
        os.symlink(linked, os.path.join(self.home, ".config"))
        self.run_sandboxX("yes")
        self.assertTrue(os.path.islink(os.path.join(self.home, ".config")))
        self.assertRcXmlInstalled()
        self.assertEqual(os.listdir(linked), ["openbox"])

    def test_umask(self):
        "Verify that the files get the modes that the umask leaves them"
        for umask, seremote, rc_xml in ((0o022, 0o755, 0o644), (0o077, 0o700, 0o600)):
            with self.subTest(umask=oct(umask)):
                old = os.umask(umask)
                try:
                    self.run_sandboxX()
                finally:
                    os.umask(old)
                for name, mode in (("seremote", seremote), (".config/openbox/rc.xml", rc_xml)):
                    path = os.path.join(self.home, name)
                    self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), mode, name)
                    os.unlink(path)


if __name__ == "__main__":
    unittest.main()
