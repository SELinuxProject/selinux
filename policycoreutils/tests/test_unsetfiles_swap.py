"""Regression tests for the file tree walk of unsetfiles -r.

unsetfiles -r is typically run by root over trees that contain directories
owned by other users.  The labels it removes must be those of the entries of
the directories it has opened, even if one of these directories is replaced
by a symbolic link while it is being walked.
"""
import fcntl
import os
import subprocess
import tempfile
import unittest

UNSETFILES = os.environ.get("UNSETFILES") or os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "unsetfiles", "unsetfiles")
XATTR = "security.selinux"
LABEL = b"system_u:object_r:unsetfiles_test_t:s0\0"
F_SETPIPE_SZ = getattr(fcntl, "F_SETPIPE_SZ", 1031)

# The verbose output for the swapped directory must exceed what unsetfiles can
# write without being read: one pipe buffer (shrunk to a page below) and two
# stdio buffers.  Each line is longer than 32 bytes.
ENTRIES = 4096


def has_label(path):
    return XATTR in os.listxattr(path, follow_symlinks=False)


def set_label(path):
    os.setxattr(path, XATTR, LABEL, follow_symlinks=False)


class UnsetfilesWalkTests(unittest.TestCase):
    def setUp(self):
        if not hasattr(os, "setxattr"):
            self.skipTest("extended attributes are not supported")

        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.tree = os.path.join(directory.name, "tree")
        self.outside = os.path.join(directory.name, "outside")
        os.mkdir(self.tree)
        os.mkdir(self.outside)

        # unsetfiles refuses to work while SELinux is enabled.
        probe = subprocess.run([UNSETFILES, "-n", self.tree],
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               universal_newlines=True)
        if probe.returncode != 0 and "SELinux enabled system" in probe.stderr:
            self.skipTest("SELinux is enabled")
        self.assertEqual(probe.returncode, 0, probe.stderr)

        # Setting labels requires privileges and an xattr capable filesystem.
        try:
            set_label(self.tree)
            set_label(self.outside)
        except OSError as err:
            self.skipTest("cannot set %s: %s" % (XATTR, err))
        # A filesystem can take the label and still not list it.
        if not (has_label(self.tree) and has_label(self.outside)):
            self.skipTest("%s is not kept on this filesystem" % XATTR)

    def test_entry_types(self):
        """Labels of all kinds of entries are removed, links are not followed."""
        names = ("file", "directory", "directory/file", "fifo", "link")
        entries = [os.path.join(self.tree, name) for name in names]
        secret = os.path.join(self.outside, "secret")
        open(entries[0], "w").close()
        os.mkdir(entries[1])
        open(entries[2], "w").close()
        os.mkfifo(entries[3])
        os.symlink(self.outside, entries[4])
        open(secret, "w").close()
        for path in entries[:4] + [secret]:
            set_label(path)
        try:
            set_label(entries[4])
        except OSError:
            # Not all filesystems support labels on symbolic links.
            pass

        subprocess.check_call([UNSETFILES, "-r", self.tree])

        labelled = [path for path in [self.tree] + entries if has_label(path)]
        self.assertEqual(labelled, [])
        self.assertTrue(has_label(self.outside))
        self.assertTrue(has_label(secret))

    def test_directory_swapped_for_symlink(self):
        """A directory replaced by a symbolic link while walked is not followed."""
        if not os.path.isdir("/proc/self/fd"):
            self.skipTest("/proc is not mounted, files cannot be pinned")

        bait = os.path.join(self.tree, "bait")
        moved = os.path.join(self.tree, "moved")
        names = ["entry%04d" % number for number in range(ENTRIES)]
        os.mkdir(bait)
        for directory in (bait, self.outside):
            for name in names:
                path = os.path.join(directory, name)
                open(path, "w").close()
                set_label(path)

        # Let unsetfiles block on its verbose output while it walks bait, so
        # that the directory can be swapped at a well defined point.
        rfd, wfd = os.pipe()
        try:
            fcntl.fcntl(wfd, F_SETPIPE_SZ, 4096)
        except OSError:
            pass
        walk = subprocess.Popen([UNSETFILES, "-r", "-v", self.tree], stdout=wfd)
        os.close(wfd)
        try:
            # The first output arrives once unsetfiles has opened bait and
            # handled some of its entries.
            self.assertNotEqual(os.read(rfd, 1), b"")
            os.rename(bait, moved)
            os.symlink(self.outside, bait)
            self.assertIsNone(walk.poll(), "walk finished before the swap")
            while os.read(rfd, 65536):
                pass
        finally:
            os.close(rfd)
            status = walk.wait()
        self.assertEqual(status, 0)

        stripped = [name for name in names
                    if not has_label(os.path.join(self.outside, name))]
        self.assertEqual(len(stripped), 0,
                         "%d labels outside of the tree were removed" % len(stripped))
        kept = [name for name in names if has_label(os.path.join(moved, name))]
        self.assertEqual(len(kept), 0,
                         "%d labels in the tree were not removed" % len(kept))


if __name__ == "__main__":
    unittest.main()
