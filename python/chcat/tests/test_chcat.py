import contextlib
import importlib.machinery
import io
import os
import os.path
import shutil
import sys
import tempfile
import types
import unittest
from unittest import mock

CHCAT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "chcat")


# What mcstransd would answer for "s0:c5,c7=ProjectX" in setrans.conf
TRANSLATIONS = {"ProjectX": "s0:c5,c7"}


def trans_to_raw_context(context):
    fields = context.split(":", 3)
    fields[3] = TRANSLATIONS.get(fields[3], fields[3])
    return [0, ":".join(fields)]


# the value of Linux on all but a few architectures
O_PATH = getattr(os, "O_PATH", 0o10000000)


def load_chcat(labels, getfilecon=None):
    """Load the chcat script as a module, with stand-ins for the selinux and
    seobject modules so that neither an SELinux kernel nor a policy is needed.
    labels maps each file name to its level; the files are not opened then.
    With getfilecon, that function gives the context of a file that is."""
    selinux = types.ModuleType("selinux")
    selinux.getfilecon = getfilecon or (lambda path: [0, "system_u:object_r:user_home_t:" + labels[path]])
    selinux.selinux_trans_to_raw_context = trans_to_raw_context
    # what the binding has for a Python without os.O_PATH, as PyPy
    selinux._O_PATH = O_PATH

    loader = importlib.machinery.SourceFileLoader("chcat", CHCAT)
    chcat = types.ModuleType(loader.name)
    chcat.__file__ = CHCAT
    with mock.patch.dict(sys.modules, {"selinux": selinux, "seobject": types.ModuleType("seobject")}), \
            mock.patch.object(sys, "dont_write_bytecode", True):
        loader.exec_module(chcat)
    if getfilecon is None:
        chcat.open_path = lambda f: (os.open(os.devnull, os.O_RDONLY), f)
    return chcat


class ChcatAddTests(unittest.TestCase):

    def add(self, category, labels):
        """Run the equivalent of "chcat +CATEGORY FILE..." on labels and
        return what it returned and what it printed."""
        chcat = load_chcat(labels)

        def chcon(cmd, **kwargs):
            # chcon -l LEVEL ... FILE
            self.assertEqual(cmd[0], "chcon")
            labels[cmd[-1]] = cmd[cmd.index("-l") + 1]

        out = io.StringIO()
        with mock.patch.object(chcat.subprocess, "check_call", side_effect=chcon), \
                contextlib.redirect_stdout(out):
            errors = chcat.chcat_add(category, chcat.translate([category]), list(labels), 0)
        return errors, out.getvalue()

    def test_add_single_category(self):
        "Verify that one category is added to the ones a file has"
        labels = {
            "april": "s0",
            "may": "s0:c1",
            "june": "s0:c1,c3",
        }
        errors, out = self.add("c3", labels)
        self.assertEqual(errors, 0)
        self.assertEqual(labels, {"april": "s0:c3", "may": "s0:c1,c3", "june": "s0:c1,c3"})
        self.assertEqual(out, "june is already in c3\n")

    def test_add_name_of_several_categories(self):
        "Verify that every category a name stands for is added"
        labels = {
            "april": "s0",
            "may": "s0:c1",
        }
        errors, out = self.add("ProjectX", labels)
        self.assertEqual(errors, 0)
        self.assertEqual(labels, {"april": "s0:c5,c7", "may": "s0:c1,c5,c7"})
        self.assertEqual(out, "")

    def test_add_name_of_several_categories_partly_present(self):
        "Verify that a file with only some of the categories gets the others"
        labels = {
            "april": "s0:c5",
            "may": "s0:c7",
            "june": "s0:c5,c7",
            "july": "ProjectX",
        }
        errors, out = self.add("ProjectX", labels)
        self.assertEqual(errors, 0)
        self.assertEqual(labels, {"april": "s0:c5,c7", "may": "s0:c5,c7", "june": "s0:c5,c7", "july": "ProjectX"})
        self.assertEqual(out, "june is already in ProjectX\njuly is already in ProjectX\n")


    def test_add_at_another_sensitivity(self):
        "Verify that a category is added to a file above s0 that has categories"
        labels = {
            "april": "s2",
            "may": "s2:c1",
            "june": "s2:c1,c3",
        }
        errors, out = self.add("s2:c5", labels)
        self.assertEqual(errors, 0)
        self.assertEqual(labels, {"april": "s2:c5", "may": "s2:c1,c5", "june": "s2:c1,c3,c5"})
        self.assertEqual(out, "")


    def test_add_other_sensitivity(self):
        "Verify that a file at another sensitivity is left as it is"
        labels = {
            "april": "s2",
            "may": "s2:c1",
            "june": "s0:c1",
        }
        errors, out = self.add("c5", labels)
        self.assertEqual(errors, 0)
        self.assertEqual(labels, {"april": "s2", "may": "s2:c1", "june": "s0:c1,c5"})
        self.assertEqual(out, "Can not modify sensitivity levels using '+' on april\n"
                              "Can not modify sensitivity levels using '+' on may\n")

        labels = {
            "april": "s0:c1",
            "may": "s2:c1",
        }
        errors, out = self.add("s2:c5", labels)
        self.assertEqual(errors, 0)
        self.assertEqual(labels, {"april": "s0:c1", "may": "s2:c1,c5"})
        self.assertEqual(out, "Can not modify sensitivity levels using '+' on april\n")


class ChcatRemoveTests(unittest.TestCase):

    def remove(self, category, labels):
        """Run the equivalent of "chcat -- -CATEGORY FILE..." on labels and
        return what it returned and what it printed."""
        chcat = load_chcat(labels)

        def chcon(cmd, **kwargs):
            # chcon -l LEVEL ... FILE
            self.assertEqual(cmd[0], "chcon")
            labels[cmd[-1]] = cmd[cmd.index("-l") + 1]

        out = io.StringIO()
        with mock.patch.object(chcat.subprocess, "check_call", side_effect=chcon), \
                contextlib.redirect_stdout(out):
            errors = chcat.chcat_remove(category, chcat.translate([category]), list(labels), 0)
        return errors, out.getvalue()

    def test_remove_from_several_files(self):
        "Verify that the same category is removed from every file"
        labels = {
            "april": "s0:c1,c5",
            "may": "s0:c1,c5",
            "june": "s0:c1,c5",
            "july": "s0:c1",
        }
        errors, out = self.remove("c5", labels)
        self.assertEqual(errors, 0)
        self.assertEqual(labels, {"april": "s0:c1", "may": "s0:c1", "june": "s0:c1", "july": "s0:c1"})
        self.assertEqual(out, "july is not in c5\n")

    def test_remove_after_last_category(self):
        "Verify that files following one left without a category are handled"
        labels = {
            "april": "s0:c5",
            "may": "s0:c1,c5",
        }
        errors, out = self.remove("c5", labels)
        self.assertEqual(errors, 0)
        self.assertEqual(labels, {"april": "s0", "may": "s0:c1"})
        self.assertEqual(out, "")

    def test_remove_after_several_categories(self):
        "Verify that files following one left in several categories are handled"
        labels = {
            "april": "s0:c1,c2,c5",
            "may": "s0:c1,c5",
            "june": "s0:c2,c5,c7",
        }
        errors, out = self.remove("c5", labels)
        self.assertEqual(errors, 0)
        self.assertEqual(labels, {"april": "s0:c1,c2", "may": "s0:c1", "june": "s0:c2,c7"})
        self.assertEqual(out, "")

    def test_remove_at_another_sensitivity(self):
        "Verify that a category is removed from a file above s0"
        labels = {
            "april": "s2:c1",
            "may": "s2:c1,c5",
            "june": "s2:c0.c5",
        }
        errors, out = self.remove("s2:c1", labels)
        self.assertEqual(errors, 0)
        self.assertEqual(labels, {"april": "s2", "may": "s2:c5", "june": "s2:c0,c2.c5"})
        self.assertEqual(out, "")

    def test_remove_name_of_several_categories(self):
        "Verify that every category a name stands for is removed"
        labels = {
            "april": "s0:c5,c7",
            "may": "s0:c1,c5,c7",
            "june": "s0:c1,c7",
            "july": "s0:c1",
        }
        errors, out = self.remove("ProjectX", labels)
        self.assertEqual(errors, 0)
        self.assertEqual(labels, {"april": "s0", "may": "s0:c1", "june": "s0:c1", "july": "s0:c1"})
        self.assertEqual(out, "july is not in ProjectX\n")


class ChcatRangeTests(unittest.TestCase):
    """Levels and login ranges with more than 25 categories"""

    def run_files(self, function, category, labels):
        """Run chcat_add() or chcat_remove() on labels and return what it
        printed."""
        chcat = load_chcat(labels)

        def chcon(cmd, **kwargs):
            labels[cmd[-1]] = cmd[cmd.index("-l") + 1]

        out = io.StringIO()
        with mock.patch.object(chcat.subprocess, "check_call", side_effect=chcon), \
                contextlib.redirect_stdout(out):
            errors = getattr(chcat, function)(category, chcat.translate([category]), list(labels), 0)
        self.assertEqual(errors, 0)
        return out.getvalue()

    def login_range(self, function, category, level):
        """Run one of the functions for logins on a login with the range
        level and return the range that is given to semanage login."""
        chcat = load_chcat({})
        with mock.patch.object(chcat, "get_login_mappings",
                               return_value=[("alice", "-m", "user_u", level)]), \
                mock.patch.object(chcat.subprocess, "check_call") as check_call:
            errors = getattr(chcat, function)(chcat.translate([category]), ["alice"])
        self.assertEqual(errors, 0)
        cmd = check_call.call_args[0][0]
        self.assertEqual(cmd[:2], ["semanage", "login"])
        return cmd[cmd.index("-r") + 1]

    def test_collapse(self):
        chcat = load_chcat({})
        for cats, expected in [
                (["c5"], "c5"),
                (["c2", "c1"], "c1,c2"),
                (["c3", "c1", "c2"], "c1.c3"),
                (["c10", "c9", "c2", "c11"], "c2,c9.c11"),
                (["c1", "c1"], "c1")]:
            self.assertEqual(chcat.collapseCats(cats), expected)
        cats = chcat.expandCats(["c0.c1023"])
        self.assertEqual(len(cats), 1024)
        self.assertEqual(chcat.collapseCats(cats), "c0.c1023")

    def test_reversed_range(self):
        "Verify that a range with its ends the wrong way round is refused"
        chcat = load_chcat({})
        for cats in ["c5.c1", "c2.c1", "c10.c9", "s1:c5.c1", "c1.c3,c9.c8", "c9.c8,c1"]:
            with self.subTest(cats=cats):
                # as the main program does for "chcat CATS FILE"
                with self.assertRaisesRegex(ValueError, r"Invalid category range c\d+\.c\d+$"):
                    chcat.translate(cats.split(","))
        self.assertEqual(chcat.translate(["c5.c5"]), ["s0", "c5"])
        self.assertEqual(chcat.translate(["c1.c3", "c8.c9"]), ["s0", "c1", "c2", "c3", "c8", "c9"])
        self.assertEqual(chcat.translate(["s1:c1.c2"]), ["s1", "c1", "c2"])

    def test_login_remove(self):
        "Verify that a category is removed from a range of any size"
        for level, expected in [
                ("s0-s0:c0.c24", "s0-s0:c0.c4,c6.c24"),
                ("s0-s0:c0.c25", "s0-s0:c0.c4,c6.c25"),
                ("s0-s0:c0.c1023", "s0-s0:c0.c4,c6.c1023"),
                ("s0-s0:c5", "s0-s0"),
                ("s0-s0:c0.c3", "s0-s0:c0.c3")]:
            self.assertEqual(self.login_range("chcat_user_remove", "c5", level), expected)
        self.assertEqual(self.login_range("chcat_user_remove", "c10.c59", "s0-s0:c0.c99"),
                         "s0-s0:c0.c9,c60.c99")

    def test_login_add(self):
        "Verify that a category is added to a range of any size"
        for category, expected in [
                ("c5", "s0-s0:c0.c25"),
                ("c26", "s0-s0:c0.c26"),
                ("c30", "s0-s0:c0.c25,c30"),
                ("c30.c60", "s0-s0:c0.c25,c30.c60")]:
            self.assertEqual(self.login_range("chcat_user_add", category, "s0-s0:c0.c25"), expected)

    def test_login_replace(self):
        "Verify that ranges are written, not one name for each category"
        self.assertEqual(self.login_range("chcat_user_replace", "c0.c1023", "s0-s0:c1"),
                         "s0-s0:c0.c1023")

    def test_file_remove(self):
        "Verify that a category is removed from a file with many categories"
        labels = {"small": "s0:c0.c24", "large": "s0:c0.c25", "all": "s0:c0.c1023", "only": "s0:c5"}
        self.assertEqual(self.run_files("chcat_remove", "c5", labels), "")
        self.assertEqual(labels, {"small": "s0:c0.c4,c6.c24", "large": "s0:c0.c4,c6.c25",
                                  "all": "s0:c0.c4,c6.c1023", "only": "s0"})

        labels = {"file": "s0:c0.c99"}
        self.assertEqual(self.run_files("chcat_remove", "c10.c59", labels), "")
        self.assertEqual(labels, {"file": "s0:c0.c9,c60.c99"})

    def test_file_add(self):
        "Verify that a category is added to a file with many categories"
        labels = {"none": "s0", "large": "s0:c0.c25", "all": "s0:c0.c1023"}
        self.assertEqual(self.run_files("chcat_add", "c30", labels), "all is already in c30\n")
        self.assertEqual(labels, {"none": "s0:c30", "large": "s0:c0.c25,c30", "all": "s0:c0.c1023"})

        labels = {"none": "s0", "some": "s0:c2,c40"}
        self.assertEqual(self.run_files("chcat_add", "c0.c30", labels), "")
        self.assertEqual(labels, {"none": "s0:c0.c30", "some": "s0:c0.c30,c40"})

    def test_file_replace(self):
        "Verify that ranges are written, not one name for each category"
        chcat = load_chcat({})
        with mock.patch.object(chcat.subprocess, "check_call") as check_call:
            self.assertEqual(chcat.chcat_replace(chcat.translate(["c0.c1023"]), ["file"], 0), 0)
        self.assertEqual(check_call.call_args[0][0], ["chcon", "-l", "s0:c0.c1023", "--", "file"])


# Stand-in for "chcon -l LEVEL -- FILE", for files that hold their level as
# their content.  Before it touches FILE it renames a symbolic link over the
# name that chcat was given, which the owner of the directory can do between
# chcat reading the level and chcon setting it.
CHCON = """#!%s
import os
import sys

level, path = sys.argv[2], sys.argv[-1]
os.rename(%r, %r)
with open(path, "w") as f:
    f.write(level)
"""


def read_level(path):
    with open(path) as f:
        return f.read()


class ChcatFileReplacedTests(unittest.TestCase):

    def setUp(self):
        self.directory = tempfile.mkdtemp(suffix="chcat_test")
        self.addCleanup(shutil.rmtree, self.directory)

        # the file chcat is asked to change, under a second name as well so
        # that it can still be looked at once the first name is a link
        self.target = os.path.join(self.directory, "target")
        self.target_kept = os.path.join(self.directory, "target_kept")
        # the file of somebody else, which the link points to
        self.other = os.path.join(self.directory, "other")
        link = os.path.join(self.directory, "link")
        for path in (self.target, self.other):
            open(path, "w").close()
        os.link(self.target, self.target_kept)
        os.symlink(self.other, link)

        bindir = os.path.join(self.directory, "bin")
        os.mkdir(bindir)
        chcon = os.path.join(bindir, "chcon")
        with open(chcon, "w") as script:
            script.write(CHCON % (sys.executable, link, self.target))
        os.chmod(chcon, 0o755)
        path = mock.patch.dict(os.environ, {"PATH": bindir + os.pathsep + os.environ.get("PATH", "")})
        path.start()
        self.addCleanup(path.stop)

        self.chcat = load_chcat(None, lambda path: [0, "system_u:object_r:tmp_t:" + read_level(path)])
        if not os.path.exists("/proc/self/fd/0"):
            self.skipTest("/proc is not mounted")

    def set_levels(self, target, other):
        for path, level in ((self.target, target), (self.other, other)):
            with open(path, "w") as f:
                f.write(level)

    def run_chcat(self, function, category):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            errors = getattr(self.chcat, function)(category, self.chcat.translate([category]), [self.target], 0)
        self.assertEqual(out.getvalue(), "")
        self.assertEqual(errors, 0)
        self.assertTrue(os.path.islink(self.target), "the chcon stand-in did not replace the file")

    def test_add_sets_level_on_file_it_was_read_from(self):
        "Verify that +CATEGORY leaves a file alone that replaces the argument after its level was read"
        self.set_levels("s0", "s0:c1,c2")
        self.run_chcat("chcat_add", "c5")
        self.assertEqual(read_level(self.other), "s0:c1,c2")
        self.assertEqual(read_level(self.target_kept), "s0:c5")

    def test_remove_sets_level_on_file_it_was_read_from(self):
        "Verify that -CATEGORY leaves a file alone that replaces the argument after its level was read"
        self.set_levels("s0:c5", "s0:c1,c2")
        self.run_chcat("chcat_remove", "c5")
        self.assertEqual(read_level(self.other), "s0:c1,c2")
        self.assertEqual(read_level(self.target_kept), "s0")

    def test_descriptor_is_closed(self):
        "Verify that no descriptor is left open for a file, changed or not"
        self.set_levels("s0:c5", "s0")
        before = sorted(os.listdir("/proc/self/fd"))
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.chcat.chcat_add("c5", self.chcat.translate(["c5"]), [self.target], 0)
            self.chcat.chcat_remove("c7", self.chcat.translate(["c7"]), [self.target], 0)
            self.chcat.chcat_remove("c5", self.chcat.translate(["c5"]), [self.target], 0)
        self.assertEqual(sorted(os.listdir("/proc/self/fd")), before)

    def test_other_process_id(self):
        "Verify that the file is named by what /proc has for the process, not by its process id"
        self.set_levels("s0", "s0:c1,c2")
        with mock.patch.object(self.chcat.os, "getpid", return_value=1):
            self.run_chcat("chcat_add", "c5")
        self.assertEqual(read_level(self.other), "s0:c1,c2")
        self.assertEqual(read_level(self.target_kept), "s0:c5")

    def test_without_proc(self):
        "Verify that no file is changed by its name when /proc can not name the open one"
        self.set_levels("s0", "s0")
        before = sorted(os.listdir("/proc/self/fd"))
        calls = []
        # no /proc, one that has another process under the name, and an
        # entry that leads to another file
        for name, value in (("readlink", mock.Mock(side_effect=FileNotFoundError(2, "No such file or directory"))),
                            ("readlink", mock.Mock(return_value="0")),
                            ("fstat", mock.Mock(return_value=os.stat(self.other)))):
            with mock.patch.object(self.chcat.os, name, value), \
                    mock.patch.object(self.chcat.subprocess, "check_call",
                                      side_effect=lambda cmd, **kwargs: calls.append(cmd)), \
                    self.assertRaises(OSError) as e:
                self.chcat.chcat_add("c5", self.chcat.translate(["c5"]), [self.target], 0)
            self.assertIn("/proc does not name the open file", str(e.exception))
            self.assertEqual(e.exception.filename, self.target)
        self.assertEqual(calls, [])
        self.assertEqual(read_level(self.target), "s0")
        self.assertEqual(sorted(os.listdir("/proc/self/fd")), before)

    def test_without_os_o_path(self):
        "Verify that the same holds with a Python that has no os.O_PATH"
        if hasattr(os, "O_PATH"):
            self.addCleanup(setattr, os, "O_PATH", os.O_PATH)
            del os.O_PATH
        self.chcat = load_chcat(None, lambda path: [0, "system_u:object_r:tmp_t:" + read_level(path)])
        self.assertEqual(self.chcat.O_PATH, O_PATH)
        self.test_add_sets_level_on_file_it_was_read_from()

    def test_chcon_fails(self):
        "Verify that the file is named when chcon fails on its descriptor"
        self.set_levels("s0", "s0")
        error = self.chcat.subprocess.CalledProcessError(1, "chcon")
        out = io.StringIO()
        with mock.patch.object(self.chcat.subprocess, "check_call", side_effect=error), \
                contextlib.redirect_stdout(out):
            errors = self.chcat.chcat_add("c5", self.chcat.translate(["c5"]), [self.target], 0)
        self.assertEqual(errors, 1)
        self.assertEqual(out.getvalue(), "Can not modify the level of %s\n" % self.target)


if __name__ == "__main__":
    unittest.main()
